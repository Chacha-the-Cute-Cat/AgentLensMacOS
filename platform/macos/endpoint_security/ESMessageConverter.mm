#include "ESMessageConverter.hpp"

#include "ESClient.hpp"
#include "agentlens/util/strings.hpp"
#include "agentlens/util/time.hpp"

#import <Foundation/Foundation.h>
#include <EndpointSecurity/EndpointSecurity.h>
#include <bsm/libbsm.h>
#include <mach/mach_time.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/time.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <string>

namespace agentlens::macos {
namespace {

constexpr std::size_t kMaxBoundedStringLength = 4096;
constexpr std::size_t kMaxCapturedArguments = 64;

std::string token_to_string(es_string_token_t token) {
  if (token.data == nullptr || token.length == 0) {
    return {};
  }
  const std::size_t length = std::min(token.length, kMaxBoundedStringLength);
  return std::string(token.data, length);
}

std::string fixed_c_string(const char* value, std::size_t capacity) {
  if (value == nullptr || capacity == 0) {
    return {};
  }
  std::size_t length = 0;
  while (length < capacity && value[length] != '\0') {
    ++length;
  }
  return std::string(value, std::min(length, kMaxBoundedStringLength));
}

std::uint64_t timeval_to_epoch_ns(struct timeval value) {
  if (value.tv_sec <= 0) {
    return 0;
  }
  return static_cast<std::uint64_t>(value.tv_sec) * 1'000'000'000ULL +
         static_cast<std::uint64_t>(value.tv_usec) * 1'000ULL;
}

std::uint64_t timespec_to_epoch_ns(struct timespec value) {
  if (value.tv_sec <= 0) {
    return 0;
  }
  return static_cast<std::uint64_t>(value.tv_sec) * 1'000'000'000ULL +
         static_cast<std::uint64_t>(value.tv_nsec);
}

std::uint64_t mach_absolute_to_ns(std::uint64_t ticks) {
  static const mach_timebase_info_data_t timebase = [] {
    mach_timebase_info_data_t value{};
    (void)mach_timebase_info(&value);
    if (value.denom == 0) {
      value.numer = 1;
      value.denom = 1;
    }
    return value;
  }();
  const std::uint64_t whole = ticks / timebase.denom;
  const std::uint64_t remainder = ticks % timebase.denom;
  return whole * timebase.numer + (remainder * timebase.numer) / timebase.denom;
}

SignatureInfo signature_from_process(const es_process_t* process) {
  SignatureInfo signature;
  if (process == nullptr) {
    return signature;
  }

  signature.team_id = token_to_string(process->team_id);
  signature.signing_id = token_to_string(process->signing_id);
  signature.platform_binary = process->is_platform_binary;
  signature.flags = static_cast<std::uint32_t>(process->codesigning_flags);

  std::array<std::uint8_t, 20> cdhash{};
  std::memcpy(cdhash.data(), process->cdhash, cdhash.size());
  const bool non_zero = std::any_of(cdhash.begin(), cdhash.end(),
                                    [](std::uint8_t byte) { return byte != 0; });
  if (non_zero) {
    signature.cdhash = hex_encode(cdhash.data(), cdhash.size());
  }
  return signature;
}

ProcessRecord process_record_from_es(const es_process_t* process) {
  ProcessRecord record;
  if (process == nullptr) {
    return record;
  }

  record.pid = static_cast<std::int32_t>(audit_token_to_pid(process->audit_token));
  record.ppid = static_cast<std::int32_t>(process->ppid);
  record.uid = static_cast<std::uint32_t>(audit_token_to_euid(process->audit_token));
  record.gid = static_cast<std::uint32_t>(audit_token_to_egid(process->audit_token));
  record.start_time_ns = timeval_to_epoch_ns(process->start_time);
  for (std::size_t i = 0; i < record.audit_token.size(); ++i) {
    record.audit_token[i] = static_cast<std::uint32_t>(process->audit_token.val[i]);
  }
  record.has_audit_token = true;

  if (process->executable != nullptr) {
    record.exe = token_to_string(process->executable->path);
    record.comm = basename_of(record.exe);
  }
  record.signature = signature_from_process(process);
  return record;
}

FileInfo file_info_from_es(const es_file_t* file) {
  FileInfo info;
  if (file == nullptr) {
    return info;
  }

  info.path = token_to_string(file->path);
  info.path_truncated = file->path_truncated;
  info.inode = static_cast<std::uint64_t>(file->stat.st_ino);
  info.device = static_cast<std::uint64_t>(file->stat.st_dev);
  info.mode = static_cast<std::uint32_t>(file->stat.st_mode);
  info.uid = static_cast<std::uint32_t>(file->stat.st_uid);
  info.gid = static_cast<std::uint32_t>(file->stat.st_gid);
  info.has_stat = true;
  return info;
}

std::string join_directory_and_filename(const es_file_t* directory,
                                        es_string_token_t filename_token) {
  const std::string directory_path =
      directory == nullptr ? std::string{} : token_to_string(directory->path);
  const std::string filename = token_to_string(filename_token);
  if (directory_path.empty()) {
    return filename;
  }
  if (filename.empty()) {
    return directory_path;
  }
  if (directory_path.back() == '/') {
    return directory_path + filename;
  }
  return directory_path + "/" + filename;
}

FileInfo destination_file_info(es_destination_type_t destination_type, bool use_rename_union,
                               const es_event_create_t* create_event,
                               const es_event_rename_t* rename_event) {
  FileInfo info;
  if (destination_type == ES_DESTINATION_TYPE_EXISTING_FILE) {
    const es_file_t* existing =
        use_rename_union ? rename_event->destination.existing_file
                         : create_event->destination.existing_file;
    return file_info_from_es(existing);
  }

  if (destination_type == ES_DESTINATION_TYPE_NEW_PATH) {
    const es_file_t* directory =
        use_rename_union ? rename_event->destination.new_path.dir
                         : create_event->destination.new_path.dir;
    const es_string_token_t filename =
        use_rename_union ? rename_event->destination.new_path.filename
                         : create_event->destination.new_path.filename;
    info.path = join_directory_and_filename(directory, filename);
    info.path_truncated = directory != nullptr && directory->path_truncated;
  }
  return info;
}

Event base_event(const es_message_t* message, EventType type, EventPhase phase,
                 const std::string& client_name) {
  Event event;
  event.type = type;
  event.time.realtime_ns = timespec_to_epoch_ns(message->time);
  if (event.time.realtime_ns == 0) {
    event.time.realtime_ns = realtime_time_ns();
  }
  event.time.monotonic_ns = mach_absolute_to_ns(message->mach_time);
  if (event.time.monotonic_ns == 0) {
    event.time.monotonic_ns = monotonic_time_ns();
  }
  event.process = process_record_from_es(message->process);
  event.source.collector = phase == EventPhase::Authorization
                               ? CollectorKind::EndpointSecurityAuth
                               : CollectorKind::EndpointSecurityNotify;
  event.source.phase = phase;
  event.source.client = client_name;
  event.source.native_event = native_event_name(static_cast<std::uint32_t>(message->event_type));
  event.source.source_sequence = static_cast<std::uint64_t>(message->seq_num);
  event.source.version = 1;
  return event;
}

void populate_exec_arguments(Event& event, const es_event_exec_t& exec_event) {
  const std::uint32_t count = std::min(es_exec_arg_count(&exec_event),
                                       static_cast<std::uint32_t>(kMaxCapturedArguments));
  event.process.argv.reserve(count);
  for (std::uint32_t index = 0; index < count; ++index) {
    event.process.argv.push_back(token_to_string(es_exec_arg(&exec_event, index)));
  }
}

}  // namespace

ProcessRecord es_process_record(const void* process) {
  return process_record_from_es(static_cast<const es_process_t*>(process));
}

Event es_process_event(const void* message_raw, EventPhase phase,
                       const std::string& client_name) {
  const auto* message = static_cast<const es_message_t*>(message_raw);
  if (message == nullptr) {
    return {};
  }

  Event event = base_event(message, EventType::Unknown, phase, client_name);
  switch (message->event_type) {
    case ES_EVENT_TYPE_NOTIFY_EXEC:
    case ES_EVENT_TYPE_AUTH_EXEC:
      event.type = EventType::ProcessExec;
      if (message->event.exec.target != nullptr) {
        event.process = process_record_from_es(message->event.exec.target);
      }
      populate_exec_arguments(event, message->event.exec);
      break;
    case ES_EVENT_TYPE_NOTIFY_FORK:
      event.type = EventType::ProcessFork;
      event.parent_hint = process_record_from_es(message->process);
      if (message->event.fork.child != nullptr) {
        event.process = process_record_from_es(message->event.fork.child);
      }
      break;
    case ES_EVENT_TYPE_NOTIFY_EXIT:
      event.type = EventType::ProcessExit;
      event.result.exit_code = static_cast<std::int32_t>(message->event.exit.stat);
      break;
    case ES_EVENT_TYPE_NOTIFY_SIGNAL:
      event.type = EventType::ProcessSignal;
      event.attributes["signal"] =
          json::Value(static_cast<std::int64_t>(message->event.signal.sig));
      if (message->event.signal.target != nullptr) {
        event.attributes["target_pid"] = json::Value(static_cast<std::int64_t>(
            audit_token_to_pid(message->event.signal.target->audit_token)));
      }
      break;
    default:
      break;
  }
  return event;
}

Event es_file_event(const void* message_raw, EventPhase phase, const std::string& client_name) {
  const auto* message = static_cast<const es_message_t*>(message_raw);
  if (message == nullptr) {
    return {};
  }

  Event event = base_event(message, EventType::Unknown, phase, client_name);
  switch (message->event_type) {
    case ES_EVENT_TYPE_NOTIFY_OPEN:
    case ES_EVENT_TYPE_AUTH_OPEN:
      event.type = EventType::FileOpen;
      event.file = file_info_from_es(message->event.open.file);
      event.file->flags = static_cast<std::uint64_t>(message->event.open.fflag);
      break;

    case ES_EVENT_TYPE_NOTIFY_WRITE:
      event.type = EventType::FileWrite;
      event.file = file_info_from_es(message->event.write.target);
      break;

    case ES_EVENT_TYPE_NOTIFY_CREATE:
      event.type = EventType::FileCreate;
      event.file = destination_file_info(message->event.create.destination_type, false,
                                         &message->event.create, nullptr);
      break;

    case ES_EVENT_TYPE_NOTIFY_RENAME:
    case ES_EVENT_TYPE_AUTH_RENAME: {
      event.type = EventType::FileRename;
      FileInfo file = file_info_from_es(message->event.rename.source);
      const FileInfo destination = destination_file_info(
          message->event.rename.destination_type, true, nullptr, &message->event.rename);
      file.old_path = file.path;
      if (!destination.path.empty()) {
        file.path = destination.path;
        file.new_path = destination.path;
        file.path_truncated = destination.path_truncated;
      }
      event.file = std::move(file);
      break;
    }

    case ES_EVENT_TYPE_NOTIFY_UNLINK:
    case ES_EVENT_TYPE_AUTH_UNLINK:
      event.type = EventType::FileDelete;
      event.file = file_info_from_es(message->event.unlink.target);
      break;

    case ES_EVENT_TYPE_NOTIFY_TRUNCATE:
    case ES_EVENT_TYPE_AUTH_TRUNCATE:
      event.type = EventType::FileTruncate;
      event.file = file_info_from_es(message->event.truncate.target);
      break;

    case ES_EVENT_TYPE_NOTIFY_MOUNT: {
      event.type = EventType::FileMount;
      FileInfo file;
      if (message->event.mount.statfs != nullptr) {
        const struct statfs* statfs = message->event.mount.statfs;
        file.path = fixed_c_string(statfs->f_mntonname, sizeof(statfs->f_mntonname));
        file.volume_id = fixed_c_string(statfs->f_mntfromname, sizeof(statfs->f_mntfromname));
      }
      file.flags = static_cast<std::uint64_t>(message->event.mount.disposition);
      event.file = std::move(file);
      break;
    }

    default:
      break;
  }
  return event;
}

}  // namespace agentlens::macos
