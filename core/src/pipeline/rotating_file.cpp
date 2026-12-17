#include "agentlens/pipeline/rotating_file.hpp"

#include <cerrno>
#include <cstring>
#include <system_error>

#if defined(_WIN32)
#include <cstdio>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace agentlens {
namespace {

std::string errno_message(const std::string& prefix) {
#if defined(_WIN32)
  return prefix;
#else
  return prefix + ": " + std::strerror(errno);
#endif
}

std::filesystem::path backup_path(const std::filesystem::path& path, std::size_t index) {
  return std::filesystem::path(path.string() + "." + std::to_string(index));
}

}  // namespace

StreamLineSink::StreamLineSink(std::ostream& stream) : stream_(stream) {}

bool StreamLineSink::write_line(std::string_view line, std::string& error) {
  std::lock_guard lock(mutex_);
  stream_.write(line.data(), static_cast<std::streamsize>(line.size()));
  stream_.put('\n');
  if (!stream_) {
    error = "failed to write JSONL line to stream";
    return false;
  }
  error.clear();
  return true;
}

bool StreamLineSink::flush(std::string& error) {
  std::lock_guard lock(mutex_);
  stream_.flush();
  if (!stream_) {
    error = "failed to flush JSONL stream";
    return false;
  }
  error.clear();
  return true;
}

RotatingFileSink::RotatingFileSink(std::filesystem::path path, RotationPolicy policy)
    : path_(std::move(path)), policy_(policy) {}

RotatingFileSink::~RotatingFileSink() { close(); }

bool RotatingFileSink::open(std::string& error) {
  std::lock_guard lock(mutex_);
  return open_locked(error);
}

bool RotatingFileSink::open_locked(std::string& error) {
  if (file_ != nullptr) {
    error.clear();
    return true;
  }
  if (path_.empty()) {
    error = "log file path must not be empty";
    return false;
  }

  if (path_.has_parent_path()) {
    std::error_code directory_error;
    std::filesystem::create_directories(path_.parent_path(), directory_error);
    if (directory_error) {
      error = "failed to create directory " + path_.parent_path().string() + ": " +
              directory_error.message();
      return false;
    }
  }

  std::error_code size_error;
  const auto existing_size = std::filesystem::file_size(path_, size_error);
  current_size_ = size_error ? 0 : static_cast<uint64_t>(existing_size);

#if defined(_WIN32)
  file_ = std::fopen(path_.string().c_str(), "ab");
  if (file_ == nullptr) {
    error = errno_message("failed to open log file " + path_.string());
    return false;
  }
#else
  const int fd = ::open(path_.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
  if (fd < 0) {
    error = errno_message("failed to open log file " + path_.string());
    return false;
  }
  (void)::fchmod(fd, 0600);
  file_ = ::fdopen(fd, "ab");
  if (file_ == nullptr) {
    const std::string message = errno_message("failed to attach stream to " + path_.string());
    ::close(fd);
    error = message;
    return false;
  }
#endif

  error.clear();
  return true;
}

bool RotatingFileSink::write_line(std::string_view line, std::string& error) {
  std::lock_guard lock(mutex_);
  if (file_ == nullptr && !open_locked(error)) {
    return false;
  }

  const uint64_t required_bytes = static_cast<uint64_t>(line.size()) + 1;
  if (policy_.max_bytes > 0 && current_size_ > 0 &&
      (current_size_ > policy_.max_bytes ||
       required_bytes > policy_.max_bytes - current_size_)) {
    if (!rotate_locked(error)) {
      return false;
    }
  }

  if (std::fwrite(line.data(), 1, line.size(), file_) != line.size() ||
      std::fputc('\n', file_) == EOF) {
    error = errno_message("failed to write " + path_.string());
    return false;
  }
  current_size_ += required_bytes;
  error.clear();
  return true;
}

bool RotatingFileSink::flush(std::string& error) {
  std::lock_guard lock(mutex_);
  if (file_ == nullptr) {
    error.clear();
    return true;
  }
  if (std::fflush(file_) != 0) {
    error = errno_message("failed to flush " + path_.string());
    return false;
  }
  error.clear();
  return true;
}

void RotatingFileSink::close() {
  std::lock_guard lock(mutex_);
  if (file_ != nullptr) {
    (void)std::fflush(file_);
    std::fclose(file_);
    file_ = nullptr;
  }
}

bool RotatingFileSink::rotate_locked(std::string& error) {
  if (file_ != nullptr) {
    if (std::fflush(file_) != 0) {
      error = errno_message("failed to flush " + path_.string() + " before rotation");
      return false;
    }
    std::fclose(file_);
    file_ = nullptr;
  }

  std::error_code ec;
  const bool active_exists = std::filesystem::exists(path_, ec);
  if (ec) {
    error = "failed to inspect " + path_.string() + ": " + ec.message();
    return false;
  }

  if (active_exists && policy_.keep_files > 0) {
    const std::filesystem::path oldest = backup_path(path_, policy_.keep_files);
    std::filesystem::remove(oldest, ec);
    ec.clear();

    for (std::size_t index = policy_.keep_files; index > 1; --index) {
      const std::filesystem::path source = backup_path(path_, index - 1);
      const std::filesystem::path destination = backup_path(path_, index);
      std::error_code exists_error;
      const bool source_exists = std::filesystem::exists(source, exists_error);
      if (exists_error) {
        error = "failed to inspect backup " + source.string() + ": " + exists_error.message();
        return false;
      }
      if (!source_exists) {
        continue;
      }
      std::filesystem::rename(source, destination, ec);
      if (ec) {
        error = "failed to rotate " + source.string() + " to " + destination.string() + ": " +
                ec.message();
        return false;
      }
    }

    std::filesystem::rename(path_, backup_path(path_, 1), ec);
    if (ec) {
      error = "failed to rotate " + path_.string() + ": " + ec.message();
      return false;
    }
  } else if (active_exists) {
    std::filesystem::remove(path_, ec);
    if (ec) {
      error = "failed to remove rotated file " + path_.string() + ": " + ec.message();
      return false;
    }
  }

  ++rotation_count_;
  current_size_ = 0;
  return open_locked(error);
}

uint64_t RotatingFileSink::current_size() const {
  std::lock_guard lock(mutex_);
  return current_size_;
}

uint64_t RotatingFileSink::rotation_count() const {
  std::lock_guard lock(mutex_);
  return rotation_count_;
}

}  // namespace agentlens
