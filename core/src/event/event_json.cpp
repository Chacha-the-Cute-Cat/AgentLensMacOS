#include "agentlens/event/event_json.hpp"

#include "agentlens/util/strings.hpp"
#include "agentlens/version.hpp"

#include <charconv>
#include <limits>
#include <sstream>

namespace agentlens {
namespace {

json::Value signature_to_json(const SignatureInfo& signature) {
  json::Value object = json::Value::object();
  object["team_id"] = signature.team_id;
  object["signing_id"] = signature.signing_id;
  object["cdhash"] = signature.cdhash;
  object["platform_binary"] = signature.platform_binary;
  object["flags"] = static_cast<uint64_t>(signature.flags);
  return object;
}

json::Value file_to_json(const FileInfo& file) {
  json::Value object = json::Value::object();
  if (!file.path.empty()) {
    object["path"] = file.path;
  }
  if (!file.old_path.empty()) {
    object["old_path"] = file.old_path;
  }
  if (!file.new_path.empty()) {
    object["new_path"] = file.new_path;
  }
  if (!file.volume_id.empty()) {
    object["volume_id"] = file.volume_id;
  }
  object["path_truncated"] = file.path_truncated;
  object["inode"] = file.inode;
  object["device"] = file.device;
  object["mode"] = static_cast<uint64_t>(file.mode);
  object["uid"] = static_cast<uint64_t>(file.uid);
  object["gid"] = static_cast<uint64_t>(file.gid);
  object["flags"] = file.flags;
  object["offset"] = file.offset;
  object["length"] = file.length;
  if (file.has_stat) {
    object["has_stat"] = true;
  }
  return object;
}

json::Value network_to_json(const NetworkInfo& network) {
  json::Value object = json::Value::object();
  object["family"] = network.family;
  object["protocol"] = network.protocol;
  object["local_ip"] = network.local_ip;
  object["local_port"] = static_cast<uint64_t>(network.local_port);
  object["remote_ip"] = network.remote_ip;
  object["remote_port"] = static_cast<uint64_t>(network.remote_port);
  object["state"] = network.state;
  object["bytes"] = network.bytes;
  object["dns_name"] = network.dns_name;
  return object;
}

json::Value agent_to_json(const AgentContext& agent) {
  json::Value object = json::Value::object();
  if (agent.session_id.has_value()) {
    object["session_id"] = *agent.session_id;
  }
  if (agent.correlation_id.has_value()) {
    object["correlation_id"] = *agent.correlation_id;
  }
  if (agent.conversation_id.has_value()) {
    object["conversation_id"] = *agent.conversation_id;
  }
  if (agent.tool_call_id.has_value()) {
    object["tool_call_id"] = *agent.tool_call_id;
  }
  if (!agent.framework.empty()) {
    object["framework"] = agent.framework;
  }
  if (!agent.tool_name.empty()) {
    object["tool_name"] = agent.tool_name;
  }
  return object;
}

json::Value source_to_json(const SourceInfo& source) {
  json::Value object = json::Value::object();
  object["collector"] = std::string(collector_name(source.collector));
  object["phase"] = std::string(event_phase_name(source.phase));
  object["client"] = source.client;
  object["native_event"] = source.native_event;
  object["source_sequence"] = source.source_sequence;
  object["version"] = static_cast<uint64_t>(source.version);
  return object;
}

json::Value result_to_json(const ResultInfo& result) {
  json::Value object = json::Value::object();
  object["errno"] = static_cast<int64_t>(result.errno_value);
  if (result.exit_code.has_value()) {
    object["exit_code"] = static_cast<int64_t>(*result.exit_code);
  }
  if (!result.outcome.empty()) {
    object["outcome"] = result.outcome;
  }
  return object;
}

std::string require_string(const json::Value& object, std::string_view key,
                           std::string_view context) {
  const json::Value* value = object.find(key);
  if (value == nullptr || !value->is_string()) {
    throw std::runtime_error(std::string(context) + "." + std::string(key) +
                             " must be a string");
  }
  return value->as_string();
}

std::optional<std::string> optional_string(const json::Value& object, std::string_view key) {
  const json::Value* value = object.find(key);
  if (value == nullptr || value->is_null()) {
    return std::nullopt;
  }
  if (!value->is_string()) {
    throw std::runtime_error("field " + std::string(key) + " must be a string");
  }
  return value->as_string();
}

uint64_t optional_uint(const json::Value& object, std::string_view key, uint64_t fallback = 0) {
  const json::Value* value = object.find(key);
  if (value == nullptr || value->is_null()) {
    return fallback;
  }
  return value->as_uint64();
}

int64_t optional_int(const json::Value& object, std::string_view key, int64_t fallback = 0) {
  const json::Value* value = object.find(key);
  if (value == nullptr || value->is_null()) {
    return fallback;
  }
  return value->as_int64();
}

bool optional_bool(const json::Value& object, std::string_view key, bool fallback = false) {
  const json::Value* value = object.find(key);
  if (value == nullptr || value->is_null()) {
    return fallback;
  }
  return value->as_bool();
}

int32_t to_i32(int64_t value, std::string_view field) {
  if (value < std::numeric_limits<int32_t>::min() ||
      value > std::numeric_limits<int32_t>::max()) {
    throw std::runtime_error(std::string(field) + " is outside int32 range");
  }
  return static_cast<int32_t>(value);
}

uint32_t to_u32(uint64_t value, std::string_view field) {
  if (value > std::numeric_limits<uint32_t>::max()) {
    throw std::runtime_error(std::string(field) + " is outside uint32 range");
  }
  return static_cast<uint32_t>(value);
}

uint16_t to_u16(uint64_t value, std::string_view field) {
  if (value > std::numeric_limits<uint16_t>::max()) {
    throw std::runtime_error(std::string(field) + " is outside uint16 range");
  }
  return static_cast<uint16_t>(value);
}

SignatureInfo signature_from_json(const json::Value& object) {
  if (!object.is_object()) {
    throw std::runtime_error("process.signature must be an object");
  }
  SignatureInfo signature;
  signature.team_id = optional_string(object, "team_id").value_or("");
  signature.signing_id = optional_string(object, "signing_id").value_or("");
  signature.cdhash = optional_string(object, "cdhash").value_or("");
  signature.platform_binary = optional_bool(object, "platform_binary", false);
  signature.flags = to_u32(optional_uint(object, "flags", 0), "process.signature.flags");
  return signature;
}

ProcessRecord process_from_json(const json::Value& object, std::string_view context) {
  if (!object.is_object()) {
    throw std::runtime_error(std::string(context) + " must be an object");
  }
  ProcessRecord process;
  process.pid = to_i32(optional_int(object, "pid", 0), std::string(context) + ".pid");
  process.ppid = to_i32(optional_int(object, "ppid", 0), std::string(context) + ".ppid");
  process.uid = to_u32(optional_uint(object, "uid", 0), std::string(context) + ".uid");
  process.gid = to_u32(optional_uint(object, "gid", 0), std::string(context) + ".gid");
  process.start_time_ns = optional_uint(object, "start_time_ns", 0);
  process.comm = optional_string(object, "comm").value_or("");
  process.exe = optional_string(object, "exe").value_or("");

  if (const json::Value* token = object.find("audit_token"); token != nullptr && !token->is_null()) {
    if (!token->is_string() ||
        !parse_audit_token(token->as_string(), process.audit_token)) {
      throw std::runtime_error(std::string(context) +
                               ".audit_token must contain 8 colon-separated 32-bit hex values");
    }
    process.has_audit_token = true;
  }

  if (const json::Value* argv = object.find("argv"); argv != nullptr && !argv->is_null()) {
    if (!argv->is_array()) {
      throw std::runtime_error(std::string(context) + ".argv must be an array");
    }
    for (const json::Value& argument : argv->as_array()) {
      if (!argument.is_string()) {
        throw std::runtime_error(std::string(context) + ".argv entries must be strings");
      }
      process.argv.push_back(argument.as_string());
    }
  }

  if (const json::Value* signature = object.find("signature");
      signature != nullptr && !signature->is_null()) {
    process.signature = signature_from_json(*signature);
  }
  return process;
}

FileInfo file_from_json(const json::Value& object) {
  if (!object.is_object()) {
    throw std::runtime_error("file must be an object");
  }
  FileInfo file;
  file.path = optional_string(object, "path").value_or("");
  file.old_path = optional_string(object, "old_path").value_or("");
  file.new_path = optional_string(object, "new_path").value_or("");
  file.volume_id = optional_string(object, "volume_id").value_or("");
  file.path_truncated = optional_bool(object, "path_truncated", false);
  file.inode = optional_uint(object, "inode", 0);
  file.device = optional_uint(object, "device", 0);
  file.mode = to_u32(optional_uint(object, "mode", 0), "file.mode");
  file.uid = to_u32(optional_uint(object, "uid", 0), "file.uid");
  file.gid = to_u32(optional_uint(object, "gid", 0), "file.gid");
  file.flags = optional_uint(object, "flags", 0);
  file.offset = optional_uint(object, "offset", 0);
  file.length = optional_uint(object, "length", 0);
  file.has_stat = optional_bool(object, "has_stat", false);
  return file;
}

NetworkInfo network_from_json(const json::Value& object) {
  if (!object.is_object()) {
    throw std::runtime_error("network must be an object");
  }
  NetworkInfo network;
  network.family = optional_string(object, "family").value_or("");
  network.protocol = optional_string(object, "protocol").value_or("");
  network.local_ip = optional_string(object, "local_ip").value_or("");
  network.local_port = to_u16(optional_uint(object, "local_port", 0), "network.local_port");
  network.remote_ip = optional_string(object, "remote_ip").value_or("");
  network.remote_port = to_u16(optional_uint(object, "remote_port", 0), "network.remote_port");
  network.state = optional_string(object, "state").value_or("");
  network.bytes = optional_uint(object, "bytes", 0);
  network.dns_name = optional_string(object, "dns_name").value_or("");
  return network;
}

AgentContext agent_from_json(const json::Value& object) {
  if (!object.is_object()) {
    throw std::runtime_error("agent must be an object");
  }
  AgentContext agent;
  if (const json::Value* value = object.find("session_id"); value != nullptr && !value->is_null()) {
    agent.session_id = value->as_uint64();
  }
  if (const json::Value* value = object.find("correlation_id");
      value != nullptr && !value->is_null()) {
    agent.correlation_id = value->as_uint64();
  }
  if (const json::Value* value = object.find("conversation_id");
      value != nullptr && !value->is_null()) {
    agent.conversation_id = value->as_uint64();
  }
  if (const json::Value* value = object.find("tool_call_id");
      value != nullptr && !value->is_null()) {
    agent.tool_call_id = value->as_uint64();
  }
  agent.framework = optional_string(object, "framework").value_or("");
  agent.tool_name = optional_string(object, "tool_name").value_or("");
  return agent;
}

}  // namespace

std::string format_audit_token(const ProcessRecord& process) {
  static constexpr char kHex[] = "0123456789abcdef";
  if (!process.has_audit_token) {
    return {};
  }
  std::string output;
  output.reserve(8 * 8 + 7);
  for (std::size_t i = 0; i < process.audit_token.size(); ++i) {
    if (i > 0) {
      output.push_back(':');
    }
    const uint32_t value = process.audit_token[i];
    for (int shift = 28; shift >= 0; shift -= 4) {
      output.push_back(kHex[(value >> shift) & 0x0FU]);
    }
  }
  return output;
}

bool parse_audit_token(std::string_view value, std::array<uint32_t, 8>& audit_token) noexcept {
  if (value.empty()) {
    return false;
  }
  const std::vector<std::string> parts = split(value, ':');
  if (parts.size() != audit_token.size()) {
    return false;
  }
  for (std::size_t i = 0; i < parts.size(); ++i) {
    if (parts[i].empty() || parts[i].size() > 8) {
      return false;
    }
    uint32_t parsed = 0;
    const auto result =
        std::from_chars(parts[i].data(), parts[i].data() + parts[i].size(), parsed, 16);
    if (result.ec != std::errc() || result.ptr != parts[i].data() + parts[i].size()) {
      return false;
    }
    audit_token[i] = parsed;
  }
  return true;
}

json::Value host_to_json(const HostInfo& host) {
  json::Value object = json::Value::object();
  object["hostname"] = host.hostname;
  object["boot_id"] = host.boot_id;
  object["os_name"] = host.os_name;
  object["os_version"] = host.os_version;
  object["os_build"] = host.os_build;
  object["kernel"] = host.kernel;
  object["architecture"] = host.architecture;
  return object;
}

json::Value time_to_json(const Timestamps& time) {
  json::Value object = json::Value::object();
  object["realtime_ns"] = time.realtime_ns;
  object["monotonic_ns"] = time.monotonic_ns;
  object["utc"] = format_utc_ns(time.realtime_ns);
  return object;
}

json::Value process_to_json(const ProcessRecord& process, bool compact) {
  json::Value object = json::Value::object();
  object["pid"] = static_cast<int64_t>(process.pid);
  object["ppid"] = static_cast<int64_t>(process.ppid);
  object["uid"] = static_cast<uint64_t>(process.uid);
  object["gid"] = static_cast<uint64_t>(process.gid);
  object["start_time_ns"] = process.start_time_ns;
  if (process.has_audit_token) {
    object["audit_token"] = format_audit_token(process);
  }
  if (!process.comm.empty()) {
    object["comm"] = process.comm;
  }
  if (!process.exe.empty()) {
    object["exe"] = process.exe;
  }
  if (!compact && !process.argv.empty()) {
    json::Value argv = json::Value::array();
    for (const std::string& argument : process.argv) {
      argv.push_back(argument);
    }
    object["argv"] = std::move(argv);
  }
  object["signature"] = signature_to_json(process.signature);
  return object;
}

json::Value event_to_json(const Event& event, const HostInfo& host) {
  json::Value object = json::Value::object();
  object["schema"] = std::string(kEventSchema);
  object["event_id"] = event.event_id;
  object["event_type"] = std::string(event_type_name(event.type));
  object["sequence"] = event.sequence;
  object["flags"] = static_cast<uint64_t>(event.flags);
  object["host"] = host_to_json(host);
  object["time"] = time_to_json(event.time);

  json::Value process = process_to_json(event.process, false);
  if (!event.lineage.empty()) {
    json::Value lineage = json::Value::array();
    for (const ProcessRecord& ancestor : event.lineage) {
      lineage.push_back(process_to_json(ancestor, true));
    }
    process["lineage"] = std::move(lineage);
  }
  object["process"] = std::move(process);

  if (event.file.has_value()) {
    object["file"] = file_to_json(*event.file);
  }
  if (event.network.has_value()) {
    object["network"] = network_to_json(*event.network);
  }
  if (event.agent.has_value() && !event.agent->empty()) {
    object["agent"] = agent_to_json(*event.agent);
  }
  object["result"] = result_to_json(event.result);
  object["source"] = source_to_json(event.source);

  if (!event.authorization_decision.empty()) {
    json::Value authorization = json::Value::object();
    authorization["decision"] = event.authorization_decision;
    if (!event.authorization_rule_id.empty()) {
      authorization["rule_id"] = event.authorization_rule_id;
    }
    object["authorization"] = std::move(authorization);
  }

  if (event.type == EventType::TelemetryGap) {
    json::Value gap = json::Value::object();
    gap["expected_source_sequence"] = event.gap.expected_source_sequence;
    gap["received_source_sequence"] = event.gap.received_source_sequence;
    gap["missing"] = event.gap.missing;
    object["gap"] = std::move(gap);
  }

  if (!event.attributes.empty()) {
    object["attributes"] = json::Value(event.attributes);
  }
  return object;
}

std::string event_to_json_line(const Event& event, const HostInfo& host) {
  return json::stringify(event_to_json(event, host));
}

json::Value alert_to_json(const Alert& alert, const HostInfo& host) {
  json::Value object = json::Value::object();
  object["schema"] = std::string(kAlertSchema);
  object["alert_id"] = alert.alert_id;
  object["rule_id"] = alert.rule_id;
  object["rule_name"] = alert.rule_name;
  object["rule_version"] = static_cast<uint64_t>(alert.rule_version);
  object["severity"] = alert.severity;
  object["message"] = alert.message;
  json::Value tags = json::Value::array();
  for (const std::string& tag : alert.tags) {
    tags.push_back(tag);
  }
  object["tags"] = std::move(tags);
  object["host"] = host_to_json(host);
  object["time"] = time_to_json(alert.time);
  object["process"] = process_to_json(alert.process, false);
  if (alert.agent.has_value() && !alert.agent->empty()) {
    object["agent"] = agent_to_json(*alert.agent);
  }
  object["event_id"] = alert.event_id;
  object["event_type"] = std::string(event_type_name(alert.event_type));
  object["sequence"] = alert.sequence;
  json::Value related = json::Value::array();
  for (const std::string& event_id : alert.related_event_ids) {
    related.push_back(event_id);
  }
  object["related_event_ids"] = std::move(related);
  object["source"] = source_to_json(alert.source);
  return object;
}

std::string alert_to_json_line(const Alert& alert, const HostInfo& host) {
  return json::stringify(alert_to_json(alert, host));
}

std::optional<Event> event_from_json(const json::Value& value, std::string& error) {
  error.clear();
  try {
    if (!value.is_object()) {
      throw std::runtime_error("event must be a JSON object");
    }

    if (const json::Value* schema = value.find("schema"); schema != nullptr && !schema->is_null()) {
      if (!schema->is_string() || schema->as_string() != kEventSchema) {
        throw std::runtime_error("unsupported event schema (expected agentlens.event.v1)");
      }
    }

    Event event;
    event.event_id = optional_string(value, "event_id").value_or("");
    const std::string type_name = require_string(value, "event_type", "event");
    const auto type = parse_event_type(type_name);
    if (!type.has_value()) {
      throw std::runtime_error("unsupported event_type: " + type_name);
    }
    event.type = *type;
    event.sequence = optional_uint(value, "sequence", 0);
    event.flags = to_u32(optional_uint(value, "flags", 0), "event.flags");

    if (const json::Value* time = value.find("time"); time != nullptr && !time->is_null()) {
      if (!time->is_object()) {
        throw std::runtime_error("event.time must be an object");
      }
      event.time.realtime_ns = optional_uint(*time, "realtime_ns", 0);
      event.time.monotonic_ns = optional_uint(*time, "monotonic_ns", 0);
    }

    if (const json::Value* process = value.find("process");
        process != nullptr && !process->is_null()) {
      event.process = process_from_json(*process, "process");
      if (const json::Value* lineage = process->find("lineage");
          lineage != nullptr && !lineage->is_null()) {
        if (!lineage->is_array()) {
          throw std::runtime_error("process.lineage must be an array");
        }
        for (const json::Value& item : lineage->as_array()) {
          event.lineage.push_back(process_from_json(item, "process.lineage"));
        }
      }
    }

    if (const json::Value* file = value.find("file"); file != nullptr && !file->is_null()) {
      event.file = file_from_json(*file);
    }
    if (const json::Value* network = value.find("network");
        network != nullptr && !network->is_null()) {
      event.network = network_from_json(*network);
    }
    if (const json::Value* agent = value.find("agent"); agent != nullptr && !agent->is_null()) {
      event.agent = agent_from_json(*agent);
    }

    if (const json::Value* result = value.find("result"); result != nullptr && !result->is_null()) {
      if (!result->is_object()) {
        throw std::runtime_error("event.result must be an object");
      }
      event.result.errno_value = to_i32(optional_int(*result, "errno", 0), "result.errno");
      if (const json::Value* exit_code = result->find("exit_code");
          exit_code != nullptr && !exit_code->is_null()) {
        event.result.exit_code = to_i32(exit_code->as_int64(), "result.exit_code");
      }
      event.result.outcome = optional_string(*result, "outcome").value_or("");
    }

    if (const json::Value* source = value.find("source"); source != nullptr && !source->is_null()) {
      if (!source->is_object()) {
        throw std::runtime_error("event.source must be an object");
      }
      if (const auto collector = optional_string(*source, "collector"); collector.has_value()) {
        const auto parsed = parse_collector(*collector);
        if (!parsed.has_value()) {
          throw std::runtime_error("unsupported source.collector: " + *collector);
        }
        event.source.collector = *parsed;
      }
      if (const auto phase = optional_string(*source, "phase"); phase.has_value()) {
        const auto parsed = parse_event_phase(*phase);
        if (!parsed.has_value()) {
          throw std::runtime_error("unsupported source.phase: " + *phase);
        }
        event.source.phase = *parsed;
      }
      event.source.client = optional_string(*source, "client").value_or("");
      event.source.native_event = optional_string(*source, "native_event").value_or("");
      event.source.source_sequence = optional_uint(*source, "source_sequence", 0);
      event.source.version = to_u32(optional_uint(*source, "version", 1), "source.version");
    }

    if (const json::Value* gap = value.find("gap"); gap != nullptr && !gap->is_null()) {
      if (!gap->is_object()) {
        throw std::runtime_error("event.gap must be an object");
      }
      event.gap.expected_source_sequence = optional_uint(*gap, "expected_source_sequence", 0);
      event.gap.received_source_sequence = optional_uint(*gap, "received_source_sequence", 0);
      event.gap.missing = optional_uint(*gap, "missing", 0);
    }

    if (const json::Value* authorization = value.find("authorization");
        authorization != nullptr && !authorization->is_null()) {
      if (!authorization->is_object()) {
        throw std::runtime_error("event.authorization must be an object");
      }
      event.authorization_decision = optional_string(*authorization, "decision").value_or("");
      event.authorization_rule_id = optional_string(*authorization, "rule_id").value_or("");
    }

    if (const json::Value* attributes = value.find("attributes");
        attributes != nullptr && !attributes->is_null()) {
      if (!attributes->is_object()) {
        throw std::runtime_error("event.attributes must be an object");
      }
      event.attributes = attributes->as_object();
    }

    return event;
  } catch (const std::exception& exception) {
    error = exception.what();
    return std::nullopt;
  }
}

std::optional<Event> event_from_json_line(std::string_view line, std::string& error) {
  try {
    const json::Value value = json::parse(line);
    return event_from_json(value, error);
  } catch (const std::exception& exception) {
    error = std::string("invalid JSON: ") + exception.what();
    return std::nullopt;
  }
}

}  // namespace agentlens
