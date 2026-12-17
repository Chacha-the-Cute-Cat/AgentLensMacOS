#include "agentlens/policy/policy_engine.hpp"

#include "agentlens/default_rules_generated.hpp"
#include "agentlens/event/event_json.hpp"
#include "agentlens/util/json.hpp"
#include "agentlens/util/strings.hpp"
#include "agentlens/version.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <fstream>
#include <limits>
#include <map>
#include <mutex>
#include <sstream>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>

namespace agentlens {
namespace {

constexpr std::size_t kMaxSequencePartialsPerRule = 1024;
constexpr double kDefaultSequenceWindowSeconds = 30.0;
constexpr double kMaximumSequenceWindowSeconds = 604800.0;  // 7 days

class RuleError : public std::runtime_error {
 public:
  explicit RuleError(const std::string& message) : std::runtime_error(message) {}
};

enum class RuleEffect { Alert, Allow, Deny };

enum class Field {
  ProcessPid,
  ProcessPpid,
  ProcessUid,
  ProcessGid,
  ProcessStartTimeNs,
  ProcessComm,
  ProcessExe,
  ProcessArgv,
  ProcessAuditToken,
  ProcessLineageDepth,
  SignatureTeamId,
  SignatureSigningId,
  SignatureCdhash,
  SignaturePlatformBinary,
  SignatureFlags,
  AgentPresent,
  AgentSessionId,
  AgentCorrelationId,
  AgentConversationId,
  AgentToolCallId,
  AgentToolName,
  AgentFramework,
  FilePath,
  FileOldPath,
  FileNewPath,
  FileVolumeId,
  FileInode,
  FileDevice,
  FileMode,
  FileUid,
  FileGid,
  FileFlags,
  FileOffset,
  FileLength,
  FilePathTruncated,
  FileHasStat,
  NetworkFamily,
  NetworkProtocol,
  NetworkLocalIp,
  NetworkLocalPort,
  NetworkRemoteIp,
  NetworkRemotePort,
  NetworkState,
  NetworkBytes,
  NetworkDnsName,
  ResultErrno,
  ResultExitCode,
  ResultOutcome,
  EventFlags,
  EventId,
  EventSequence,
  EventPhase,
  EventCollector,
  SourceClient,
  SourceNativeEvent,
  SourceSequence,
};

enum class FieldCategory { String, StringList, Bool, Int, UInt, OptionalInt };

enum class OpKind {
  Equals,
  NotEquals,
  Prefix,
  Suffix,
  Contains,
  In,
  NotIn,
  Exists,
  Gt,
  Gte,
  Lt,
  Lte,
};

using LiteralValue = std::variant<bool, int64_t, uint64_t, double, std::string>;
using FieldValue =
    std::variant<std::monostate, bool, int64_t, uint64_t, double, std::string,
                 std::vector<std::string>>;

struct Literal {
  LiteralValue value;
};

struct Operator {
  OpKind kind = OpKind::Equals;
  std::vector<Literal> literals;
};

struct Predicate {
  Field field = Field::EventSequence;
  std::vector<Operator> operators;
};

struct CompiledCondition {
  std::vector<EventType> event_types;
  std::vector<Predicate> predicates;
};

struct CompiledRule {
  std::string id;
  std::string name;
  std::string description;
  std::string severity;
  uint32_t version = 1;
  bool enabled = true;
  RuleEffect effect = RuleEffect::Alert;
  bool is_sequence = false;
  CompiledCondition single;
  std::vector<CompiledCondition> steps;
  uint64_t window_ns = static_cast<uint64_t>(kDefaultSequenceWindowSeconds * 1'000'000'000.0);
  std::vector<std::string> tags;
  std::vector<std::string> actions;
};

struct PartialMatch {
  std::size_t next_step = 1;
  ProcessKey root;
  uint64_t start_ns = 0;
  uint64_t deadline_ns = 0;
  std::vector<std::string> event_ids;
};

struct Numeric {
  enum class Kind { Signed, Unsigned, Double };
  Kind kind = Kind::Signed;
  int64_t signed_value = 0;
  uint64_t unsigned_value = 0;
  double double_value = 0.0;
};

std::string quote(const std::string& value) { return "`" + value + "`"; }

void validate_keys(const json::Value& object,
                   std::initializer_list<std::string_view> allowed_keys,
                   const std::string& context) {
  if (!object.is_object()) {
    throw RuleError(context + " must be an object");
  }
  for (const auto& entry : object.as_object()) {
    const std::string& key = entry.first;
    const bool allowed = std::any_of(
        allowed_keys.begin(), allowed_keys.end(),
        [&key](std::string_view candidate) { return candidate == key; });
    if (!allowed) {
      throw RuleError(context + " has unknown field " + quote(key));
    }
  }
}

std::string required_string(const json::Value& object, std::string_view key,
                            const std::string& context) {
  const json::Value* value = object.find(key);
  if (value == nullptr || !value->is_string()) {
    throw RuleError(context + "." + std::string(key) + " must be a string");
  }
  return value->as_string();
}

std::optional<std::string> optional_string(const json::Value& object, std::string_view key,
                                           const std::string& context) {
  const json::Value* value = object.find(key);
  if (value == nullptr || value->is_null()) {
    return std::nullopt;
  }
  if (!value->is_string()) {
    throw RuleError(context + "." + std::string(key) + " must be a string");
  }
  return value->as_string();
}

bool optional_bool(const json::Value& object, std::string_view key, bool fallback,
                   const std::string& context) {
  const json::Value* value = object.find(key);
  if (value == nullptr || value->is_null()) {
    return fallback;
  }
  if (!value->is_bool()) {
    throw RuleError(context + "." + std::string(key) + " must be a boolean");
  }
  return value->as_bool();
}

uint64_t optional_uint(const json::Value& object, std::string_view key, uint64_t fallback,
                       const std::string& context) {
  const json::Value* value = object.find(key);
  if (value == nullptr || value->is_null()) {
    return fallback;
  }
  try {
    return value->as_uint64();
  } catch (const std::exception&) {
    throw RuleError(context + "." + std::string(key) + " must be a non-negative integer");
  }
}

std::optional<Field> field_from_name(std::string_view name) {
  static const std::unordered_map<std::string_view, Field> kFields = {
      {"process.pid", Field::ProcessPid},
      {"process.ppid", Field::ProcessPpid},
      {"process.uid", Field::ProcessUid},
      {"process.gid", Field::ProcessGid},
      {"process.start_time_ns", Field::ProcessStartTimeNs},
      {"process.comm", Field::ProcessComm},
      {"process.exe", Field::ProcessExe},
      {"process.argv", Field::ProcessArgv},
      {"process.audit_token", Field::ProcessAuditToken},
      {"process.lineage_depth", Field::ProcessLineageDepth},
      {"process.signature.team_id", Field::SignatureTeamId},
      {"process.signature.signing_id", Field::SignatureSigningId},
      {"process.signature.cdhash", Field::SignatureCdhash},
      {"process.signature.platform_binary", Field::SignaturePlatformBinary},
      {"process.signature.flags", Field::SignatureFlags},
      {"agent.present", Field::AgentPresent},
      {"agent.session_id", Field::AgentSessionId},
      {"agent.correlation_id", Field::AgentCorrelationId},
      {"agent.conversation_id", Field::AgentConversationId},
      {"agent.tool_call_id", Field::AgentToolCallId},
      {"agent.tool_name", Field::AgentToolName},
      {"agent.framework", Field::AgentFramework},
      {"file.path", Field::FilePath},
      {"file.old_path", Field::FileOldPath},
      {"file.new_path", Field::FileNewPath},
      {"file.volume_id", Field::FileVolumeId},
      {"file.inode", Field::FileInode},
      {"file.device", Field::FileDevice},
      {"file.mode", Field::FileMode},
      {"file.uid", Field::FileUid},
      {"file.gid", Field::FileGid},
      {"file.flags", Field::FileFlags},
      {"file.offset", Field::FileOffset},
      {"file.length", Field::FileLength},
      {"file.path_truncated", Field::FilePathTruncated},
      {"file.has_stat", Field::FileHasStat},
      {"network.family", Field::NetworkFamily},
      {"network.protocol", Field::NetworkProtocol},
      {"network.local_ip", Field::NetworkLocalIp},
      {"network.local_port", Field::NetworkLocalPort},
      {"network.remote_ip", Field::NetworkRemoteIp},
      {"network.remote_port", Field::NetworkRemotePort},
      {"network.state", Field::NetworkState},
      {"network.bytes", Field::NetworkBytes},
      {"network.dns_name", Field::NetworkDnsName},
      {"result.errno", Field::ResultErrno},
      {"result.exit_code", Field::ResultExitCode},
      {"result.outcome", Field::ResultOutcome},
      {"event.flags", Field::EventFlags},
      {"event.id", Field::EventId},
      {"event.sequence", Field::EventSequence},
      {"event.phase", Field::EventPhase},
      {"event.collector", Field::EventCollector},
      {"source.client", Field::SourceClient},
      {"source.native_event", Field::SourceNativeEvent},
      {"source.source_sequence", Field::SourceSequence},
  };
  const auto it = kFields.find(name);
  if (it == kFields.end()) {
    return std::nullopt;
  }
  return it->second;
}

FieldCategory field_category(Field field) {
  switch (field) {
    case Field::ProcessArgv:
      return FieldCategory::StringList;
    case Field::AgentPresent:
    case Field::SignaturePlatformBinary:
    case Field::FilePathTruncated:
    case Field::FileHasStat:
      return FieldCategory::Bool;
    case Field::ProcessPid:
    case Field::ProcessPpid:
    case Field::ResultErrno:
      return FieldCategory::Int;
    case Field::ResultExitCode:
      return FieldCategory::OptionalInt;
    case Field::ProcessUid:
    case Field::ProcessGid:
    case Field::ProcessStartTimeNs:
    case Field::ProcessLineageDepth:
    case Field::SignatureFlags:
    case Field::AgentSessionId:
    case Field::AgentCorrelationId:
    case Field::AgentConversationId:
    case Field::AgentToolCallId:
    case Field::FileInode:
    case Field::FileDevice:
    case Field::FileMode:
    case Field::FileUid:
    case Field::FileGid:
    case Field::FileFlags:
    case Field::FileOffset:
    case Field::FileLength:
    case Field::NetworkLocalPort:
    case Field::NetworkRemotePort:
    case Field::NetworkBytes:
    case Field::EventFlags:
    case Field::EventSequence:
    case Field::SourceSequence:
      return FieldCategory::UInt;
    default:
      return FieldCategory::String;
  }
}

std::optional<OpKind> op_from_name(std::string_view name) {
  if (name == "equals") {
    return OpKind::Equals;
  }
  if (name == "not_equals") {
    return OpKind::NotEquals;
  }
  if (name == "prefix") {
    return OpKind::Prefix;
  }
  if (name == "suffix") {
    return OpKind::Suffix;
  }
  if (name == "contains") {
    return OpKind::Contains;
  }
  if (name == "in") {
    return OpKind::In;
  }
  if (name == "not_in") {
    return OpKind::NotIn;
  }
  if (name == "exists") {
    return OpKind::Exists;
  }
  if (name == "gt") {
    return OpKind::Gt;
  }
  if (name == "gte") {
    return OpKind::Gte;
  }
  if (name == "lt") {
    return OpKind::Lt;
  }
  if (name == "lte") {
    return OpKind::Lte;
  }
  return std::nullopt;
}

Literal literal_from_json(const json::Value& value, const std::string& context) {
  if (value.is_bool()) {
    return Literal{value.as_bool()};
  }
  if (value.is_int()) {
    return Literal{value.as_int64()};
  }
  if (value.is_uint()) {
    return Literal{value.as_uint64()};
  }
  if (value.is_double()) {
    return Literal{value.as_double()};
  }
  if (value.is_string()) {
    return Literal{value.as_string()};
  }
  throw RuleError(context + " values must be booleans, numbers, or strings");
}

std::vector<Literal> literals_from_json(const json::Value& value, const std::string& context) {
  std::vector<Literal> literals;
  if (value.is_array()) {
    if (value.as_array().empty()) {
      throw RuleError(context + " must contain at least one value");
    }
    for (const json::Value& item : value.as_array()) {
      literals.push_back(literal_from_json(item, context));
    }
  } else {
    literals.push_back(literal_from_json(value, context));
  }
  return literals;
}

bool is_string_literal(const Literal& literal) {
  return std::holds_alternative<std::string>(literal.value);
}

bool is_number_literal(const Literal& literal) {
  return std::holds_alternative<int64_t>(literal.value) ||
         std::holds_alternative<uint64_t>(literal.value) ||
         std::holds_alternative<double>(literal.value);
}

bool is_bool_literal(const Literal& literal) {
  return std::holds_alternative<bool>(literal.value);
}

Operator parse_operator(std::string_view op_name, const json::Value& raw,
                        Field field, const std::string& context) {
  const auto kind = op_from_name(op_name);
  if (!kind.has_value()) {
    throw RuleError(context + " uses unsupported operator " + quote(std::string(op_name)));
  }

  Operator op;
  op.kind = *kind;
  op.literals = literals_from_json(raw, context);
  const FieldCategory category = field_category(field);

  if (op.kind == OpKind::Exists) {
    if (op.literals.size() != 1 || !is_bool_literal(op.literals.front())) {
      throw RuleError(context + " with `exists` requires a boolean");
    }
    return op;
  }

  const bool string_operator = op.kind == OpKind::Prefix || op.kind == OpKind::Suffix ||
                               op.kind == OpKind::Contains;
  const bool ordering_operator = op.kind == OpKind::Gt || op.kind == OpKind::Gte ||
                                 op.kind == OpKind::Lt || op.kind == OpKind::Lte;
  const bool membership_operator = op.kind == OpKind::Equals || op.kind == OpKind::NotEquals ||
                                   op.kind == OpKind::In || op.kind == OpKind::NotIn;

  if (string_operator || ordering_operator) {
    if (category == FieldCategory::String || category == FieldCategory::StringList) {
      if (!string_operator) {
        throw RuleError(context + " numeric operator is not valid for a string field");
      }
    } else if (category == FieldCategory::Int || category == FieldCategory::UInt ||
               category == FieldCategory::OptionalInt) {
      if (!ordering_operator) {
        throw RuleError(context + " string operator is not valid for a numeric field");
      }
    } else {
      throw RuleError(context + " operator is not valid for a boolean field");
    }
  }

  for (const Literal& literal : op.literals) {
    switch (category) {
      case FieldCategory::String:
      case FieldCategory::StringList:
        if (!is_string_literal(literal)) {
          throw RuleError(context + " requires string literal values");
        }
        break;
      case FieldCategory::Bool:
        if (!membership_operator || !is_bool_literal(literal)) {
          throw RuleError(context + " requires boolean literal values and a membership operator");
        }
        break;
      case FieldCategory::Int:
      case FieldCategory::UInt:
      case FieldCategory::OptionalInt:
        if (!is_number_literal(literal)) {
          throw RuleError(context + " requires numeric literal values");
        }
        break;
    }
  }
  return op;
}

std::vector<EventType> parse_event_types(const json::Value& value, const std::string& context) {
  std::vector<EventType> event_types;
  auto add_one = [&](const json::Value& item) {
    if (!item.is_string()) {
      throw RuleError(context + " must be an event name or an array of event names");
    }
    const auto parsed = parse_event_type(item.as_string());
    if (!parsed.has_value()) {
      throw RuleError(context + " contains unsupported event " + quote(item.as_string()));
    }
    if (std::find(event_types.begin(), event_types.end(), *parsed) == event_types.end()) {
      event_types.push_back(*parsed);
    }
  };

  if (value.is_array()) {
    if (value.as_array().empty()) {
      throw RuleError(context + " must not be empty");
    }
    for (const json::Value& item : value.as_array()) {
      add_one(item);
    }
  } else {
    add_one(value);
  }
  return event_types;
}

CompiledCondition parse_condition(const json::Value& value, const std::string& context) {
  validate_keys(value, {"event", "where"}, context);
  const json::Value* event_value = value.find("event");
  if (event_value == nullptr) {
    throw RuleError(context + ".event is required");
  }

  CompiledCondition condition;
  condition.event_types = parse_event_types(*event_value, context + ".event");

  const json::Value* where = value.find("where");
  if (where == nullptr || where->is_null()) {
    return condition;
  }
  if (!where->is_object()) {
    throw RuleError(context + ".where must be an object");
  }

  for (const auto& [field_name, spec] : where->as_object()) {
    const auto field = field_from_name(field_name);
    if (!field.has_value()) {
      throw RuleError(context + ".where uses unsupported field " + quote(field_name));
    }
    if (!spec.is_object() || spec.as_object().empty()) {
      throw RuleError(context + ".where." + field_name +
                      " must be an object containing at least one operator");
    }

    Predicate predicate;
    predicate.field = *field;
    for (const auto& [op_name, raw] : spec.as_object()) {
      predicate.operators.push_back(parse_operator(
          op_name, raw, *field,
          context + ".where." + field_name + "." + op_name));
    }
    condition.predicates.push_back(std::move(predicate));
  }
  return condition;
}

void validate_rule_id(const std::string& id, const std::string& context) {
  if (id.empty() || id.size() > 128) {
    throw RuleError(context + ".id must be between 1 and 128 characters");
  }
  for (const char ch : id) {
    const bool allowed = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                         (ch >= '0' && ch <= '9') || ch == '_' || ch == '.' || ch == '-';
    if (!allowed) {
      throw RuleError(context + ".id contains unsupported character in " + quote(id));
    }
  }
}

RuleEffect parse_effect(const std::string& value, const std::string& context) {
  if (value == "alert") {
    return RuleEffect::Alert;
  }
  if (value == "deny") {
    return RuleEffect::Deny;
  }
  if (value == "allow") {
    return RuleEffect::Allow;
  }
  throw RuleError(context + ".effect must be one of alert, allow, or deny");
}

std::string parse_severity(const std::string& value, const std::string& context) {
  static const std::vector<std::string> kSeverities = {"info", "low", "medium", "high",
                                                       "critical"};
  if (std::find(kSeverities.begin(), kSeverities.end(), value) == kSeverities.end()) {
    throw RuleError(context + ".severity must be one of info, low, medium, high, or critical");
  }
  return value;
}

std::vector<std::string> parse_string_array(const json::Value& value,
                                            const std::string& context) {
  if (!value.is_array()) {
    throw RuleError(context + " must be an array of strings");
  }
  std::vector<std::string> output;
  for (const json::Value& item : value.as_array()) {
    if (!item.is_string()) {
      throw RuleError(context + " must contain only strings");
    }
    output.push_back(item.as_string());
  }
  return output;
}

void append_unique(std::vector<std::string>& target, const std::string& value) {
  if (std::find(target.begin(), target.end(), value) == target.end()) {
    target.push_back(value);
  }
}

CompiledRule parse_rule(const json::Value& value, const std::string& context) {
  validate_keys(value,
                {"id", "name", "description", "enabled", "severity", "version", "effect",
                 "match", "sequence", "window_seconds", "actions", "tags"},
                context);

  CompiledRule rule;
  rule.id = required_string(value, "id", context);
  validate_rule_id(rule.id, context);
  const std::string rule_context = context + " (id=" + rule.id + ")";

  rule.name = optional_string(value, "name", rule_context).value_or(rule.id);
  rule.description = optional_string(value, "description", rule_context).value_or("");
  rule.enabled = optional_bool(value, "enabled", true, rule_context);
  rule.severity = parse_severity(
      optional_string(value, "severity", rule_context).value_or("medium"), rule_context);
  rule.effect = parse_effect(
      optional_string(value, "effect", rule_context).value_or("alert"), rule_context);

  const uint64_t version = optional_uint(value, "version", 1, rule_context);
  if (version == 0 || version > std::numeric_limits<uint32_t>::max()) {
    throw RuleError(rule_context + ".version must be between 1 and 4294967295");
  }
  rule.version = static_cast<uint32_t>(version);

  const json::Value* match = value.find("match");
  const json::Value* sequence = value.find("sequence");
  const json::Value* window = value.find("window_seconds");
  const bool has_match = match != nullptr && !match->is_null();
  const bool has_sequence = sequence != nullptr && !sequence->is_null();
  if (has_match == has_sequence) {
    throw RuleError(rule_context + " must define exactly one of `match` or `sequence`");
  }
  if (has_match && window != nullptr && !window->is_null()) {
    throw RuleError(rule_context + ".window_seconds is only valid with `sequence`");
  }
  if (rule.effect != RuleEffect::Alert && has_sequence) {
    throw RuleError(rule_context + ": authorization rules cannot use `sequence`");
  }

  if (has_match) {
    rule.single = parse_condition(*match, rule_context + ".match");
  } else {
    rule.is_sequence = true;
    if (!sequence->is_array() || sequence->as_array().size() < 2) {
      throw RuleError(rule_context + ".sequence must contain at least two steps");
    }
    for (std::size_t i = 0; i < sequence->as_array().size(); ++i) {
      rule.steps.push_back(parse_condition(
          sequence->as_array()[i],
          rule_context + ".sequence[" + std::to_string(i) + "]"));
    }
    double seconds = kDefaultSequenceWindowSeconds;
    if (window != nullptr && !window->is_null()) {
      if (!window->is_number()) {
        throw RuleError(rule_context + ".window_seconds must be a number");
      }
      seconds = window->as_double();
    }
    if (!std::isfinite(seconds) || seconds <= 0.0 ||
        seconds > kMaximumSequenceWindowSeconds) {
      throw RuleError(rule_context +
                      ".window_seconds must be greater than 0 and at most 604800");
    }
    rule.window_ns = static_cast<uint64_t>(seconds * 1'000'000'000.0);
  }

  if (const json::Value* actions = value.find("actions");
      actions != nullptr && !actions->is_null()) {
    rule.actions = parse_string_array(*actions, rule_context + ".actions");
    for (const std::string& action : rule.actions) {
      if (action == "alert" || action == "log" || action == "allow" || action == "deny") {
        if (rule.effect == RuleEffect::Alert && (action == "allow" || action == "deny")) {
          throw RuleError(rule_context + ": alert rule cannot declare `" + action + "` action");
        }
        if (rule.effect == RuleEffect::Deny && (action == "alert" || action == "allow")) {
          throw RuleError(rule_context + ": deny rule cannot declare `" + action + "` action");
        }
        if (rule.effect == RuleEffect::Allow && (action == "alert" || action == "deny")) {
          throw RuleError(rule_context + ": allow rule cannot declare `" + action + "` action");
        }
      } else if (starts_with(action, "tag:") && action.size() > 4) {
        append_unique(rule.tags, action.substr(4));
      } else {
        throw RuleError(rule_context + ".actions contains unsupported action " + quote(action));
      }
    }
  }

  if (const json::Value* tags = value.find("tags"); tags != nullptr && !tags->is_null()) {
    for (const std::string& tag : parse_string_array(*tags, rule_context + ".tags")) {
      if (tag.empty()) {
        throw RuleError(rule_context + ".tags must not contain empty strings");
      }
      append_unique(rule.tags, tag);
    }
  }

  return rule;
}

std::vector<CompiledRule> parse_rules_document(std::string_view document) {
  json::Value root;
  try {
    root = json::parse(document);
  } catch (const json::ParseError& error) {
    throw RuleError(std::string("invalid JSON: ") + error.what());
  }

  validate_keys(root, {"schema", "version", "rules"}, "rules document");
  if (const json::Value* schema = root.find("schema"); schema != nullptr && !schema->is_null()) {
    if (!schema->is_string() || schema->as_string() != kRulesSchema) {
      throw RuleError("unsupported rules schema (expected " + std::string(kRulesSchema) + ")");
    }
  }
  const uint64_t document_version = optional_uint(root, "version", 1, "rules document");
  if (document_version != 1) {
    throw RuleError("unsupported rules document version " + std::to_string(document_version));
  }

  const json::Value* rules_value = root.find("rules");
  if (rules_value == nullptr || !rules_value->is_array()) {
    throw RuleError("rules document must contain a `rules` array");
  }

  std::vector<CompiledRule> rules;
  std::unordered_set<std::string> ids;
  for (std::size_t i = 0; i < rules_value->as_array().size(); ++i) {
    CompiledRule rule = parse_rule(rules_value->as_array()[i],
                                   "rules[" + std::to_string(i) + "]");
    if (!ids.insert(rule.id).second) {
      throw RuleError("duplicate rule id " + quote(rule.id));
    }
    rules.push_back(std::move(rule));
  }
  return rules;
}

FieldValue string_value_or_missing(const std::string& value) {
  if (value.empty()) {
    return std::monostate{};
  }
  return value;
}

FieldValue resolve_field(const Event& event, Field field) {
  switch (field) {
    case Field::ProcessPid:
      return static_cast<int64_t>(event.process.pid);
    case Field::ProcessPpid:
      return static_cast<int64_t>(event.process.ppid);
    case Field::ProcessUid:
      return static_cast<uint64_t>(event.process.uid);
    case Field::ProcessGid:
      return static_cast<uint64_t>(event.process.gid);
    case Field::ProcessStartTimeNs:
      return event.process.start_time_ns;
    case Field::ProcessComm:
      return string_value_or_missing(event.process.comm);
    case Field::ProcessExe:
      return string_value_or_missing(event.process.exe);
    case Field::ProcessArgv:
      return event.process.argv;
    case Field::ProcessAuditToken: {
      const std::string token = format_audit_token(event.process);
      return string_value_or_missing(token);
    }
    case Field::ProcessLineageDepth:
      return static_cast<uint64_t>(event.lineage.size());
    case Field::SignatureTeamId:
      return string_value_or_missing(event.process.signature.team_id);
    case Field::SignatureSigningId:
      return string_value_or_missing(event.process.signature.signing_id);
    case Field::SignatureCdhash:
      return string_value_or_missing(event.process.signature.cdhash);
    case Field::SignaturePlatformBinary:
      return event.process.signature.platform_binary;
    case Field::SignatureFlags:
      return static_cast<uint64_t>(event.process.signature.flags);

    case Field::AgentPresent:
      return event.agent.has_value() && !event.agent->empty();
    case Field::AgentSessionId:
      if (event.agent.has_value() && event.agent->session_id.has_value()) {
        return *event.agent->session_id;
      }
      return std::monostate{};
    case Field::AgentCorrelationId:
      if (event.agent.has_value() && event.agent->correlation_id.has_value()) {
        return *event.agent->correlation_id;
      }
      return std::monostate{};
    case Field::AgentConversationId:
      if (event.agent.has_value() && event.agent->conversation_id.has_value()) {
        return *event.agent->conversation_id;
      }
      return std::monostate{};
    case Field::AgentToolCallId:
      if (event.agent.has_value() && event.agent->tool_call_id.has_value()) {
        return *event.agent->tool_call_id;
      }
      return std::monostate{};
    case Field::AgentToolName:
      return event.agent.has_value() ? string_value_or_missing(event.agent->tool_name)
                                     : FieldValue{std::monostate{}};
    case Field::AgentFramework:
      return event.agent.has_value() ? string_value_or_missing(event.agent->framework)
                                     : FieldValue{std::monostate{}};

    case Field::FilePath:
      return event.file.has_value() ? string_value_or_missing(event.file->path)
                                    : FieldValue{std::monostate{}};
    case Field::FileOldPath:
      return event.file.has_value() ? string_value_or_missing(event.file->old_path)
                                    : FieldValue{std::monostate{}};
    case Field::FileNewPath:
      return event.file.has_value() ? string_value_or_missing(event.file->new_path)
                                    : FieldValue{std::monostate{}};
    case Field::FileVolumeId:
      return event.file.has_value() ? string_value_or_missing(event.file->volume_id)
                                    : FieldValue{std::monostate{}};
    case Field::FileInode:
      return event.file.has_value() ? FieldValue{event.file->inode}
                                    : FieldValue{std::monostate{}};
    case Field::FileDevice:
      return event.file.has_value() ? FieldValue{event.file->device}
                                    : FieldValue{std::monostate{}};
    case Field::FileMode:
      return event.file.has_value() ? FieldValue{static_cast<uint64_t>(event.file->mode)}
                                    : FieldValue{std::monostate{}};
    case Field::FileUid:
      return event.file.has_value() ? FieldValue{static_cast<uint64_t>(event.file->uid)}
                                    : FieldValue{std::monostate{}};
    case Field::FileGid:
      return event.file.has_value() ? FieldValue{static_cast<uint64_t>(event.file->gid)}
                                    : FieldValue{std::monostate{}};
    case Field::FileFlags:
      return event.file.has_value() ? FieldValue{event.file->flags}
                                    : FieldValue{std::monostate{}};
    case Field::FileOffset:
      return event.file.has_value() ? FieldValue{event.file->offset}
                                    : FieldValue{std::monostate{}};
    case Field::FileLength:
      return event.file.has_value() ? FieldValue{event.file->length}
                                    : FieldValue{std::monostate{}};
    case Field::FilePathTruncated:
      return event.file.has_value() ? FieldValue{event.file->path_truncated}
                                    : FieldValue{std::monostate{}};
    case Field::FileHasStat:
      return event.file.has_value() ? FieldValue{event.file->has_stat}
                                    : FieldValue{std::monostate{}};

    case Field::NetworkFamily:
      return event.network.has_value() ? string_value_or_missing(event.network->family)
                                       : FieldValue{std::monostate{}};
    case Field::NetworkProtocol:
      return event.network.has_value() ? string_value_or_missing(event.network->protocol)
                                       : FieldValue{std::monostate{}};
    case Field::NetworkLocalIp:
      return event.network.has_value() ? string_value_or_missing(event.network->local_ip)
                                       : FieldValue{std::monostate{}};
    case Field::NetworkLocalPort:
      return event.network.has_value()
                 ? FieldValue{static_cast<uint64_t>(event.network->local_port)}
                 : FieldValue{std::monostate{}};
    case Field::NetworkRemoteIp:
      return event.network.has_value() ? string_value_or_missing(event.network->remote_ip)
                                       : FieldValue{std::monostate{}};
    case Field::NetworkRemotePort:
      return event.network.has_value()
                 ? FieldValue{static_cast<uint64_t>(event.network->remote_port)}
                 : FieldValue{std::monostate{}};
    case Field::NetworkState:
      return event.network.has_value() ? string_value_or_missing(event.network->state)
                                       : FieldValue{std::monostate{}};
    case Field::NetworkBytes:
      return event.network.has_value() ? FieldValue{event.network->bytes}
                                       : FieldValue{std::monostate{}};
    case Field::NetworkDnsName:
      return event.network.has_value() ? string_value_or_missing(event.network->dns_name)
                                       : FieldValue{std::monostate{}};

    case Field::ResultErrno:
      return static_cast<int64_t>(event.result.errno_value);
    case Field::ResultExitCode:
      return event.result.exit_code.has_value()
                 ? FieldValue{static_cast<int64_t>(*event.result.exit_code)}
                 : FieldValue{std::monostate{}};
    case Field::ResultOutcome:
      return string_value_or_missing(event.result.outcome);

    case Field::EventFlags:
      return static_cast<uint64_t>(event.flags);
    case Field::EventId:
      return event.event_id;
    case Field::EventSequence:
      return event.sequence;
    case Field::EventPhase:
      return std::string(event_phase_name(event.source.phase));
    case Field::EventCollector:
      return std::string(collector_name(event.source.collector));

    case Field::SourceClient:
      return string_value_or_missing(event.source.client);
    case Field::SourceNativeEvent:
      return string_value_or_missing(event.source.native_event);
    case Field::SourceSequence:
      return event.source.source_sequence;
  }
  return std::monostate{};
}

std::optional<Numeric> numeric_from_field(const FieldValue& value) {
  if (const auto* signed_value = std::get_if<int64_t>(&value)) {
    return Numeric{Numeric::Kind::Signed, *signed_value, 0, 0.0};
  }
  if (const auto* unsigned_value = std::get_if<uint64_t>(&value)) {
    return Numeric{Numeric::Kind::Unsigned, 0, *unsigned_value, 0.0};
  }
  if (const auto* double_value = std::get_if<double>(&value)) {
    return Numeric{Numeric::Kind::Double, 0, 0, *double_value};
  }
  return std::nullopt;
}

std::optional<Numeric> numeric_from_literal(const Literal& literal) {
  if (const auto* signed_value = std::get_if<int64_t>(&literal.value)) {
    return Numeric{Numeric::Kind::Signed, *signed_value, 0, 0.0};
  }
  if (const auto* unsigned_value = std::get_if<uint64_t>(&literal.value)) {
    return Numeric{Numeric::Kind::Unsigned, 0, *unsigned_value, 0.0};
  }
  if (const auto* double_value = std::get_if<double>(&literal.value)) {
    return Numeric{Numeric::Kind::Double, 0, 0, *double_value};
  }
  return std::nullopt;
}

long double to_long_double(const Numeric& value) {
  switch (value.kind) {
    case Numeric::Kind::Signed:
      return static_cast<long double>(value.signed_value);
    case Numeric::Kind::Unsigned:
      return static_cast<long double>(value.unsigned_value);
    case Numeric::Kind::Double:
      return static_cast<long double>(value.double_value);
  }
  return 0.0L;
}

int compare_numeric(const Numeric& left, const Numeric& right) {
  if (left.kind != Numeric::Kind::Double && right.kind != Numeric::Kind::Double) {
    if (left.kind == Numeric::Kind::Signed && right.kind == Numeric::Kind::Signed) {
      return left.signed_value < right.signed_value
                 ? -1
                 : (left.signed_value > right.signed_value ? 1 : 0);
    }
    if (left.kind == Numeric::Kind::Unsigned && right.kind == Numeric::Kind::Unsigned) {
      return left.unsigned_value < right.unsigned_value
                 ? -1
                 : (left.unsigned_value > right.unsigned_value ? 1 : 0);
    }
    if (left.kind == Numeric::Kind::Signed) {
      if (left.signed_value < 0) {
        return -1;
      }
      const uint64_t converted = static_cast<uint64_t>(left.signed_value);
      return converted < right.unsigned_value ? -1
                                              : (converted > right.unsigned_value ? 1 : 0);
    }
    if (right.signed_value < 0) {
      return 1;
    }
    const uint64_t converted = static_cast<uint64_t>(right.signed_value);
    return left.unsigned_value < converted ? -1 : (left.unsigned_value > converted ? 1 : 0);
  }

  const long double left_value = to_long_double(left);
  const long double right_value = to_long_double(right);
  return left_value < right_value ? -1 : (left_value > right_value ? 1 : 0);
}

bool string_scalar_operator(OpKind kind, std::string_view value,
                            const std::vector<Literal>& literals) {
  auto any = [&](auto predicate) {
    return std::any_of(literals.begin(), literals.end(), [&](const Literal& literal) {
      const auto* string_literal = std::get_if<std::string>(&literal.value);
      return string_literal != nullptr && predicate(*string_literal);
    });
  };
  switch (kind) {
    case OpKind::Equals:
    case OpKind::In:
      return any([value](const std::string& literal) { return literal == value; });
    case OpKind::NotEquals:
    case OpKind::NotIn:
      return !any([value](const std::string& literal) { return literal == value; });
    case OpKind::Prefix:
      return any([value](const std::string& literal) { return starts_with(value, literal); });
    case OpKind::Suffix:
      return any([value](const std::string& literal) { return ends_with(value, literal); });
    case OpKind::Contains:
      return any([value](const std::string& literal) {
        return value.find(literal) != std::string_view::npos;
      });
    default:
      return false;
  }
}

bool evaluate_operator(const FieldValue& value, const Operator& op) {
  if (op.kind == OpKind::Exists) {
    const auto* expected = std::get_if<bool>(&op.literals.front().value);
    if (expected == nullptr) {
      return false;
    }
    return !std::holds_alternative<std::monostate>(value) == *expected;
  }

  if (std::holds_alternative<std::monostate>(value)) {
    return false;
  }

  if (const auto* string_value = std::get_if<std::string>(&value)) {
    return string_scalar_operator(op.kind, *string_value, op.literals);
  }

  if (const auto* string_list = std::get_if<std::vector<std::string>>(&value)) {
    switch (op.kind) {
      case OpKind::NotEquals:
      case OpKind::NotIn:
        for (const std::string& item : *string_list) {
          if (string_scalar_operator(OpKind::Equals, item, op.literals)) {
            return false;
          }
        }
        return true;
      default:
        for (const std::string& item : *string_list) {
          if (string_scalar_operator(op.kind, item, op.literals)) {
            return true;
          }
        }
        return false;
    }
  }

  if (const auto* bool_value = std::get_if<bool>(&value)) {
    if (op.kind != OpKind::Equals && op.kind != OpKind::NotEquals && op.kind != OpKind::In &&
        op.kind != OpKind::NotIn) {
      return false;
    }
    const bool any_equal = std::any_of(
        op.literals.begin(), op.literals.end(), [&](const Literal& literal) {
          const auto* literal_bool = std::get_if<bool>(&literal.value);
          return literal_bool != nullptr && *literal_bool == *bool_value;
        });
    if (op.kind == OpKind::Equals || op.kind == OpKind::In) {
      return any_equal;
    }
    return !any_equal;
  }

  const auto field_number = numeric_from_field(value);
  if (!field_number.has_value()) {
    return false;
  }

  switch (op.kind) {
    case OpKind::Equals:
    case OpKind::In:
      for (const Literal& literal : op.literals) {
        const auto literal_number = numeric_from_literal(literal);
        if (literal_number.has_value() && compare_numeric(*field_number, *literal_number) == 0) {
          return true;
        }
      }
      return false;
    case OpKind::NotEquals:
    case OpKind::NotIn:
      for (const Literal& literal : op.literals) {
        const auto literal_number = numeric_from_literal(literal);
        if (literal_number.has_value() && compare_numeric(*field_number, *literal_number) == 0) {
          return false;
        }
      }
      return true;
    case OpKind::Gt:
    case OpKind::Gte:
    case OpKind::Lt:
    case OpKind::Lte:
      for (const Literal& literal : op.literals) {
        const auto literal_number = numeric_from_literal(literal);
        if (!literal_number.has_value()) {
          continue;
        }
        const int comparison = compare_numeric(*field_number, *literal_number);
        if ((op.kind == OpKind::Gt && comparison > 0) ||
            (op.kind == OpKind::Gte && comparison >= 0) ||
            (op.kind == OpKind::Lt && comparison < 0) ||
            (op.kind == OpKind::Lte && comparison <= 0)) {
          return true;
        }
      }
      return false;
    default:
      return false;
  }
}

bool condition_matches(const CompiledCondition& condition, const Event& event) {
  if (std::find(condition.event_types.begin(), condition.event_types.end(), event.type) ==
      condition.event_types.end()) {
    return false;
  }
  for (const Predicate& predicate : condition.predicates) {
    const FieldValue value = resolve_field(event, predicate.field);
    const bool matched = std::any_of(
        predicate.operators.begin(), predicate.operators.end(),
        [&value](const Operator& op) { return evaluate_operator(value, op); });
    if (!matched) {
      return false;
    }
  }
  return true;
}

AlertMatch make_alert_match(const CompiledRule& rule, std::vector<std::string> related = {}) {
  AlertMatch match;
  match.rule_id = rule.id;
  match.rule_name = rule.name;
  match.description = rule.description;
  match.severity = rule.severity;
  match.rule_version = rule.version;
  match.tags = rule.tags;
  match.related_event_ids = std::move(related);
  return match;
}

}  // namespace

struct PolicyEngine::Impl {
  std::vector<CompiledRule> rules;
  std::vector<std::vector<PartialMatch>> sequence_partials;
  bool has_authorization_rules = false;
  mutable std::mutex detection_mutex;

  explicit Impl(std::vector<CompiledRule> parsed_rules)
      : rules(std::move(parsed_rules)), sequence_partials(rules.size()) {
    has_authorization_rules = std::any_of(
        rules.begin(), rules.end(), [](const CompiledRule& rule) {
          return rule.enabled && (rule.effect == RuleEffect::Deny || rule.effect == RuleEffect::Allow);
        });
  }

  std::vector<AlertMatch> evaluate_detection(const Event& event,
                                             const ProcessLineage& lineage) {
    std::lock_guard lock(detection_mutex);
    std::vector<AlertMatch> matches;
    const uint64_t now =
        event.time.monotonic_ns != 0 ? event.time.monotonic_ns : event.time.realtime_ns;
    const ProcessKey root = lineage.root_of(event.process.process_key());

    for (std::size_t rule_index = 0; rule_index < rules.size(); ++rule_index) {
      const CompiledRule& rule = rules[rule_index];
      if (!rule.enabled || rule.effect != RuleEffect::Alert) {
        continue;
      }

      if (!rule.is_sequence) {
        if (condition_matches(rule.single, event)) {
          matches.push_back(make_alert_match(rule));
        }
        continue;
      }

      auto& partials = sequence_partials[rule_index];
      bool completed = false;

      for (auto it = partials.begin(); it != partials.end();) {
        PartialMatch& partial = *it;
        if (now != 0 && now > partial.deadline_ns) {
          it = partials.erase(it);
          continue;
        }
        if (partial.root != root) {
          ++it;
          continue;
        }
        if (partial.next_step >= rule.steps.size()) {
          it = partials.erase(it);
          continue;
        }

        if (condition_matches(rule.steps[partial.next_step], event)) {
          if (partial.next_step + 1 == rule.steps.size()) {
            matches.push_back(make_alert_match(rule, partial.event_ids));
            it = partials.erase(it);
            completed = true;
            break;
          }
          partial.event_ids.push_back(event.event_id);
          ++partial.next_step;
        }
        ++it;
      }

      (void)completed;
      if (condition_matches(rule.steps.front(), event)) {
        if (partials.size() >= kMaxSequencePartialsPerRule) {
          partials.erase(partials.begin());
        }
        PartialMatch partial;
        partial.next_step = 1;
        partial.root = root;
        partial.start_ns = now;
        partial.deadline_ns =
            now > std::numeric_limits<uint64_t>::max() - rule.window_ns
                ? std::numeric_limits<uint64_t>::max()
                : now + rule.window_ns;
        partial.event_ids.push_back(event.event_id);
        partials.push_back(std::move(partial));
      }
    }
    return matches;
  }
};

PolicyEngine::PolicyEngine() = default;
PolicyEngine::~PolicyEngine() = default;
PolicyEngine::PolicyEngine(PolicyEngine&&) noexcept = default;
PolicyEngine& PolicyEngine::operator=(PolicyEngine&&) noexcept = default;
PolicyEngine::PolicyEngine(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

std::optional<PolicyEngine> PolicyEngine::load_default(std::string& error) {
  return load_from_json(detail::kDefaultRulesJson, error);
}

std::optional<PolicyEngine> PolicyEngine::load_from_file(const std::filesystem::path& path,
                                                         std::string& error) {
  std::ifstream input(path);
  if (!input) {
    error = "failed to open rules file: " + path.string();
    return std::nullopt;
  }
  std::ostringstream buffer;
  buffer << input.rdbuf();
  if (!input.good() && !input.eof()) {
    error = "failed to read rules file: " + path.string();
    return std::nullopt;
  }
  auto engine = load_from_json(buffer.str(), error);
  if (!engine.has_value() && !error.empty()) {
    error = path.string() + ": " + error;
  }
  return engine;
}

std::optional<PolicyEngine> PolicyEngine::load_from_json(std::string_view document,
                                                         std::string& error) {
  try {
    return PolicyEngine(std::make_unique<Impl>(parse_rules_document(document)));
  } catch (const std::exception& exception) {
    error = exception.what();
    return std::nullopt;
  }
}

AuthorizationVerdict PolicyEngine::evaluate_authorization(const Event& event) const {
  AuthorizationVerdict verdict;
  if (!impl_) {
    return verdict;
  }

  // Deny rules always take precedence over allow rules.
  for (const CompiledRule& rule : impl_->rules) {
    if (!rule.enabled || rule.effect != RuleEffect::Deny || rule.is_sequence) {
      continue;
    }
    if (condition_matches(rule.single, event)) {
      verdict.decision = AuthorizationDecision::Deny;
      verdict.matched = true;
      verdict.rule_id = rule.id;
      verdict.reason = rule.description.empty() ? rule.name : rule.description;
      return verdict;
    }
  }

  for (const CompiledRule& rule : impl_->rules) {
    if (!rule.enabled || rule.effect != RuleEffect::Allow || rule.is_sequence) {
      continue;
    }
    if (condition_matches(rule.single, event)) {
      verdict.decision = AuthorizationDecision::Allow;
      verdict.matched = true;
      verdict.rule_id = rule.id;
      verdict.reason = rule.description.empty() ? rule.name : rule.description;
      return verdict;
    }
  }

  verdict.decision = AuthorizationDecision::Allow;
  verdict.matched = false;
  verdict.reason = "default allow";
  return verdict;
}

std::vector<AlertMatch> PolicyEngine::evaluate_detection(const Event& event,
                                                         const ProcessLineage& lineage) {
  if (!impl_) {
    return {};
  }
  return impl_->evaluate_detection(event, lineage);
}

std::size_t PolicyEngine::rule_count() const noexcept {
  return impl_ ? impl_->rules.size() : 0;
}

std::size_t PolicyEngine::enabled_rule_count() const noexcept {
  if (!impl_) {
    return 0;
  }
  return static_cast<std::size_t>(std::count_if(
      impl_->rules.begin(), impl_->rules.end(),
      [](const CompiledRule& rule) { return rule.enabled; }));
}

std::vector<std::string> PolicyEngine::rule_ids() const {
  std::vector<std::string> ids;
  if (!impl_) {
    return ids;
  }
  ids.reserve(impl_->rules.size());
  for (const CompiledRule& rule : impl_->rules) {
    ids.push_back(rule.id);
  }
  return ids;
}

bool PolicyEngine::has_authorization_rules() const noexcept {
  return impl_ && impl_->has_authorization_rules;
}

}  // namespace agentlens
