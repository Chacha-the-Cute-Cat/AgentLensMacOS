#pragma once

#include "agentlens/util/json.hpp"
#include "agentlens/util/time.hpp"

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace agentlens {

enum class EventType {
  Unknown,
  ProcessExec,
  ProcessFork,
  ProcessExit,
  ProcessSignal,
  FileOpen,
  FileCreate,
  FileWrite,
  FileRename,
  FileDelete,
  FileTruncate,
  FileMount,
  NetworkConnect,
  NetworkFlowState,
  NetworkDnsQuery,
  TelemetryGap,
};

[[nodiscard]] std::string_view event_type_name(EventType type) noexcept;
[[nodiscard]] std::optional<EventType> parse_event_type(std::string_view name) noexcept;

enum class EventPhase { Notification, Authorization };

[[nodiscard]] std::string_view event_phase_name(EventPhase phase) noexcept;
[[nodiscard]] std::optional<EventPhase> parse_event_phase(std::string_view name) noexcept;

enum class CollectorKind {
  Synthetic,
  Demo,
  EndpointSecurityNotify,
  EndpointSecurityAuth,
  NetworkExtension,
};

[[nodiscard]] std::string_view collector_name(CollectorKind collector) noexcept;
[[nodiscard]] std::optional<CollectorKind> parse_collector(std::string_view name) noexcept;

struct ProcessKey {
  int32_t pid = 0;
  uint64_t start_time_ns = 0;

  bool operator==(const ProcessKey&) const = default;
  auto operator<=>(const ProcessKey&) const = default;
};

struct ProcessKeyHash {
  std::size_t operator()(const ProcessKey& key) const noexcept;
};

struct SignatureInfo {
  std::string team_id;
  std::string signing_id;
  std::string cdhash;
  bool platform_binary = false;
  uint32_t flags = 0;

  [[nodiscard]] bool empty() const noexcept;
};

struct ProcessRecord {
  int32_t pid = 0;
  int32_t ppid = 0;
  uint32_t uid = 0;
  uint32_t gid = 0;
  // On macOS this is the process start timestamp supplied by Endpoint Security,
  // converted from timeval to Unix epoch nanoseconds. Combined with boot_id it
  // is stable across PID reuse.
  uint64_t start_time_ns = 0;
  std::array<uint32_t, 8> audit_token{};
  bool has_audit_token = false;
  std::string comm;
  std::string exe;
  std::vector<std::string> argv;
  SignatureInfo signature;

  [[nodiscard]] ProcessKey process_key() const noexcept {
    return ProcessKey{pid, start_time_ns};
  }
};

struct FileInfo {
  std::string path;
  std::string old_path;
  std::string new_path;
  uint64_t inode = 0;
  uint64_t device = 0;
  uint32_t mode = 0;
  uint32_t uid = 0;
  uint32_t gid = 0;
  uint64_t flags = 0;
  uint64_t offset = 0;
  uint64_t length = 0;
  std::string volume_id;
  bool path_truncated = false;
  bool has_stat = false;
};

struct NetworkInfo {
  std::string family;
  std::string protocol;
  std::string local_ip;
  uint16_t local_port = 0;
  std::string remote_ip;
  uint16_t remote_port = 0;
  std::string state;
  uint64_t bytes = 0;
  std::string dns_name;
};

struct AgentContext {
  std::optional<uint64_t> session_id;
  std::optional<uint64_t> correlation_id;
  std::optional<uint64_t> conversation_id;
  std::optional<uint64_t> tool_call_id;
  std::string framework;
  std::string tool_name;

  [[nodiscard]] bool empty() const noexcept;
};

struct ResultInfo {
  int32_t errno_value = 0;
  std::optional<int32_t> exit_code;
  std::string outcome;
};

struct SourceInfo {
  CollectorKind collector = CollectorKind::Synthetic;
  EventPhase phase = EventPhase::Notification;
  std::string client;
  std::string native_event;
  uint64_t source_sequence = 0;
  uint32_t version = 1;
};

struct GapInfo {
  uint64_t expected_source_sequence = 0;
  uint64_t received_source_sequence = 0;
  uint64_t missing = 0;
};

struct Event {
  std::string event_id;
  EventType type = EventType::Unknown;
  uint64_t sequence = 0;
  uint32_t flags = 0;
  Timestamps time;
  ProcessRecord process;
  std::vector<ProcessRecord> lineage;  // Immediate parent first.
  // Collector-only hint (for example, the parent process from an ES fork
  // message). Used to update lineage and not serialized.
  std::optional<ProcessRecord> parent_hint;
  std::optional<FileInfo> file;
  std::optional<NetworkInfo> network;
  std::optional<AgentContext> agent;
  ResultInfo result;
  SourceInfo source;
  GapInfo gap;
  std::map<std::string, json::Value, std::less<>> attributes;
  std::string authorization_decision;
  std::string authorization_rule_id;

  [[nodiscard]] bool is_process_lifecycle() const noexcept;
};

}  // namespace agentlens
