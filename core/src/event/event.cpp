#include "agentlens/event/event.hpp"

#include <compare>
#include <limits>

namespace agentlens {
namespace {

uint64_t mix64(uint64_t value) noexcept {
  value += 0x9e3779b97f4a7c15ULL;
  value = (value ^ (value >> 30U)) * 0xbf58476d1ce4e5b9ULL;
  value = (value ^ (value >> 27U)) * 0x94d049bb133111ebULL;
  return value ^ (value >> 31U);
}

}  // namespace

std::string_view event_type_name(EventType type) noexcept {
  switch (type) {
    case EventType::Unknown:
      return "unknown";
    case EventType::ProcessExec:
      return "process.exec";
    case EventType::ProcessFork:
      return "process.fork";
    case EventType::ProcessExit:
      return "process.exit";
    case EventType::ProcessSignal:
      return "process.signal";
    case EventType::FileOpen:
      return "file.open";
    case EventType::FileCreate:
      return "file.create";
    case EventType::FileWrite:
      return "file.write";
    case EventType::FileRename:
      return "file.rename";
    case EventType::FileDelete:
      return "file.delete";
    case EventType::FileTruncate:
      return "file.truncate";
    case EventType::FileMount:
      return "file.mount";
    case EventType::NetworkConnect:
      return "net.connect";
    case EventType::NetworkFlowState:
      return "net.flow_state";
    case EventType::NetworkDnsQuery:
      return "net.dns_query";
    case EventType::TelemetryGap:
      return "telemetry.gap";
  }
  return "unknown";
}

std::optional<EventType> parse_event_type(std::string_view name) noexcept {
  static constexpr EventType kTypes[] = {
      EventType::ProcessExec,      EventType::ProcessFork,
      EventType::ProcessExit,      EventType::ProcessSignal,
      EventType::FileOpen,         EventType::FileCreate,
      EventType::FileWrite,        EventType::FileRename,
      EventType::FileDelete,       EventType::FileTruncate,
      EventType::FileMount,        EventType::NetworkConnect,
      EventType::NetworkFlowState, EventType::NetworkDnsQuery,
      EventType::TelemetryGap,
  };
  for (const EventType type : kTypes) {
    if (event_type_name(type) == name) {
      return type;
    }
  }
  return std::nullopt;
}

std::string_view event_phase_name(EventPhase phase) noexcept {
  return phase == EventPhase::Authorization ? "authorization" : "notification";
}

std::optional<EventPhase> parse_event_phase(std::string_view name) noexcept {
  if (name == "notification") {
    return EventPhase::Notification;
  }
  if (name == "authorization") {
    return EventPhase::Authorization;
  }
  return std::nullopt;
}

std::string_view collector_name(CollectorKind collector) noexcept {
  switch (collector) {
    case CollectorKind::Synthetic:
      return "synthetic";
    case CollectorKind::Demo:
      return "demo";
    case CollectorKind::EndpointSecurityNotify:
      return "endpoint_security_notify";
    case CollectorKind::EndpointSecurityAuth:
      return "endpoint_security_auth";
    case CollectorKind::NetworkExtension:
      return "network_extension";
  }
  return "unknown";
}

std::optional<CollectorKind> parse_collector(std::string_view name) noexcept {
  if (name == "synthetic") {
    return CollectorKind::Synthetic;
  }
  if (name == "demo") {
    return CollectorKind::Demo;
  }
  if (name == "endpoint_security_notify") {
    return CollectorKind::EndpointSecurityNotify;
  }
  if (name == "endpoint_security_auth") {
    return CollectorKind::EndpointSecurityAuth;
  }
  if (name == "network_extension") {
    return CollectorKind::NetworkExtension;
  }
  return std::nullopt;
}

std::size_t ProcessKeyHash::operator()(const ProcessKey& key) const noexcept {
  const uint64_t pid = static_cast<uint64_t>(static_cast<uint32_t>(key.pid));
  return static_cast<std::size_t>(mix64(key.start_time_ns ^ (pid * 0x9e3779b97f4a7c15ULL)));
}

bool SignatureInfo::empty() const noexcept {
  return team_id.empty() && signing_id.empty() && cdhash.empty() && !platform_binary && flags == 0;
}

bool AgentContext::empty() const noexcept {
  return !session_id.has_value() && !correlation_id.has_value() &&
         !conversation_id.has_value() && !tool_call_id.has_value() && framework.empty() &&
         tool_name.empty();
}

bool Event::is_process_lifecycle() const noexcept {
  return type == EventType::ProcessExec || type == EventType::ProcessFork ||
         type == EventType::ProcessExit;
}

}  // namespace agentlens
