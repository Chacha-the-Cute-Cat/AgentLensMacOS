#pragma once

#include "agentlens/event/event.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace agentlens {

struct Alert {
  std::string alert_id;
  std::string rule_id;
  std::string rule_name;
  uint32_t rule_version = 1;
  std::string severity;
  std::string message;
  std::vector<std::string> tags;
  std::string event_id;
  EventType event_type = EventType::Unknown;
  uint64_t sequence = 0;
  std::vector<std::string> related_event_ids;
  Timestamps time;
  ProcessRecord process;
  std::optional<AgentContext> agent;
  SourceInfo source;
};

}  // namespace agentlens
