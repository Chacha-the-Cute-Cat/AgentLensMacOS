#pragma once

#include "agentlens/event/event.hpp"
#include "agentlens/process/lineage.hpp"

#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace agentlens {

struct AgentSessionInfo {
  uint64_t session_id = 0;
  std::string framework;
  std::string objective;
  uint64_t started_at_ns = 0;
  bool active = false;
};

struct ToolCallInfo {
  uint64_t tool_call_id = 0;
  uint64_t session_id = 0;
  uint64_t correlation_id = 0;
  uint64_t conversation_id = 0;
  std::string tool_name;
  std::vector<ProcessKey> bound_processes;
  bool active = false;
};

class AgentSessionTracker {
 public:
  explicit AgentSessionTracker(std::shared_ptr<ProcessLineage> lineage);

  std::optional<AgentSessionInfo> start_session(uint64_t session_id, std::string framework,
                                                std::string objective = {});
  bool end_session(uint64_t session_id);

  std::optional<uint64_t> start_tool_call(uint64_t session_id, std::string tool_name,
                                          uint64_t correlation_id = 0,
                                          uint64_t conversation_id = 0);
  bool end_tool_call(uint64_t tool_call_id);
  bool bind_process(uint64_t session_id, uint64_t tool_call_id, ProcessKey process);

  // Resolves an exact or inherited context through the process lineage. The
  // nearest bound ancestor wins; ties are resolved in favor of the newest tool call.
  [[nodiscard]] std::optional<AgentContext> resolve(ProcessKey process) const;
  [[nodiscard]] std::optional<AgentContext> resolve_exact(ProcessKey process) const;

  [[nodiscard]] std::size_t active_session_count() const;
  [[nodiscard]] std::size_t active_tool_call_count() const;

 private:
  struct SessionRecord {
    AgentSessionInfo info;
  };

  struct ToolCallRecord {
    ToolCallInfo info;
  };

  [[nodiscard]] std::optional<AgentContext> resolve_from_candidates(
      const std::vector<ProcessKey>& candidates) const;

  mutable std::mutex mutex_;
  std::shared_ptr<ProcessLineage> lineage_;
  std::unordered_map<uint64_t, SessionRecord> sessions_;
  std::unordered_map<uint64_t, ToolCallRecord> tool_calls_;
  uint64_t next_tool_call_id_ = 1;
};

}  // namespace agentlens
