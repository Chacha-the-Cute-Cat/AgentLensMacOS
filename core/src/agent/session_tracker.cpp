#include "agentlens/agent/session_tracker.hpp"

#include "agentlens/util/time.hpp"

#include <algorithm>

namespace agentlens {

AgentSessionTracker::AgentSessionTracker(std::shared_ptr<ProcessLineage> lineage)
    : lineage_(std::move(lineage)) {}

std::optional<AgentSessionInfo> AgentSessionTracker::start_session(uint64_t session_id,
                                                                   std::string framework,
                                                                   std::string objective) {
  std::lock_guard lock(mutex_);
  if (session_id == 0) {
    return std::nullopt;
  }
  const auto existing = sessions_.find(session_id);
  if (existing != sessions_.end() && existing->second.info.active) {
    return std::nullopt;
  }

  AgentSessionInfo info;
  info.session_id = session_id;
  info.framework = std::move(framework);
  info.objective = std::move(objective);
  info.started_at_ns = monotonic_time_ns();
  info.active = true;
  sessions_[session_id] = SessionRecord{info};
  return info;
}

bool AgentSessionTracker::end_session(uint64_t session_id) {
  std::lock_guard lock(mutex_);
  const auto session = sessions_.find(session_id);
  if (session == sessions_.end() || !session->second.info.active) {
    return false;
  }
  session->second.info.active = false;
  for (auto& [_, tool_call] : tool_calls_) {
    if (tool_call.info.session_id == session_id) {
      tool_call.info.active = false;
    }
  }
  return true;
}

std::optional<uint64_t> AgentSessionTracker::start_tool_call(uint64_t session_id,
                                                             std::string tool_name,
                                                             uint64_t correlation_id,
                                                             uint64_t conversation_id) {
  std::lock_guard lock(mutex_);
  const auto session = sessions_.find(session_id);
  if (session == sessions_.end() || !session->second.info.active || tool_name.empty()) {
    return std::nullopt;
  }

  uint64_t tool_call_id = next_tool_call_id_++;
  if (next_tool_call_id_ == 0) {
    next_tool_call_id_ = 1;
  }
  if (tool_call_id == 0) {
    tool_call_id = next_tool_call_id_++;
  }

  ToolCallInfo info;
  info.tool_call_id = tool_call_id;
  info.session_id = session_id;
  info.correlation_id = correlation_id;
  info.conversation_id = conversation_id;
  info.tool_name = std::move(tool_name);
  info.active = true;
  tool_calls_[tool_call_id] = ToolCallRecord{std::move(info)};
  return tool_call_id;
}

bool AgentSessionTracker::end_tool_call(uint64_t tool_call_id) {
  std::lock_guard lock(mutex_);
  const auto tool_call = tool_calls_.find(tool_call_id);
  if (tool_call == tool_calls_.end() || !tool_call->second.info.active) {
    return false;
  }
  tool_call->second.info.active = false;
  return true;
}

bool AgentSessionTracker::bind_process(uint64_t session_id, uint64_t tool_call_id,
                                       ProcessKey process) {
  std::lock_guard lock(mutex_);
  const auto session = sessions_.find(session_id);
  const auto tool_call = tool_calls_.find(tool_call_id);
  if (session == sessions_.end() || !session->second.info.active ||
      tool_call == tool_calls_.end() || !tool_call->second.info.active ||
      tool_call->second.info.session_id != session_id) {
    return false;
  }

  auto& processes = tool_call->second.info.bound_processes;
  if (std::find(processes.begin(), processes.end(), process) == processes.end()) {
    processes.push_back(process);
  }
  return true;
}

std::optional<AgentContext> AgentSessionTracker::resolve(ProcessKey process) const {
  std::vector<ProcessKey> candidates;
  candidates.push_back(process);
  if (lineage_) {
    const std::vector<ProcessRecord> ancestors = lineage_->ancestors(process, 32);
    candidates.reserve(ancestors.size() + 1);
    for (const ProcessRecord& ancestor : ancestors) {
      candidates.push_back(ancestor.process_key());
    }
  }
  return resolve_from_candidates(candidates);
}

std::optional<AgentContext> AgentSessionTracker::resolve_exact(ProcessKey process) const {
  return resolve_from_candidates(std::vector<ProcessKey>{process});
}

std::optional<AgentContext> AgentSessionTracker::resolve_from_candidates(
    const std::vector<ProcessKey>& candidates) const {
  std::lock_guard lock(mutex_);
  std::size_t best_depth = candidates.size() + 1;
  const ToolCallRecord* best_tool_call = nullptr;
  const SessionRecord* best_session = nullptr;

  for (const auto& [_, tool_call] : tool_calls_) {
    if (!tool_call.info.active) {
      continue;
    }
    const auto session = sessions_.find(tool_call.info.session_id);
    if (session == sessions_.end() || !session->second.info.active) {
      continue;
    }
    for (std::size_t depth = 0; depth < candidates.size(); ++depth) {
      const auto& processes = tool_call.info.bound_processes;
      if (std::find(processes.begin(), processes.end(), candidates[depth]) == processes.end()) {
        continue;
      }
      if (depth < best_depth ||
          (depth == best_depth && best_tool_call != nullptr &&
           tool_call.info.tool_call_id > best_tool_call->info.tool_call_id)) {
        best_depth = depth;
        best_tool_call = &tool_call;
        best_session = &session->second;
      }
      break;
    }
  }

  if (best_tool_call == nullptr || best_session == nullptr) {
    return std::nullopt;
  }

  AgentContext context;
  context.session_id = best_session->info.session_id;
  if (best_tool_call->info.correlation_id != 0) {
    context.correlation_id = best_tool_call->info.correlation_id;
  }
  if (best_tool_call->info.conversation_id != 0) {
    context.conversation_id = best_tool_call->info.conversation_id;
  }
  context.tool_call_id = best_tool_call->info.tool_call_id;
  context.framework = best_session->info.framework;
  context.tool_name = best_tool_call->info.tool_name;
  return context;
}

std::size_t AgentSessionTracker::active_session_count() const {
  std::lock_guard lock(mutex_);
  return static_cast<std::size_t>(std::count_if(
      sessions_.begin(), sessions_.end(),
      [](const auto& entry) { return entry.second.info.active; }));
}

std::size_t AgentSessionTracker::active_tool_call_count() const {
  std::lock_guard lock(mutex_);
  return static_cast<std::size_t>(std::count_if(
      tool_calls_.begin(), tool_calls_.end(),
      [](const auto& entry) { return entry.second.info.active; }));
}

}  // namespace agentlens
