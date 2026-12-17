#include "agentlens/process/lineage.hpp"

#include <mutex>
#include <unordered_set>

namespace agentlens {

ProcessLineage::ProcessLineage(std::size_t max_entries)
    : max_entries_(max_entries == 0 ? 1 : max_entries) {}

void ProcessLineage::observe_process(const ProcessRecord& process,
                                     std::optional<ProcessKey> parent) {
  std::unique_lock lock(mutex_);
  upsert_locked(process, std::move(parent), true);
}

void ProcessLineage::record_fork(const ProcessRecord& parent, const ProcessRecord& child) {
  std::unique_lock lock(mutex_);
  upsert_locked(parent, std::nullopt, true);
  upsert_locked(child, parent.process_key(), true);
}

void ProcessLineage::record_exec(const ProcessRecord& target) {
  std::unique_lock lock(mutex_);
  const ProcessKey key = target.process_key();

  if (const auto existing = nodes_.find(key); existing != nodes_.end()) {
    existing->second.record = target;
    existing->second.exited = false;
    latest_by_pid_[target.pid] = key;
    return;
  }

  std::optional<ProcessKey> parent;
  const auto latest = latest_by_pid_.find(target.pid);
  if (latest != latest_by_pid_.end() && latest->second != key) {
    const ProcessKey old_key = latest->second;
    if (const auto old_node = nodes_.find(old_key); old_node != nodes_.end()) {
      parent = old_node->second.parent;
    }
    erase_locked(old_key);
  } else if (target.ppid > 0 && target.ppid != target.pid) {
    const auto parent_it = latest_by_pid_.find(target.ppid);
    if (parent_it != latest_by_pid_.end() && parent_it->second != key) {
      parent = parent_it->second;
    }
  }

  upsert_locked(target, parent, true);
}

void ProcessLineage::record_exit(ProcessKey key) {
  std::unique_lock lock(mutex_);
  if (const auto it = nodes_.find(key); it != nodes_.end()) {
    it->second.exited = true;
  }
}

void ProcessLineage::update_from_event(const Event& event) {
  switch (event.type) {
    case EventType::ProcessExec:
      record_exec(event.process);
      break;
    case EventType::ProcessFork:
      if (event.parent_hint.has_value()) {
        record_fork(*event.parent_hint, event.process);
      } else {
        observe_process(event.process);
      }
      break;
    case EventType::ProcessExit:
      observe_process(event.process);
      record_exit(event.process.process_key());
      break;
    default:
      observe_process(event.process);
      break;
  }
}

std::optional<ProcessRecord> ProcessLineage::find(ProcessKey key) const {
  std::shared_lock lock(mutex_);
  const auto it = nodes_.find(key);
  if (it == nodes_.end()) {
    return std::nullopt;
  }
  return it->second.record;
}

std::optional<ProcessRecord> ProcessLineage::find_latest_by_pid(int32_t pid) const {
  std::shared_lock lock(mutex_);
  const auto latest = latest_by_pid_.find(pid);
  if (latest == latest_by_pid_.end()) {
    return std::nullopt;
  }
  const auto it = nodes_.find(latest->second);
  if (it == nodes_.end()) {
    return std::nullopt;
  }
  return it->second.record;
}

std::vector<ProcessRecord> ProcessLineage::ancestors(ProcessKey key, std::size_t max_depth) const {
  std::shared_lock lock(mutex_);
  std::vector<ProcessRecord> result;
  std::unordered_set<ProcessKey, ProcessKeyHash> visited;
  visited.insert(key);

  ProcessKey current = key;
  for (std::size_t depth = 0; depth < max_depth; ++depth) {
    const auto node_it = nodes_.find(current);
    if (node_it == nodes_.end() || !node_it->second.parent.has_value()) {
      break;
    }
    const ProcessKey parent_key = *node_it->second.parent;
    if (!visited.insert(parent_key).second) {
      break;
    }
    const auto parent_it = nodes_.find(parent_key);
    if (parent_it == nodes_.end()) {
      break;
    }
    result.push_back(parent_it->second.record);
    current = parent_key;
  }
  return result;
}

ProcessKey ProcessLineage::root_of(ProcessKey key, std::size_t max_depth) const {
  std::shared_lock lock(mutex_);
  std::unordered_set<ProcessKey, ProcessKeyHash> visited;
  visited.insert(key);

  ProcessKey current = key;
  for (std::size_t depth = 0; depth < max_depth; ++depth) {
    const auto node_it = nodes_.find(current);
    if (node_it == nodes_.end() || !node_it->second.parent.has_value()) {
      return current;
    }
    const ProcessKey parent_key = *node_it->second.parent;
    if (!visited.insert(parent_key).second) {
      return current;
    }
    if (nodes_.find(parent_key) == nodes_.end()) {
      return current;
    }
    current = parent_key;
  }
  return current;
}

std::size_t ProcessLineage::size() const {
  std::shared_lock lock(mutex_);
  return nodes_.size();
}

std::size_t ProcessLineage::max_entries() const noexcept { return max_entries_; }

void ProcessLineage::clear() {
  std::unique_lock lock(mutex_);
  nodes_.clear();
  latest_by_pid_.clear();
  insertion_order_.clear();
}

void ProcessLineage::upsert_locked(const ProcessRecord& process,
                                   std::optional<ProcessKey> parent,
                                   bool preserve_existing_parent) {
  const ProcessKey key = process.process_key();
  const auto existing = nodes_.find(key);
  if (existing != nodes_.end()) {
    existing->second.record = process;
    existing->second.exited = false;
    if (parent.has_value()) {
      existing->second.parent = parent;
    } else if (!preserve_existing_parent) {
      existing->second.parent.reset();
    }
    latest_by_pid_[process.pid] = key;
    evict_if_needed_locked();
    return;
  }

  if (!parent.has_value() && process.ppid > 0 && process.ppid != process.pid) {
    const auto parent_pid = latest_by_pid_.find(process.ppid);
    if (parent_pid != latest_by_pid_.end() && parent_pid->second != key) {
      parent = parent_pid->second;
    }
  }

  Node node;
  node.record = process;
  node.parent = parent;
  nodes_.emplace(key, std::move(node));
  latest_by_pid_[process.pid] = key;
  insertion_order_.push_back(key);
  evict_if_needed_locked();
}

void ProcessLineage::erase_locked(const ProcessKey& key) {
  const auto it = nodes_.find(key);
  if (it == nodes_.end()) {
    return;
  }
  const int32_t pid = it->second.record.pid;
  nodes_.erase(it);
  const auto latest = latest_by_pid_.find(pid);
  if (latest != latest_by_pid_.end() && latest->second == key) {
    latest_by_pid_.erase(latest);
  }
  for (auto order = insertion_order_.begin(); order != insertion_order_.end(); ++order) {
    if (*order == key) {
      insertion_order_.erase(order);
      break;
    }
  }
}

void ProcessLineage::evict_if_needed_locked() {
  while (nodes_.size() > max_entries_ && !insertion_order_.empty()) {
    const ProcessKey oldest = insertion_order_.front();
    insertion_order_.pop_front();
    const auto it = nodes_.find(oldest);
    if (it == nodes_.end()) {
      continue;
    }
    const int32_t pid = it->second.record.pid;
    nodes_.erase(it);
    const auto latest = latest_by_pid_.find(pid);
    if (latest != latest_by_pid_.end() && latest->second == oldest) {
      latest_by_pid_.erase(latest);
    }
  }
}

}  // namespace agentlens
