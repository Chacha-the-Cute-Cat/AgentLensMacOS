#pragma once

#include "agentlens/event/event.hpp"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <shared_mutex>
#include <unordered_map>
#include <vector>

namespace agentlens {

class ProcessLineage {
 public:
  explicit ProcessLineage(std::size_t max_entries = 16384);

  void observe_process(const ProcessRecord& process,
                       std::optional<ProcessKey> parent = std::nullopt);
  void record_fork(const ProcessRecord& parent, const ProcessRecord& child);
  void record_exec(const ProcessRecord& target);
  void record_exit(ProcessKey key);
  void update_from_event(const Event& event);

  [[nodiscard]] std::optional<ProcessRecord> find(ProcessKey key) const;
  [[nodiscard]] std::optional<ProcessRecord> find_latest_by_pid(int32_t pid) const;
  [[nodiscard]] std::vector<ProcessRecord> ancestors(ProcessKey key,
                                                     std::size_t max_depth = 16) const;
  [[nodiscard]] ProcessKey root_of(ProcessKey key, std::size_t max_depth = 32) const;

  [[nodiscard]] std::size_t size() const;
  [[nodiscard]] std::size_t max_entries() const noexcept;
  void clear();

 private:
  struct Node {
    ProcessRecord record;
    std::optional<ProcessKey> parent;
    bool exited = false;
  };

  void upsert_locked(const ProcessRecord& process, std::optional<ProcessKey> parent,
                     bool preserve_existing_parent);
  void erase_locked(const ProcessKey& key);
  void evict_if_needed_locked();

  mutable std::shared_mutex mutex_;
  std::size_t max_entries_;
  std::unordered_map<ProcessKey, Node, ProcessKeyHash> nodes_;
  std::unordered_map<int32_t, ProcessKey> latest_by_pid_;
  std::deque<ProcessKey> insertion_order_;
};

}  // namespace agentlens
