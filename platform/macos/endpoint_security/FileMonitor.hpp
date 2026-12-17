#pragma once

#include "ESClient.hpp"
#include "agentlens/process/process_monitor.hpp"

#include <atomic>
#include <mutex>
#include <string>

namespace agentlens::macos {

struct ESFileMonitorOptions {
  bool include_open = false;
  bool include_write = true;
  bool include_create = true;
  bool include_rename = true;
  bool include_unlink = true;
  bool include_truncate = true;
  bool include_mount = true;
  bool descendants_only = false;
  DeadlineMissMode deadline_miss_mode = DeadlineMissMode::Unset;
};

class ESFileMonitor final : public agentlens::EventMonitor {
 public:
  explicit ESFileMonitor(ESFileMonitorOptions options = {});
  ~ESFileMonitor() override;

  [[nodiscard]] std::string name() const override;
  bool start(EventCallback on_event, ErrorCallback on_error, std::string& error) override;
  void stop() override;
  [[nodiscard]] bool is_running() const noexcept override;
  [[nodiscard]] MonitorStatus status() const override;

 private:
  ESFileMonitorOptions options_;
  ESClient client_;
  std::atomic<bool> running_{false};
  mutable std::mutex status_mutex_;
  std::string detail_;
};

}  // namespace agentlens::macos
