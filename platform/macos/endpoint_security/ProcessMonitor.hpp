#pragma once

#include "ESClient.hpp"
#include "agentlens/process/process_monitor.hpp"

#include <atomic>
#include <mutex>
#include <string>

namespace agentlens::macos {

struct ESProcessMonitorOptions {
  bool descendants_only = false;
  bool include_signals = true;
  DeadlineMissMode deadline_miss_mode = DeadlineMissMode::Unset;
};

class ESProcessMonitor final : public agentlens::ProcessMonitor {
 public:
  explicit ESProcessMonitor(ESProcessMonitorOptions options = {});
  ~ESProcessMonitor() override;

  [[nodiscard]] std::string name() const override;
  bool start(EventCallback on_event, ErrorCallback on_error, std::string& error) override;
  void stop() override;
  [[nodiscard]] bool is_running() const noexcept override;
  [[nodiscard]] MonitorStatus status() const override;

 private:
  ESProcessMonitorOptions options_;
  ESClient client_;
  std::atomic<bool> running_{false};
  mutable std::mutex status_mutex_;
  std::string detail_;
};

}  // namespace agentlens::macos
