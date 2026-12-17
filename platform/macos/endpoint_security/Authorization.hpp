#pragma once

#include "ESClient.hpp"
#include "agentlens/event/event.hpp"
#include "agentlens/policy/policy_engine.hpp"
#include "agentlens/process/process_monitor.hpp"

#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <string>

namespace agentlens::macos {

struct ESAuthorizationMonitorOptions {
  bool authorize_exec = true;
  // Open is high-volume and returns FFLAG authorization, so it stays opt-in.
  bool authorize_open = false;
  bool authorize_rename = false;
  bool authorize_unlink = false;
  bool fail_closed_on_error = false;
  bool descendants_only = false;
  DeadlineMissMode deadline_miss_mode = DeadlineMissMode::Unset;
};

class ESAuthorizationMonitor {
 public:
  using Evaluator = std::function<agentlens::AuthorizationVerdict(const agentlens::Event&)>;

  explicit ESAuthorizationMonitor(ESAuthorizationMonitorOptions options = {});
  ~ESAuthorizationMonitor();

  ESAuthorizationMonitor(const ESAuthorizationMonitor&) = delete;
  ESAuthorizationMonitor& operator=(const ESAuthorizationMonitor&) = delete;

  bool start(Evaluator evaluator, agentlens::ErrorCallback on_error, std::string& error);
  void stop();
  [[nodiscard]] bool is_running() const noexcept;
  [[nodiscard]] agentlens::MonitorStatus status() const;

 private:
  ESAuthorizationMonitorOptions options_;
  ESClient client_;
  std::atomic<bool> running_{false};
  mutable std::mutex status_mutex_;
  std::string detail_;
};

}  // namespace agentlens::macos
