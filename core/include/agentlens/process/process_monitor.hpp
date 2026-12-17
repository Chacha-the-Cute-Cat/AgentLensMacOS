#pragma once

#include "agentlens/event/event.hpp"

#include <functional>
#include <string>
#include <string_view>

namespace agentlens {

using EventCallback = std::function<void(Event)>;
using ErrorCallback = std::function<void(std::string_view)>;

struct MonitorStatus {
  bool running = false;
  std::string name;
  std::string detail;
};

class EventMonitor {
 public:
  virtual ~EventMonitor() = default;

  [[nodiscard]] virtual std::string name() const = 0;
  virtual bool start(EventCallback on_event, ErrorCallback on_error, std::string& error) = 0;
  virtual void stop() = 0;
  [[nodiscard]] virtual bool is_running() const noexcept = 0;
  [[nodiscard]] virtual MonitorStatus status() const = 0;
};

class ProcessMonitor : public EventMonitor {};

}  // namespace agentlens
