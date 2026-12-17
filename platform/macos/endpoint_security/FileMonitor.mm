#include "FileMonitor.hpp"

#include "ESMessageConverter.hpp"

#include <EndpointSecurity/EndpointSecurity.h>
#include <bsm/libbsm.h>
#include <unistd.h>

#include <exception>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace agentlens::macos {

ESFileMonitor::ESFileMonitor(ESFileMonitorOptions options) : options_(options) {}

ESFileMonitor::~ESFileMonitor() { stop(); }

std::string ESFileMonitor::name() const { return "esf-file-notify"; }

bool ESFileMonitor::start(EventCallback on_event, ErrorCallback on_error, std::string& error) {
  if (running_.load()) {
    error = "file monitor is already running";
    return false;
  }

  std::vector<std::uint32_t> events;
  if (options_.include_open) {
    events.push_back(ES_EVENT_TYPE_NOTIFY_OPEN);
  }
  if (options_.include_write) {
    events.push_back(ES_EVENT_TYPE_NOTIFY_WRITE);
  }
  if (options_.include_create) {
    events.push_back(ES_EVENT_TYPE_NOTIFY_CREATE);
  }
  if (options_.include_rename) {
    events.push_back(ES_EVENT_TYPE_NOTIFY_RENAME);
  }
  if (options_.include_unlink) {
    events.push_back(ES_EVENT_TYPE_NOTIFY_UNLINK);
  }
  if (options_.include_truncate) {
    events.push_back(ES_EVENT_TYPE_NOTIFY_TRUNCATE);
  }
  if (options_.include_mount) {
    events.push_back(ES_EVENT_TYPE_NOTIFY_MOUNT);
  }

  if (events.empty()) {
    error = "file monitor options selected no Endpoint Security events";
    return false;
  }

  auto event_callback = std::make_shared<EventCallback>(std::move(on_event));
  auto error_callback = std::make_shared<ErrorCallback>(std::move(on_error));

  ESClient::MessageHandler handler = [event_callback, error_callback](void*, const void* message) {
    const auto* es_message = static_cast<const es_message_t*>(message);
    if (es_message == nullptr || es_message->process == nullptr ||
        audit_token_to_pid(es_message->process->audit_token) == getpid()) {
      return;
    }
    try {
      Event event = es_file_event(message, EventPhase::Notification, "file-notify");
      if (event.type == EventType::Unknown) {
        return;
      }
      if (event_callback && *event_callback) {
        (*event_callback)(std::move(event));
      }
    } catch (const std::exception& exception) {
      if (error_callback && *error_callback) {
        (*error_callback)(exception.what());
      }
    } catch (...) {
      if (error_callback && *error_callback) {
        (*error_callback)("unknown exception while converting an ES file event");
      }
    }
  };

  if (!client_.start(events, options_.descendants_only, options_.deadline_miss_mode,
                     std::move(handler), error)) {
    std::lock_guard lock(status_mutex_);
    detail_ = "start failed: " + error;
    return false;
  }

  running_.store(true);
  {
    std::lock_guard lock(status_mutex_);
    detail_ = "subscribed to " + std::to_string(events.size()) +
              " Endpoint Security file notification events";
  }
  error.clear();
  return true;
}

void ESFileMonitor::stop() {
  client_.stop();
  running_.store(false);
  std::lock_guard lock(status_mutex_);
  detail_ = "stopped";
}

bool ESFileMonitor::is_running() const noexcept { return running_.load(); }

MonitorStatus ESFileMonitor::status() const {
  std::lock_guard lock(status_mutex_);
  return MonitorStatus{running_.load(), name(), detail_};
}

}  // namespace agentlens::macos
