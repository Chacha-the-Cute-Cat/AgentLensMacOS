#include "Authorization.hpp"

#include "ESMessageConverter.hpp"

#include <EndpointSecurity/EndpointSecurity.h>
#include <bsm/libbsm.h>
#include <unistd.h>

#include <cstdint>
#include <exception>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace agentlens::macos {

ESAuthorizationMonitor::ESAuthorizationMonitor(ESAuthorizationMonitorOptions options)
    : options_(options) {}

ESAuthorizationMonitor::~ESAuthorizationMonitor() { stop(); }

bool ESAuthorizationMonitor::start(Evaluator evaluator, agentlens::ErrorCallback on_error,
                                   std::string& error) {
  if (running_.load()) {
    error = "authorization monitor is already running";
    return false;
  }
  if (!evaluator) {
    error = "authorization monitor requires an evaluator";
    return false;
  }

  std::vector<std::uint32_t> events;
  if (options_.authorize_exec) {
    events.push_back(ES_EVENT_TYPE_AUTH_EXEC);
  }
  if (options_.authorize_open) {
    events.push_back(ES_EVENT_TYPE_AUTH_OPEN);
  }
  if (options_.authorize_rename) {
    events.push_back(ES_EVENT_TYPE_AUTH_RENAME);
  }
  if (options_.authorize_unlink) {
    events.push_back(ES_EVENT_TYPE_AUTH_UNLINK);
  }

  if (events.empty()) {
    error = "authorization monitor options selected no Endpoint Security AUTH events";
    return false;
  }

  auto shared_evaluator = std::make_shared<Evaluator>(std::move(evaluator));
  auto error_callback = std::make_shared<agentlens::ErrorCallback>(std::move(on_error));
  const bool fail_closed_on_error = options_.fail_closed_on_error;

  ESClient::MessageHandler handler = [shared_evaluator, error_callback,
                                      fail_closed_on_error](void* client_raw,
                                                            const void* message_raw) {
    auto* client = static_cast<es_client_t*>(client_raw);
    const auto* message = static_cast<const es_message_t*>(message_raw);
    if (client == nullptr || message == nullptr) {
      return;
    }

    auto report_error = [&error_callback](const std::string& message_text) {
      if (error_callback && *error_callback) {
        try {
          (*error_callback)(message_text);
        } catch (...) {
          // Error callbacks must not unwind through an ES callback.
        }
      }
    };

    const bool is_open = message->event_type == ES_EVENT_TYPE_AUTH_OPEN;
    if (message->process != nullptr &&
        audit_token_to_pid(message->process->audit_token) == getpid()) {
      // An AUTH event must always receive a response. Never route our own
      // process through policy or we would stall the ES callback queue.
      if (is_open) {
        (void)es_respond_flags_result(
            client, message, static_cast<std::uint32_t>(message->event.open.fflag), false);
      } else {
        (void)es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
      }
      return;
    }

    const bool is_file_auth = is_open || message->event_type == ES_EVENT_TYPE_AUTH_RENAME ||
                              message->event_type == ES_EVENT_TYPE_AUTH_UNLINK;

    bool allow = !fail_closed_on_error;
    try {
      Event event = is_file_auth
                        ? es_file_event(message_raw, EventPhase::Authorization, "auth-file")
                        : es_process_event(message_raw, EventPhase::Authorization, "auth-exec");
      const AuthorizationVerdict verdict = (*shared_evaluator)(event);
      allow = verdict.decision == AuthorizationDecision::Allow;
    } catch (const std::exception& exception) {
      report_error(std::string("authorization evaluator failed: ") + exception.what());
      allow = !fail_closed_on_error;
    } catch (...) {
      report_error("authorization evaluator failed with an unknown exception");
      allow = !fail_closed_on_error;
    }

    es_respond_result_t respond_result = ES_RESPOND_RESULT_ERR_INTERNAL;
    if (is_open) {
      // AUTH_OPEN returns FFLAG bits rather than a boolean auth result.
      const std::uint32_t flags =
          allow ? static_cast<std::uint32_t>(message->event.open.fflag) : 0U;
      respond_result = es_respond_flags_result(client, message, flags, false);
    } else {
      respond_result = es_respond_auth_result(
          client, message, allow ? ES_AUTH_RESULT_ALLOW : ES_AUTH_RESULT_DENY, false);
    }

    if (respond_result != ES_RESPOND_RESULT_SUCCESS) {
      report_error("failed to respond to an Endpoint Security AUTH event (code " +
                   std::to_string(static_cast<int>(respond_result)) + ")");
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
              " Endpoint Security AUTH events (cache disabled)";
  }
  error.clear();
  return true;
}

void ESAuthorizationMonitor::stop() {
  client_.stop();
  running_.store(false);
  std::lock_guard lock(status_mutex_);
  detail_ = "stopped";
}

bool ESAuthorizationMonitor::is_running() const noexcept { return running_.load(); }

agentlens::MonitorStatus ESAuthorizationMonitor::status() const {
  std::lock_guard lock(status_mutex_);
  return agentlens::MonitorStatus{running_.load(), "esf-authorization", detail_};
}

}  // namespace agentlens::macos
