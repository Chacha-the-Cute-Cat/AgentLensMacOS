#include "ESClient.hpp"

#import <Foundation/Foundation.h>
#include <Availability.h>
#include <EndpointSecurity/EndpointSecurity.h>

#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace agentlens::macos {
namespace {

std::string client_result_error(es_new_client_result_t result) {
  switch (result) {
    case ES_NEW_CLIENT_RESULT_SUCCESS:
      return "success";
    case ES_NEW_CLIENT_RESULT_ERR_INTERNAL:
      return "Endpoint Security returned an internal error";
    case ES_NEW_CLIENT_RESULT_ERR_INVALID_ARGUMENT:
      return "Endpoint Security rejected an invalid argument";
    case ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED:
      return "missing com.apple.developer.endpoint-security.client entitlement";
    case ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED:
      return "Endpoint Security access was not permitted (check Full Disk Access and system approval)";
    case ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED:
      return "Endpoint Security client creation requires root privileges";
    case ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS:
      return "too many Endpoint Security clients are active";
    default:
      break;
  }
  return "unknown Endpoint Security client error";
}

bool apply_deadline_miss_mode(es_client_t* client, DeadlineMissMode mode, std::string& error) {
  (void)client;
  if (mode == DeadlineMissMode::Unset) {
    return true;
  }

#if defined(__MAC_OS_X_VERSION_MAX_ALLOWED) && __MAC_OS_X_VERSION_MAX_ALLOWED >= 270000
  if (__builtin_available(macOS 27.0, *)) {
    es_deadline_miss_mode_t native_mode = ES_DEADLINE_MISS_MODE_KILL;
    switch (mode) {
      case DeadlineMissMode::Kill:
        native_mode = ES_DEADLINE_MISS_MODE_KILL;
        break;
      case DeadlineMissMode::FailClosed:
        native_mode = ES_DEADLINE_MISS_MODE_FAIL_CLOSED;
        break;
      case DeadlineMissMode::FailOpen:
        native_mode = ES_DEADLINE_MISS_MODE_FAIL_OPEN;
        break;
      case DeadlineMissMode::Unset:
        return true;
    }
    if (es_set_deadline_miss_mode(client, native_mode) != ES_RETURN_SUCCESS) {
      error = "es_set_deadline_miss_mode failed";
      return false;
    }
    return true;
  }
#endif

  error = "deadline miss mode requires the macOS 27 SDK and runtime";
  return false;
}

}  // namespace

struct ESClient::Impl {
  std::mutex mutex;
  es_client_t* client = nullptr;
  bool running = false;
};

ESClient::ESClient() : impl_(std::make_unique<Impl>()) {}
ESClient::~ESClient() { stop(); }

bool ESClient::start(const std::vector<std::uint32_t>& native_event_types, bool descendants_only,
                     DeadlineMissMode deadline_miss_mode, MessageHandler handler,
                     std::string& error) {
  std::lock_guard lock(impl_->mutex);
  if (impl_->client != nullptr) {
    error = "Endpoint Security client is already running";
    return false;
  }
  if (!handler) {
    error = "Endpoint Security message handler must not be empty";
    return false;
  }
  if (native_event_types.empty()) {
    error = "Endpoint Security subscription list must not be empty";
    return false;
  }

  std::vector<es_event_type_t> events;
  events.reserve(native_event_types.size());
  for (const std::uint32_t raw_type : native_event_types) {
    events.push_back(static_cast<es_event_type_t>(raw_type));
  }

  auto shared_handler = std::make_shared<MessageHandler>(std::move(handler));
  es_handler_block_t block = ^(es_client_t* client, const es_message_t* message) {
    try {
      (*shared_handler)(client, message);
    } catch (...) {
      // C++ exceptions must never unwind through an Endpoint Security callback.
    }
  };

  es_client_t* client = nullptr;
  es_new_client_result_t create_result = ES_NEW_CLIENT_RESULT_ERR_INTERNAL;
  bool created_descendants_client = false;

#if defined(__MAC_OS_X_VERSION_MAX_ALLOWED) && __MAC_OS_X_VERSION_MAX_ALLOWED >= 270000
  if (descendants_only) {
    if (__builtin_available(macOS 27.0, *)) {
      create_result = es_new_descendants_client(&client, block);
      created_descendants_client = true;
    }
  }
#endif

  if (!created_descendants_client) {
    if (descendants_only) {
      error = "descendants-only Endpoint Security clients require the macOS 27 SDK and runtime";
      return false;
    }
    create_result = es_new_client(&client, block);
  }

  if (create_result != ES_NEW_CLIENT_RESULT_SUCCESS || client == nullptr) {
    error = client_result_error(create_result);
    return false;
  }

  if (!apply_deadline_miss_mode(client, deadline_miss_mode, error)) {
    (void)es_delete_client(client);
    return false;
  }

  if (es_subscribe(client, events.data(), static_cast<std::uint32_t>(events.size())) !=
      ES_RETURN_SUCCESS) {
    error = "es_subscribe failed";
    (void)es_delete_client(client);
    return false;
  }

  impl_->client = client;
  impl_->running = true;
  error.clear();
  return true;
}

void ESClient::stop() {
  std::lock_guard lock(impl_->mutex);
  if (impl_->client == nullptr) {
    impl_->running = false;
    return;
  }
  es_client_t* client = impl_->client;
  impl_->client = nullptr;
  impl_->running = false;
  (void)es_unsubscribe_all(client);
  (void)es_delete_client(client);
}

bool ESClient::is_running() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->running;
}

bool ESClient::deadline_miss_mode_supported() noexcept {
#if defined(__MAC_OS_X_VERSION_MAX_ALLOWED) && __MAC_OS_X_VERSION_MAX_ALLOWED >= 270000
  if (__builtin_available(macOS 27.0, *)) {
    return true;
  }
#endif
  return false;
}

std::string native_event_name(std::uint32_t native_event_type) {
  switch (static_cast<es_event_type_t>(native_event_type)) {
    case ES_EVENT_TYPE_AUTH_EXEC:
      return "ES_EVENT_TYPE_AUTH_EXEC";
    case ES_EVENT_TYPE_AUTH_OPEN:
      return "ES_EVENT_TYPE_AUTH_OPEN";
    case ES_EVENT_TYPE_AUTH_RENAME:
      return "ES_EVENT_TYPE_AUTH_RENAME";
    case ES_EVENT_TYPE_AUTH_UNLINK:
      return "ES_EVENT_TYPE_AUTH_UNLINK";
    case ES_EVENT_TYPE_AUTH_TRUNCATE:
      return "ES_EVENT_TYPE_AUTH_TRUNCATE";
    case ES_EVENT_TYPE_NOTIFY_EXEC:
      return "ES_EVENT_TYPE_NOTIFY_EXEC";
    case ES_EVENT_TYPE_NOTIFY_FORK:
      return "ES_EVENT_TYPE_NOTIFY_FORK";
    case ES_EVENT_TYPE_NOTIFY_EXIT:
      return "ES_EVENT_TYPE_NOTIFY_EXIT";
    case ES_EVENT_TYPE_NOTIFY_SIGNAL:
      return "ES_EVENT_TYPE_NOTIFY_SIGNAL";
    case ES_EVENT_TYPE_NOTIFY_OPEN:
      return "ES_EVENT_TYPE_NOTIFY_OPEN";
    case ES_EVENT_TYPE_NOTIFY_CREATE:
      return "ES_EVENT_TYPE_NOTIFY_CREATE";
    case ES_EVENT_TYPE_NOTIFY_WRITE:
      return "ES_EVENT_TYPE_NOTIFY_WRITE";
    case ES_EVENT_TYPE_NOTIFY_RENAME:
      return "ES_EVENT_TYPE_NOTIFY_RENAME";
    case ES_EVENT_TYPE_NOTIFY_UNLINK:
      return "ES_EVENT_TYPE_NOTIFY_UNLINK";
    case ES_EVENT_TYPE_NOTIFY_TRUNCATE:
      return "ES_EVENT_TYPE_NOTIFY_TRUNCATE";
    case ES_EVENT_TYPE_NOTIFY_MOUNT:
      return "ES_EVENT_TYPE_NOTIFY_MOUNT";
    default:
      return "ES_EVENT_TYPE_" + std::to_string(native_event_type);
  }
}

}  // namespace agentlens::macos
