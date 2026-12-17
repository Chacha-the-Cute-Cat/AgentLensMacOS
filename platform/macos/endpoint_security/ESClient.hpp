#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace agentlens::macos {

enum class DeadlineMissMode { Unset, Kill, FailClosed, FailOpen };

class ESClient {
 public:
  using MessageHandler = std::function<void(void* client, const void* message)>;

  ESClient();
  ~ESClient();

  ESClient(const ESClient&) = delete;
  ESClient& operator=(const ESClient&) = delete;

  bool start(const std::vector<std::uint32_t>& native_event_types, bool descendants_only,
             DeadlineMissMode deadline_miss_mode, MessageHandler handler, std::string& error);
  void stop();
  [[nodiscard]] bool is_running() const noexcept;
  [[nodiscard]] static bool deadline_miss_mode_supported() noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

[[nodiscard]] std::string native_event_name(std::uint32_t native_event_type);

}  // namespace agentlens::macos
