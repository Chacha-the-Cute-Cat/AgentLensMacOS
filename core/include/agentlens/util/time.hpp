#pragma once

#include <cstdint>
#include <string>

namespace agentlens {

struct Timestamps {
  uint64_t realtime_ns = 0;
  uint64_t monotonic_ns = 0;
};

[[nodiscard]] Timestamps capture_timestamps();
[[nodiscard]] uint64_t realtime_time_ns();
[[nodiscard]] uint64_t monotonic_time_ns();
[[nodiscard]] std::string format_utc_ns(uint64_t realtime_ns);

}  // namespace agentlens
