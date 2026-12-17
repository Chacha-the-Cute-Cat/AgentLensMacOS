#include "agentlens/util/time.hpp"

#include <chrono>
#include <cstdio>
#include <ctime>

namespace agentlens {
namespace {

std::tm utc_time(time_t value) {
  std::tm result{};
#if defined(_WIN32)
  gmtime_s(&result, &value);
#else
  gmtime_r(&value, &result);
#endif
  return result;
}

}  // namespace

uint64_t realtime_time_ns() {
  const auto now = std::chrono::system_clock::now().time_since_epoch();
  const auto nanoseconds = std::chrono::duration_cast<std::chrono::nanoseconds>(now).count();
  return nanoseconds > 0 ? static_cast<uint64_t>(nanoseconds) : 0;
}

uint64_t monotonic_time_ns() {
  const auto now = std::chrono::steady_clock::now().time_since_epoch();
  return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
}

Timestamps capture_timestamps() {
  const auto now = std::chrono::system_clock::now().time_since_epoch();
  return Timestamps{
      static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(now).count()),
      static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::nanoseconds>(
              std::chrono::steady_clock::now().time_since_epoch())
              .count()),
  };
}

std::string format_utc_ns(uint64_t realtime_ns) {
  const uint64_t seconds = realtime_ns / 1'000'000'000ULL;
  const uint64_t nanoseconds = realtime_ns % 1'000'000'000ULL;
  const std::tm tm = utc_time(static_cast<time_t>(seconds));

  char date_time[40] = {};
  if (std::strftime(date_time, sizeof(date_time), "%Y-%m-%dT%H:%M:%S", &tm) == 0) {
    return "1970-01-01T00:00:00.000000000Z";
  }

  char output[64] = {};
  std::snprintf(output, sizeof(output), "%s.%09lluZ", date_time,
                static_cast<unsigned long long>(nanoseconds));
  return std::string(output);
}

}  // namespace agentlens
