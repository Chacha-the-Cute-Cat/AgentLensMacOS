#include "agentlens/util/ulid.hpp"

#include "agentlens/util/time.hpp"

#include <cstdint>
#include <random>
#include <string>

#if defined(__APPLE__)
#include <cstdlib>
#elif defined(__linux__)
#include <sys/random.h>
#endif

namespace agentlens {
namespace {

constexpr char kCrockfordBase32[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

std::array<uint8_t, 10> random_entropy() {
  std::array<uint8_t, 10> entropy{};
#if defined(__APPLE__)
  arc4random_buf(entropy.data(), entropy.size());
  return entropy;
#elif defined(__linux__)
  std::size_t filled = 0;
  while (filled < entropy.size()) {
    const ssize_t result =
        getrandom(entropy.data() + filled, entropy.size() - filled, 0);
    if (result <= 0) {
      break;
    }
    filled += static_cast<std::size_t>(result);
  }
  if (filled == entropy.size()) {
    return entropy;
  }
#endif
  std::random_device random;
  for (std::size_t i = 0; i < entropy.size(); ++i) {
    entropy[i] = static_cast<uint8_t>(random() & 0xFFU);
  }
  return entropy;
}

}  // namespace

std::string generate_ulid(uint64_t timestamp_ms, const std::array<uint8_t, 10>& entropy) {
  std::array<uint8_t, 16> bytes{};
  const uint64_t masked_timestamp = timestamp_ms & 0x0000FFFFFFFFFFFFULL;
  bytes[0] = static_cast<uint8_t>((masked_timestamp >> 40U) & 0xFFU);
  bytes[1] = static_cast<uint8_t>((masked_timestamp >> 32U) & 0xFFU);
  bytes[2] = static_cast<uint8_t>((masked_timestamp >> 24U) & 0xFFU);
  bytes[3] = static_cast<uint8_t>((masked_timestamp >> 16U) & 0xFFU);
  bytes[4] = static_cast<uint8_t>((masked_timestamp >> 8U) & 0xFFU);
  bytes[5] = static_cast<uint8_t>(masked_timestamp & 0xFFU);
  for (std::size_t i = 0; i < entropy.size(); ++i) {
    bytes[6 + i] = entropy[i];
  }

  std::string output;
  output.reserve(26);
  for (int group = 0; group < 26; ++group) {
    uint32_t value = 0;
    for (int bit = 0; bit < 5; ++bit) {
      const int bit_index = group * 5 + bit - 2;
      uint32_t current = 0;
      if (bit_index >= 0) {
        const auto byte_index = static_cast<std::size_t>(bit_index / 8);
        const int shift = 7 - (bit_index % 8);
        current = (bytes[byte_index] >> shift) & 0x01U;
      }
      value = (value << 1U) | current;
    }
    output.push_back(kCrockfordBase32[value]);
  }
  return output;
}

std::string generate_ulid() {
  return generate_ulid(realtime_time_ns() / 1'000'000ULL, random_entropy());
}

}  // namespace agentlens
