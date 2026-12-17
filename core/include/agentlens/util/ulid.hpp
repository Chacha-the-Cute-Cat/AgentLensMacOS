#pragma once

#include <array>
#include <cstdint>
#include <string>

namespace agentlens {

[[nodiscard]] std::string generate_ulid();
[[nodiscard]] std::string generate_ulid(uint64_t timestamp_ms, const std::array<uint8_t, 10>& entropy);

}  // namespace agentlens
