#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace agentlens {

[[nodiscard]] std::string trim_ascii(std::string_view value);
[[nodiscard]] bool starts_with(std::string_view value, std::string_view prefix) noexcept;
[[nodiscard]] bool ends_with(std::string_view value, std::string_view suffix) noexcept;
[[nodiscard]] std::vector<std::string> split(std::string_view value, char separator);
[[nodiscard]] std::string join(const std::vector<std::string>& values, std::string_view separator);
[[nodiscard]] std::string lowercase_ascii(std::string_view value);
[[nodiscard]] std::string hex_encode(const uint8_t* data, std::size_t size);
[[nodiscard]] std::string basename_of(std::string_view path);

}  // namespace agentlens
