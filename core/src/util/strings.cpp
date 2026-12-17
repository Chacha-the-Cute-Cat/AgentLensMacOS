#include "agentlens/util/strings.hpp"

#include <cctype>
#include <sstream>

namespace agentlens {

std::string trim_ascii(std::string_view value) {
  std::size_t begin = 0;
  while (begin < value.size()) {
    const char ch = value[begin];
    if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
      ++begin;
    } else {
      break;
    }
  }
  std::size_t end = value.size();
  while (end > begin) {
    const char ch = value[end - 1];
    if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
      --end;
    } else {
      break;
    }
  }
  return std::string(value.substr(begin, end - begin));
}

bool starts_with(std::string_view value, std::string_view prefix) noexcept {
  return value.size() >= prefix.size() && value.substr(0, prefix.size()) == prefix;
}

bool ends_with(std::string_view value, std::string_view suffix) noexcept {
  return value.size() >= suffix.size() &&
         value.substr(value.size() - suffix.size(), suffix.size()) == suffix;
}

std::vector<std::string> split(std::string_view value, char separator) {
  std::vector<std::string> parts;
  if (value.empty()) {
    return parts;
  }
  std::size_t start = 0;
  while (true) {
    const std::size_t position = value.find(separator, start);
    if (position == std::string_view::npos) {
      parts.emplace_back(value.substr(start));
      break;
    }
    parts.emplace_back(value.substr(start, position - start));
    start = position + 1;
  }
  return parts;
}

std::string join(const std::vector<std::string>& values, std::string_view separator) {
  std::string output;
  for (std::size_t i = 0; i < values.size(); ++i) {
    if (i > 0) {
      output.append(separator);
    }
    output.append(values[i]);
  }
  return output;
}

std::string lowercase_ascii(std::string_view value) {
  std::string output(value);
  for (char& ch : output) {
    ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
  }
  return output;
}

std::string hex_encode(const uint8_t* data, std::size_t size) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string output;
  output.reserve(size * 2);
  for (std::size_t i = 0; i < size; ++i) {
    output.push_back(kHex[(data[i] >> 4U) & 0x0FU]);
    output.push_back(kHex[data[i] & 0x0FU]);
  }
  return output;
}

std::string basename_of(std::string_view path) {
  if (path.empty()) {
    return {};
  }
  std::size_t end = path.size();
  while (end > 1 && path[end - 1] == '/') {
    --end;
  }
  const std::size_t separator = path.rfind('/', end - 1);
  if (separator == std::string_view::npos) {
    return std::string(path.substr(0, end));
  }
  return std::string(path.substr(separator + 1, end - separator - 1));
}

}  // namespace agentlens
