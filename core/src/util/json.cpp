#include "agentlens/util/json.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdlib>
#include <iomanip>
#include <limits>
#include <locale>
#include <sstream>
#include <system_error>
#include <utility>

namespace agentlens::json {
namespace {

constexpr int kMaxParseDepth = 128;

[[nodiscard]] std::string make_error_message(std::string_view message, std::size_t offset) {
  return std::string(message) + " at byte offset " + std::to_string(offset);
}

[[nodiscard]] bool is_digit(char value) noexcept { return value >= '0' && value <= '9'; }

int hex_digit(char value) noexcept {
  if (value >= '0' && value <= '9') {
    return value - '0';
  }
  if (value >= 'a' && value <= 'f') {
    return 10 + (value - 'a');
  }
  if (value >= 'A' && value <= 'F') {
    return 10 + (value - 'A');
  }
  return -1;
}

void append_utf8(std::string& output, uint32_t codepoint) {
  if (codepoint <= 0x7F) {
    output.push_back(static_cast<char>(codepoint));
  } else if (codepoint <= 0x7FF) {
    output.push_back(static_cast<char>(0xC0 | (codepoint >> 6)));
    output.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
  } else if (codepoint <= 0xFFFF) {
    output.push_back(static_cast<char>(0xE0 | (codepoint >> 12)));
    output.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3F)));
    output.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
  } else {
    output.push_back(static_cast<char>(0xF0 | (codepoint >> 18)));
    output.push_back(static_cast<char>(0x80 | ((codepoint >> 12) & 0x3F)));
    output.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3F)));
    output.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
  }
}

class Parser {
 public:
  explicit Parser(std::string_view input) : input_(input) {}

  Value parse() {
    skip_whitespace();
    Value value = parse_value(0);
    skip_whitespace();
    if (position_ != input_.size()) {
      fail("unexpected trailing characters");
    }
    return value;
  }

 private:
  [[noreturn]] void fail(std::string_view message, std::size_t offset) const {
    throw ParseError(make_error_message(message, offset), offset);
  }

  [[noreturn]] void fail(std::string_view message) const { fail(message, position_); }

  void skip_whitespace() noexcept {
    while (position_ < input_.size()) {
      const char ch = input_[position_];
      if (ch == ' ' || ch == '\n' || ch == '\r' || ch == '\t') {
        ++position_;
      } else {
        break;
      }
    }
  }

  bool consume(char expected) noexcept {
    if (position_ < input_.size() && input_[position_] == expected) {
      ++position_;
      return true;
    }
    return false;
  }

  void consume_literal(std::string_view literal) {
    if (input_.substr(position_, literal.size()) != literal) {
      fail("invalid literal");
    }
    position_ += literal.size();
  }

  Value parse_value(int depth) {
    if (depth > kMaxParseDepth) {
      fail("maximum JSON nesting depth exceeded");
    }
    if (position_ >= input_.size()) {
      fail("unexpected end of input");
    }

    const char ch = input_[position_];
    switch (ch) {
      case 'n':
        consume_literal("null");
        return Value();
      case 't':
        consume_literal("true");
        return Value(true);
      case 'f':
        consume_literal("false");
        return Value(false);
      case '"':
        return Value(parse_string());
      case '[':
        return parse_array(depth);
      case '{':
        return parse_object(depth);
      default:
        if (ch == '-' || is_digit(ch)) {
          return parse_number();
        }
        fail("unexpected character");
    }
  }

  uint32_t parse_hex_quad() {
    if (input_.size() - position_ < 4) {
      fail("incomplete unicode escape");
    }
    uint32_t value = 0;
    for (int i = 0; i < 4; ++i) {
      const int digit = hex_digit(input_[position_++]);
      if (digit < 0) {
        fail("invalid unicode escape");
      }
      value = (value << 4U) | static_cast<uint32_t>(digit);
    }
    return value;
  }

  std::string parse_string() {
    if (!consume('"')) {
      fail("expected string");
    }

    std::string output;
    while (position_ < input_.size()) {
      const unsigned char ch = static_cast<unsigned char>(input_[position_++]);
      if (ch == '"') {
        return output;
      }
      if (ch == '\\') {
        if (position_ >= input_.size()) {
          fail("unterminated escape sequence");
        }
        const char escaped = input_[position_++];
        switch (escaped) {
          case '"':
            output.push_back('"');
            break;
          case '\\':
            output.push_back('\\');
            break;
          case '/':
            output.push_back('/');
            break;
          case 'b':
            output.push_back('\b');
            break;
          case 'f':
            output.push_back('\f');
            break;
          case 'n':
            output.push_back('\n');
            break;
          case 'r':
            output.push_back('\r');
            break;
          case 't':
            output.push_back('\t');
            break;
          case 'u': {
            uint32_t codepoint = parse_hex_quad();
            if (codepoint >= 0xD800 && codepoint <= 0xDBFF) {
              if (input_.size() - position_ < 2 || input_[position_] != '\\' ||
                  input_[position_ + 1] != 'u') {
                fail("high surrogate must be followed by a low surrogate");
              }
              position_ += 2;
              const uint32_t low = parse_hex_quad();
              if (low < 0xDC00 || low > 0xDFFF) {
                fail("invalid low surrogate");
              }
              codepoint = 0x10000 + ((codepoint - 0xD800) << 10U) + (low - 0xDC00);
            } else if (codepoint >= 0xDC00 && codepoint <= 0xDFFF) {
              fail("unexpected low surrogate");
            }
            append_utf8(output, codepoint);
            break;
          }
          default:
            fail("unsupported escape sequence");
        }
        continue;
      }
      if (ch < 0x20) {
        fail("unescaped control character in string");
      }
      output.push_back(static_cast<char>(ch));
    }

    fail("unterminated string");
  }

  Value parse_number() {
    const std::size_t start = position_;
    bool negative = false;
    if (consume('-')) {
      negative = true;
    }

    if (position_ >= input_.size()) {
      fail("incomplete number");
    }

    if (input_[position_] == '0') {
      ++position_;
      if (position_ < input_.size() && is_digit(input_[position_])) {
        fail("leading zeros are not allowed");
      }
    } else if (input_[position_] >= '1' && input_[position_] <= '9') {
      while (position_ < input_.size() && is_digit(input_[position_])) {
        ++position_;
      }
    } else {
      fail("invalid number");
    }

    bool has_fraction = false;
    bool has_exponent = false;

    if (position_ < input_.size() && input_[position_] == '.') {
      has_fraction = true;
      ++position_;
      if (position_ >= input_.size() || !is_digit(input_[position_])) {
        fail("fraction requires at least one digit");
      }
      while (position_ < input_.size() && is_digit(input_[position_])) {
        ++position_;
      }
    }

    if (position_ < input_.size() && (input_[position_] == 'e' || input_[position_] == 'E')) {
      has_exponent = true;
      ++position_;
      if (position_ < input_.size() && (input_[position_] == '+' || input_[position_] == '-')) {
        ++position_;
      }
      if (position_ >= input_.size() || !is_digit(input_[position_])) {
        fail("exponent requires at least one digit");
      }
      while (position_ < input_.size() && is_digit(input_[position_])) {
        ++position_;
      }
    }

    const std::string token(input_.substr(start, position_ - start));

    if (!has_fraction && !has_exponent) {
      if (negative) {
        int64_t value = 0;
        const auto result = std::from_chars(token.data(), token.data() + token.size(), value);
        if (result.ec == std::errc() && result.ptr == token.data() + token.size()) {
          return Value(value);
        }
      } else {
        uint64_t value = 0;
        const auto result = std::from_chars(token.data(), token.data() + token.size(), value);
        if (result.ec == std::errc() && result.ptr == token.data() + token.size()) {
          return Value(value);
        }
      }
    }

    // std::from_chars for floating-point types was not available in libc++
    // until version 20 (newer than the macOS 15 toolchain). Use an
    // explicitly locale-independent stream conversion instead.
    double value = 0.0;
    std::istringstream stream(token);
    stream.imbue(std::locale::classic());
    stream >> std::noskipws >> value;
    if (stream.fail() || !stream.eof() || !std::isfinite(value)) {
      fail("number is outside the supported range", start);
    }
    return Value(value);
  }

  Value parse_array(int depth) {
    consume('[');
    Value::Array values;
    skip_whitespace();
    if (consume(']')) {
      return Value(std::move(values));
    }

    while (true) {
      skip_whitespace();
      values.push_back(parse_value(depth + 1));
      skip_whitespace();
      if (consume(']')) {
        break;
      }
      if (!consume(',')) {
        fail("expected ',' or ']' in array");
      }
      skip_whitespace();
      if (position_ < input_.size() && input_[position_] == ']') {
        fail("trailing comma in array");
      }
    }
    return Value(std::move(values));
  }

  Value parse_object(int depth) {
    consume('{');
    Value::Object object;
    skip_whitespace();
    if (consume('}')) {
      return Value(std::move(object));
    }

    while (true) {
      skip_whitespace();
      if (position_ >= input_.size() || input_[position_] != '"') {
        fail("expected object key string");
      }
      const std::size_t key_offset = position_;
      std::string key = parse_string();
      skip_whitespace();
      if (!consume(':')) {
        fail("expected ':' after object key");
      }
      skip_whitespace();
      Value value = parse_value(depth + 1);
      const auto [_, inserted] = object.emplace(std::move(key), std::move(value));
      if (!inserted) {
        fail("duplicate object key", key_offset);
      }
      skip_whitespace();
      if (consume('}')) {
        break;
      }
      if (!consume(',')) {
        fail("expected ',' or '}' in object");
      }
      skip_whitespace();
      if (position_ < input_.size() && input_[position_] == '}') {
        fail("trailing comma in object");
      }
    }
    return Value(std::move(object));
  }

  std::string_view input_;
  std::size_t position_ = 0;
};

void append_indent(std::string& output, int depth, int indent) {
  output.append(static_cast<std::size_t>(depth * indent), ' ');
}

void append_escaped_string(std::string& output, std::string_view value) {
  static constexpr char kHex[] = "0123456789abcdef";
  output.push_back('"');
  for (const unsigned char ch : value) {
    switch (ch) {
      case '"':
        output.append("\\\"");
        break;
      case '\\':
        output.append("\\\\");
        break;
      case '\b':
        output.append("\\b");
        break;
      case '\f':
        output.append("\\f");
        break;
      case '\n':
        output.append("\\n");
        break;
      case '\r':
        output.append("\\r");
        break;
      case '\t':
        output.append("\\t");
        break;
      default:
        if (ch < 0x20) {
          output.append("\\u00");
          output.push_back(kHex[(ch >> 4U) & 0x0FU]);
          output.push_back(kHex[ch & 0x0FU]);
        } else {
          output.push_back(static_cast<char>(ch));
        }
        break;
    }
  }
  output.push_back('"');
}

void append_double(std::string& output, double value) {
  if (!std::isfinite(value)) {
    throw std::runtime_error("cannot serialize non-finite JSON number");
  }
  std::ostringstream stream;
  stream.imbue(std::locale::classic());
  stream << std::setprecision(std::numeric_limits<double>::max_digits10) << value;
  std::string encoded = stream.str();
  if (encoded.find('.') == std::string::npos && encoded.find('e') == std::string::npos &&
      encoded.find('E') == std::string::npos) {
    encoded.append(".0");
  }
  output.append(encoded);
}

void stringify_into(std::string& output, const Value& value, bool pretty, int indent, int depth) {
  switch (value.type()) {
    case Value::Type::Null:
      output.append("null");
      break;
    case Value::Type::Bool:
      output.append(value.as_bool() ? "true" : "false");
      break;
    case Value::Type::Int:
      output.append(std::to_string(value.as_int64()));
      break;
    case Value::Type::UInt:
      output.append(std::to_string(value.as_uint64()));
      break;
    case Value::Type::Double:
      append_double(output, value.as_double());
      break;
    case Value::Type::String:
      append_escaped_string(output, value.as_string());
      break;
    case Value::Type::Array: {
      const auto& array = value.as_array();
      if (array.empty()) {
        output.append("[]");
        break;
      }
      output.push_back('[');
      for (std::size_t i = 0; i < array.size(); ++i) {
        if (i > 0) {
          output.push_back(',');
        }
        if (pretty) {
          output.push_back('\n');
          append_indent(output, depth + 1, indent);
        }
        stringify_into(output, array[i], pretty, indent, depth + 1);
      }
      if (pretty) {
        output.push_back('\n');
        append_indent(output, depth, indent);
      }
      output.push_back(']');
      break;
    }
    case Value::Type::Object: {
      const auto& object = value.as_object();
      if (object.empty()) {
        output.append("{}");
        break;
      }
      output.push_back('{');
      bool first = true;
      for (const auto& [key, member] : object) {
        if (!first) {
          output.push_back(',');
        }
        first = false;
        if (pretty) {
          output.push_back('\n');
          append_indent(output, depth + 1, indent);
        }
        append_escaped_string(output, key);
        output.append(pretty ? ": " : ":");
        stringify_into(output, member, pretty, indent, depth + 1);
      }
      if (pretty) {
        output.push_back('\n');
        append_indent(output, depth, indent);
      }
      output.push_back('}');
      break;
    }
  }
}

}  // namespace

ParseError::ParseError(std::string message, std::size_t offset)
    : std::runtime_error(message), offset_(offset) {}

Value::Value() : storage_(nullptr) {}
Value::Value(std::nullptr_t) : storage_(nullptr) {}
Value::Value(bool value) : storage_(value) {}
Value::Value(int value)
    : storage_(value >= 0 ? Storage(static_cast<uint64_t>(value)) : Storage(static_cast<int64_t>(value))) {}
Value::Value(int64_t value) : storage_(value) {}
Value::Value(uint64_t value) : storage_(value) {}
Value::Value(double value) : storage_(value) {}
Value::Value(const char* value) : storage_(std::string(value == nullptr ? "" : value)) {}
Value::Value(std::string value) : storage_(std::move(value)) {}
Value::Value(std::string_view value) : storage_(std::string(value)) {}
Value::Value(Array value) : storage_(std::move(value)) {}
Value::Value(Object value) : storage_(std::move(value)) {}

Value Value::object() { return Value(Object{}); }
Value Value::array() { return Value(Array{}); }

Value::Type Value::type() const noexcept {
  switch (storage_.index()) {
    case 0:
      return Type::Null;
    case 1:
      return Type::Bool;
    case 2:
      return Type::Int;
    case 3:
      return Type::UInt;
    case 4:
      return Type::Double;
    case 5:
      return Type::String;
    case 6:
      return Type::Array;
    default:
      return Type::Object;
  }
}

bool Value::is_null() const noexcept { return std::holds_alternative<std::nullptr_t>(storage_); }
bool Value::is_bool() const noexcept { return std::holds_alternative<bool>(storage_); }
bool Value::is_int() const noexcept { return std::holds_alternative<int64_t>(storage_); }
bool Value::is_uint() const noexcept { return std::holds_alternative<uint64_t>(storage_); }
bool Value::is_double() const noexcept { return std::holds_alternative<double>(storage_); }
bool Value::is_number() const noexcept { return is_int() || is_uint() || is_double(); }
bool Value::is_string() const noexcept { return std::holds_alternative<std::string>(storage_); }
bool Value::is_array() const noexcept { return std::holds_alternative<Array>(storage_); }
bool Value::is_object() const noexcept { return std::holds_alternative<Object>(storage_); }

bool Value::as_bool() const {
  if (!is_bool()) {
    throw std::runtime_error("JSON value is not a boolean");
  }
  return std::get<bool>(storage_);
}

int64_t Value::as_int64() const {
  if (is_int()) {
    return std::get<int64_t>(storage_);
  }
  if (is_uint()) {
    const uint64_t value = std::get<uint64_t>(storage_);
    if (value <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
      return static_cast<int64_t>(value);
    }
  }
  if (is_double()) {
    const double value = std::get<double>(storage_);
    if (std::isfinite(value) && value >= static_cast<double>(std::numeric_limits<int64_t>::min()) &&
        value <= static_cast<double>(std::numeric_limits<int64_t>::max()) &&
        std::floor(value) == value) {
      return static_cast<int64_t>(value);
    }
  }
  throw std::runtime_error("JSON value cannot be represented as int64");
}

uint64_t Value::as_uint64() const {
  if (is_uint()) {
    return std::get<uint64_t>(storage_);
  }
  if (is_int()) {
    const int64_t value = std::get<int64_t>(storage_);
    if (value >= 0) {
      return static_cast<uint64_t>(value);
    }
  }
  if (is_double()) {
    const double value = std::get<double>(storage_);
    if (std::isfinite(value) && value >= 0.0 &&
        value < static_cast<double>(std::numeric_limits<uint64_t>::max()) &&
        std::floor(value) == value) {
      return static_cast<uint64_t>(value);
    }
  }
  throw std::runtime_error("JSON value cannot be represented as uint64");
}

double Value::as_double() const {
  if (is_double()) {
    return std::get<double>(storage_);
  }
  if (is_int()) {
    return static_cast<double>(std::get<int64_t>(storage_));
  }
  if (is_uint()) {
    return static_cast<double>(std::get<uint64_t>(storage_));
  }
  throw std::runtime_error("JSON value is not a number");
}

const std::string& Value::as_string() const {
  if (!is_string()) {
    throw std::runtime_error("JSON value is not a string");
  }
  return std::get<std::string>(storage_);
}

const Value::Array& Value::as_array() const {
  if (!is_array()) {
    throw std::runtime_error("JSON value is not an array");
  }
  return std::get<Array>(storage_);
}

const Value::Object& Value::as_object() const {
  if (!is_object()) {
    throw std::runtime_error("JSON value is not an object");
  }
  return std::get<Object>(storage_);
}

Value::Array& Value::as_array() {
  if (!is_array()) {
    throw std::runtime_error("JSON value is not an array");
  }
  return std::get<Array>(storage_);
}

Value::Object& Value::as_object() {
  if (!is_object()) {
    throw std::runtime_error("JSON value is not an object");
  }
  return std::get<Object>(storage_);
}

Value& Value::operator[](std::string key) {
  if (is_null()) {
    storage_ = Object{};
  }
  return as_object()[std::move(key)];
}

const Value& Value::at(std::string_view key) const {
  const auto& object = as_object();
  const auto it = object.find(key);
  if (it == object.end()) {
    throw std::runtime_error("missing JSON object key: " + std::string(key));
  }
  return it->second;
}

Value& Value::at(std::string_view key) {
  auto& object = as_object();
  const auto it = object.find(key);
  if (it == object.end()) {
    throw std::runtime_error("missing JSON object key: " + std::string(key));
  }
  return it->second;
}

const Value* Value::find(std::string_view key) const {
  if (!is_object()) {
    return nullptr;
  }
  const auto& object = std::get<Object>(storage_);
  const auto it = object.find(key);
  return it == object.end() ? nullptr : &it->second;
}

Value* Value::find(std::string_view key) {
  if (!is_object()) {
    return nullptr;
  }
  auto& object = std::get<Object>(storage_);
  const auto it = object.find(key);
  return it == object.end() ? nullptr : &it->second;
}

void Value::push_back(Value value) {
  if (is_null()) {
    storage_ = Array{};
  }
  as_array().push_back(std::move(value));
}

std::size_t Value::size() const noexcept {
  if (is_array()) {
    return std::get<Array>(storage_).size();
  }
  if (is_object()) {
    return std::get<Object>(storage_).size();
  }
  if (is_string()) {
    return std::get<std::string>(storage_).size();
  }
  return 0;
}

bool Value::empty() const noexcept { return size() == 0; }

bool Value::operator==(const Value& other) const { return storage_ == other.storage_; }

std::string stringify(const Value& value, bool pretty, int indent) {
  std::string output;
  stringify_into(output, value, pretty, indent, 0);
  return output;
}

Value parse(std::string_view input) { return Parser(input).parse(); }

}  // namespace agentlens::json
