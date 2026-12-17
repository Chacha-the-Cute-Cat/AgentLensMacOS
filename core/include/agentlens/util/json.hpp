#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace agentlens::json {

class ParseError : public std::runtime_error {
 public:
  ParseError(std::string message, std::size_t offset);

  [[nodiscard]] std::size_t offset() const noexcept { return offset_; }

 private:
  std::size_t offset_;
};

class Value {
 public:
  enum class Type { Null, Bool, Int, UInt, Double, String, Array, Object };

  using Array = std::vector<Value>;
  using Object = std::map<std::string, Value, std::less<>>;

  Value();
  Value(std::nullptr_t);
  Value(bool value);
  Value(int value);
  Value(int64_t value);
  Value(uint64_t value);
  Value(double value);
  Value(const char* value);
  Value(std::string value);
  Value(std::string_view value);
  Value(Array value);
  Value(Object value);

  static Value object();
  static Value array();

  [[nodiscard]] Type type() const noexcept;
  [[nodiscard]] bool is_null() const noexcept;
  [[nodiscard]] bool is_bool() const noexcept;
  [[nodiscard]] bool is_int() const noexcept;
  [[nodiscard]] bool is_uint() const noexcept;
  [[nodiscard]] bool is_number() const noexcept;
  [[nodiscard]] bool is_double() const noexcept;
  [[nodiscard]] bool is_string() const noexcept;
  [[nodiscard]] bool is_array() const noexcept;
  [[nodiscard]] bool is_object() const noexcept;

  [[nodiscard]] bool as_bool() const;
  [[nodiscard]] int64_t as_int64() const;
  [[nodiscard]] uint64_t as_uint64() const;
  [[nodiscard]] double as_double() const;
  [[nodiscard]] const std::string& as_string() const;
  [[nodiscard]] const Array& as_array() const;
  [[nodiscard]] const Object& as_object() const;

  [[nodiscard]] Array& as_array();
  [[nodiscard]] Object& as_object();

  Value& operator[](std::string key);
  const Value& at(std::string_view key) const;
  Value& at(std::string_view key);
  const Value* find(std::string_view key) const;
  Value* find(std::string_view key);

  void push_back(Value value);
  [[nodiscard]] std::size_t size() const noexcept;
  [[nodiscard]] bool empty() const noexcept;

  bool operator==(const Value& other) const;

 private:
  using Storage =
      std::variant<std::nullptr_t, bool, int64_t, uint64_t, double, std::string, Array, Object>;
  Storage storage_;
};

[[nodiscard]] std::string stringify(const Value& value, bool pretty = false, int indent = 2);
[[nodiscard]] Value parse(std::string_view input);

}  // namespace agentlens::json
