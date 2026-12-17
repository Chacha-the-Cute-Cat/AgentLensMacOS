#pragma once

#include <cmath>
#include <concepts>
#include <exception>
#include <iostream>
#include <optional>
#include <ostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <typeinfo>
#include <vector>

namespace agentlens::test {

struct TestCase {
  std::string name;
  void (*function)();
};

inline std::vector<TestCase>& registry() {
  static std::vector<TestCase> tests;
  return tests;
}

struct Registrar {
  Registrar(const char* name, void (*function)()) {
    registry().push_back(TestCase{name, function});
  }
};

class AssertionFailure : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

template <typename T>
std::string value_to_string(const T& value) {
  using U = std::remove_cvref_t<T>;
  if constexpr (std::is_same_v<U, std::string>) {
    return "\"" + value + "\"";
  } else if constexpr (std::is_convertible_v<const U&, std::string_view>) {
    return "\"" + std::string(std::string_view(value)) + "\"";
  } else if constexpr (std::is_same_v<U, bool>) {
    return value ? "true" : "false";
  } else if constexpr (requires(std::ostream& output, const U& item) { output << item; }) {
    std::ostringstream output;
    output << value;
    return output.str();
  } else {
    return "<unprintable>";
  }
}

template <typename T>
std::string optional_to_string(const std::optional<T>& value) {
  if (!value.has_value()) {
    return "nullopt";
  }
  return "optional(" + value_to_string(*value) + ")";
}

[[noreturn]] inline void fail(const char* file, int line, const std::string& message) {
  throw AssertionFailure(std::string(file) + ":" + std::to_string(line) + ": " + message);
}

inline void expect_true(bool condition, const char* expression, const char* file, int line) {
  if (!condition) {
    fail(file, line, std::string("expected true: ") + expression);
  }
}

inline void expect_false(bool condition, const char* expression, const char* file, int line) {
  if (condition) {
    fail(file, line, std::string("expected false: ") + expression);
  }
}

template <typename A, typename B>
void expect_eq(const A& left, const B& right, const char* left_expression,
               const char* right_expression, const char* file, int line) {
  if (!(left == right)) {
    fail(file, line,
         std::string("expected ") + left_expression + " == " + right_expression + "\n  left:  " +
             value_to_string(left) + "\n  right: " + value_to_string(right));
  }
}

template <typename A, typename B>
void expect_ne(const A& left, const B& right, const char* left_expression,
               const char* right_expression, const char* file, int line) {
  if (left == right) {
    fail(file, line,
         std::string("expected ") + left_expression + " != " + right_expression + "\n  both:  " +
             value_to_string(left));
  }
}

inline void expect_near(double left, double right, double epsilon, const char* left_expression,
                        const char* right_expression, const char* file, int line) {
  if (std::fabs(left - right) > epsilon) {
    fail(file, line, std::string("expected ") + left_expression + " near " + right_expression +
                         "\n  left:  " + value_to_string(left) + "\n  right: " +
                         value_to_string(right));
  }
}


template <typename A, typename B>
void expect_lt(const A& left, const B& right, const char* left_expression,
               const char* right_expression, const char* file, int line) {
  if (!(left < right)) {
    fail(file, line, std::string("expected ") + left_expression + " < " + right_expression +
                         "\n  left:  " + value_to_string(left) + "\n  right: " +
                         value_to_string(right));
  }
}

template <typename A, typename B>
void expect_le(const A& left, const B& right, const char* left_expression,
               const char* right_expression, const char* file, int line) {
  if (!(left <= right)) {
    fail(file, line, std::string("expected ") + left_expression + " <= " + right_expression +
                         "\n  left:  " + value_to_string(left) + "\n  right: " +
                         value_to_string(right));
  }
}

template <typename A, typename B>
void expect_gt(const A& left, const B& right, const char* left_expression,
               const char* right_expression, const char* file, int line) {
  if (!(left > right)) {
    fail(file, line, std::string("expected ") + left_expression + " > " + right_expression +
                         "\n  left:  " + value_to_string(left) + "\n  right: " +
                         value_to_string(right));
  }
}

template <typename A, typename B>
void expect_ge(const A& left, const B& right, const char* left_expression,
               const char* right_expression, const char* file, int line) {
  if (!(left >= right)) {
    fail(file, line, std::string("expected ") + left_expression + " >= " + right_expression +
                         "\n  left:  " + value_to_string(left) + "\n  right: " +
                         value_to_string(right));
  }
}

template <typename Exception, typename Function>
void expect_throw(Function&& function, const char* expression, const char* file, int line) {
  try {
    function();
  } catch (const Exception&) {
    return;
  } catch (const std::exception& exception) {
    fail(file, line, std::string("expected ") + expression + " to throw " + typeid(Exception).name() +
                         ", caught: " + exception.what());
  } catch (...) {
    fail(file, line, std::string("expected ") + expression + " to throw " + typeid(Exception).name() +
                         ", caught unknown exception");
  }
  fail(file, line, std::string("expected ") + expression + " to throw " + typeid(Exception).name());
}

template <typename Function>
void expect_no_throw(Function&& function, const char* expression, const char* file, int line) {
  try {
    function();
  } catch (const std::exception& exception) {
    fail(file, line, std::string("expected no exception from ") + expression + ", caught: " +
                         exception.what());
  }
}

}  // namespace agentlens::test

#define AL_TEST(name)                                                              \
  static void name();                                                              \
  static ::agentlens::test::Registrar al_registrar_##name(#name, &name);           \
  static void name()

#define EXPECT_TRUE(expression) \
  ::agentlens::test::expect_true(static_cast<bool>(expression), #expression, __FILE__, __LINE__)

#define EXPECT_FALSE(expression) \
  ::agentlens::test::expect_false(static_cast<bool>(expression), #expression, __FILE__, __LINE__)

#define EXPECT_EQ(left, right) \
  ::agentlens::test::expect_eq((left), (right), #left, #right, __FILE__, __LINE__)

#define EXPECT_NE(left, right) \
  ::agentlens::test::expect_ne((left), (right), #left, #right, __FILE__, __LINE__)

#define EXPECT_NEAR(left, right, epsilon) \
  ::agentlens::test::expect_near((left), (right), (epsilon), #left, #right, __FILE__, __LINE__)


#define EXPECT_LT(left, right) \
  ::agentlens::test::expect_lt((left), (right), #left, #right, __FILE__, __LINE__)

#define EXPECT_LE(left, right) \
  ::agentlens::test::expect_le((left), (right), #left, #right, __FILE__, __LINE__)

#define EXPECT_GT(left, right) \
  ::agentlens::test::expect_gt((left), (right), #left, #right, __FILE__, __LINE__)

#define EXPECT_GE(left, right) \
  ::agentlens::test::expect_ge((left), (right), #left, #right, __FILE__, __LINE__)

#define EXPECT_THROW(expression, exception_type) \
  ::agentlens::test::expect_throw<exception_type>([&] { (void)(expression); }, #expression, __FILE__, __LINE__)

#define EXPECT_NO_THROW(expression) \
  ::agentlens::test::expect_no_throw([&] { (void)(expression); }, #expression, __FILE__, __LINE__)
