#include "test_framework.hpp"

#include <exception>
#include <iostream>
#include <string>

int main() {
  const auto& tests = agentlens::test::registry();
  std::size_t passed = 0;
  std::size_t failed = 0;

  for (const auto& test : tests) {
    try {
      test.function();
      ++passed;
      std::cout << "[ PASS ] " << test.name << "\n";
    } catch (const std::exception& exception) {
      ++failed;
      std::cerr << "[ FAIL ] " << test.name << "\n  " << exception.what() << "\n";
    } catch (...) {
      ++failed;
      std::cerr << "[ FAIL ] " << test.name << "\n  unknown exception\n";
    }
  }

  std::cout << "\n" << passed << " passed, " << failed << " failed, " << tests.size()
            << " total\n";
  return failed == 0 ? 0 : 1;
}
