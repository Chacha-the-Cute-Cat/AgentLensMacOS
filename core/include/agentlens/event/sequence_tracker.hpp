#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>

namespace agentlens {

class SequenceTracker {
 public:
  struct Observation {
    bool first_observation = false;
    bool has_gap = false;
    bool regressed = false;
    uint64_t expected_source_sequence = 0;
    uint64_t received_source_sequence = 0;
    uint64_t missing = 0;
  };

  Observation observe(std::string_view stream, uint64_t source_sequence);
  void reset(std::string_view stream);
  void clear();

 private:
  std::unordered_map<std::string, uint64_t> next_expected_;
};

}  // namespace agentlens
