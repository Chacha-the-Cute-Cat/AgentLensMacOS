#include "agentlens/event/sequence_tracker.hpp"

#include <limits>

namespace agentlens {

SequenceTracker::Observation SequenceTracker::observe(std::string_view stream,
                                                       uint64_t source_sequence) {
  Observation observation;
  if (source_sequence == 0) {
    return observation;
  }

  observation.received_source_sequence = source_sequence;

  const std::string key(stream);
  const auto it = next_expected_.find(key);
  if (it == next_expected_.end()) {
    observation.first_observation = true;
    observation.expected_source_sequence = source_sequence;
    next_expected_.emplace(
        key, source_sequence == std::numeric_limits<uint64_t>::max()
                 ? source_sequence
                 : source_sequence + 1);
    return observation;
  }

  const uint64_t expected = it->second;
  if (source_sequence == expected) {
    observation.expected_source_sequence = source_sequence;
    if (expected != std::numeric_limits<uint64_t>::max()) {
      it->second = expected + 1;
    }
    return observation;
  }

  if (source_sequence > expected) {
    observation.has_gap = true;
    observation.expected_source_sequence = expected;
    observation.missing = source_sequence - expected;
    it->second = source_sequence == std::numeric_limits<uint64_t>::max()
                     ? source_sequence
                     : source_sequence + 1;
    return observation;
  }

  observation.regressed = true;
  observation.expected_source_sequence = expected;
  return observation;
}

void SequenceTracker::reset(std::string_view stream) { next_expected_.erase(std::string(stream)); }

void SequenceTracker::clear() { next_expected_.clear(); }

}  // namespace agentlens
