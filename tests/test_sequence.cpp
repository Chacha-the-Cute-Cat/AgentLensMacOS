#include "test_framework.hpp"

#include "agentlens/event/sequence_tracker.hpp"

AL_TEST(sequence_tracker_contiguous_and_gap) {
  agentlens::SequenceTracker tracker;

  auto first = tracker.observe("notify", 100);
  EXPECT_TRUE(first.first_observation);
  EXPECT_FALSE(first.has_gap);
  EXPECT_EQ(first.received_source_sequence, uint64_t{100});

  auto second = tracker.observe("notify", 101);
  EXPECT_FALSE(second.first_observation);
  EXPECT_FALSE(second.has_gap);

  auto gap = tracker.observe("notify", 105);
  EXPECT_TRUE(gap.has_gap);
  EXPECT_FALSE(gap.first_observation);
  EXPECT_EQ(gap.expected_source_sequence, uint64_t{102});
  EXPECT_EQ(gap.received_source_sequence, uint64_t{105});
  EXPECT_EQ(gap.missing, uint64_t{3});

  auto after_gap = tracker.observe("notify", 106);
  EXPECT_FALSE(after_gap.has_gap);
}

AL_TEST(sequence_tracker_detects_regression) {
  agentlens::SequenceTracker tracker;
  tracker.observe("notify", 10);
  tracker.observe("notify", 11);

  const auto duplicate = tracker.observe("notify", 11);
  EXPECT_TRUE(duplicate.regressed);
  EXPECT_FALSE(duplicate.has_gap);
  EXPECT_EQ(duplicate.expected_source_sequence, uint64_t{12});

  const auto recovered = tracker.observe("notify", 12);
  EXPECT_FALSE(recovered.regressed);
  EXPECT_FALSE(recovered.has_gap);
}

AL_TEST(sequence_tracker_isolates_streams) {
  agentlens::SequenceTracker tracker;
  tracker.observe("notify:file", 500);
  tracker.observe("notify:process", 1);

  const auto file_next = tracker.observe("notify:file", 501);
  EXPECT_FALSE(file_next.has_gap);
  const auto process_gap = tracker.observe("notify:process", 4);
  EXPECT_TRUE(process_gap.has_gap);
  EXPECT_EQ(process_gap.missing, uint64_t{2});
}

AL_TEST(sequence_tracker_ignores_missing_sequences_and_resets) {
  agentlens::SequenceTracker tracker;
  const auto zero = tracker.observe("notify", 0);
  EXPECT_FALSE(zero.first_observation);
  EXPECT_FALSE(zero.has_gap);

  tracker.observe("notify", 50);
  tracker.reset("notify");
  const auto fresh = tracker.observe("notify", 1);
  EXPECT_TRUE(fresh.first_observation);
  EXPECT_FALSE(fresh.has_gap);

  tracker.observe("notify", 2);
  tracker.clear();
  EXPECT_TRUE(tracker.observe("notify", 100).first_observation);
}
