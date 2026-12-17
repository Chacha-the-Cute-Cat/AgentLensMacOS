#include "test_framework.hpp"

#include "agentlens/util/strings.hpp"
#include "agentlens/util/time.hpp"
#include "agentlens/util/ulid.hpp"

#include <array>
#include <cstdint>
#include <set>
#include <string>

namespace {

uint64_t decode_ulid_timestamp(const std::string& ulid) {
  static constexpr std::string_view kAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  uint64_t value = 0;
  for (std::size_t i = 0; i < 10; ++i) {
    const std::size_t index = kAlphabet.find(ulid[i]);
    EXPECT_NE(index, std::string_view::npos);
    value = (value << 5U) | static_cast<uint64_t>(index);
  }
  return value;
}

}  // namespace

AL_TEST(time_format_utc_nanoseconds) {
  EXPECT_EQ(agentlens::format_utc_ns(0), std::string("1970-01-01T00:00:00.000000000Z"));
  EXPECT_EQ(agentlens::format_utc_ns(1'700'000'000'123'456'789ULL),
            std::string("2023-11-14T22:13:20.123456789Z"));
  EXPECT_EQ(agentlens::format_utc_ns(1'700'000'000'000'000'001ULL),
            std::string("2023-11-14T22:13:20.000000001Z"));
}

AL_TEST(time_capture_is_non_zero_and_monotonic) {
  const auto first = agentlens::capture_timestamps();
  const auto second = agentlens::capture_timestamps();
  EXPECT_TRUE(first.realtime_ns > 0);
  EXPECT_TRUE(first.monotonic_ns > 0);
  EXPECT_TRUE(second.realtime_ns >= first.realtime_ns);
  EXPECT_TRUE(second.monotonic_ns >= first.monotonic_ns);
}

AL_TEST(ulid_deterministic_encoding) {
  const uint64_t timestamp_ms = 0x0123456789ABULL;
  const std::array<uint8_t, 10> entropy = {0x00, 0x11, 0x22, 0x33, 0x44,
                                           0x55, 0x66, 0x77, 0x88, 0x99};
  const std::string ulid = agentlens::generate_ulid(timestamp_ms, entropy);
  EXPECT_EQ(ulid.size(), std::size_t{26});
  EXPECT_EQ(decode_ulid_timestamp(ulid), timestamp_ms);
  EXPECT_EQ(ulid, std::string("014D2PF2DB008J4CT4ANK7F24S"));
}

AL_TEST(ulid_generated_is_well_formed) {
  std::set<std::string> values;
  for (int i = 0; i < 64; ++i) {
    const std::string ulid = agentlens::generate_ulid();
    EXPECT_EQ(ulid.size(), std::size_t{26});
    for (const char ch : ulid) {
      EXPECT_TRUE((ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z'));
      EXPECT_TRUE(ch != 'I' && ch != 'L' && ch != 'O' && ch != 'U');
    }
    EXPECT_TRUE(values.insert(ulid).second);
  }
}

AL_TEST(ulid_timestamp_ordering) {
  const std::array<uint8_t, 10> zero{};
  const std::string earlier = agentlens::generate_ulid(1000, zero);
  const std::string later = agentlens::generate_ulid(2000, zero);
  EXPECT_TRUE(earlier < later);
  EXPECT_EQ(decode_ulid_timestamp(earlier), uint64_t{1000});
  EXPECT_EQ(decode_ulid_timestamp(later), uint64_t{2000});
}

AL_TEST(string_utilities) {
  EXPECT_EQ(agentlens::trim_ascii(" \tvalue\r\n"), std::string("value"));
  EXPECT_TRUE(agentlens::starts_with("/private/tmp/a", "/private/tmp/"));
  EXPECT_FALSE(agentlens::starts_with("/tmp/a", "/private/tmp/"));
  EXPECT_TRUE(agentlens::ends_with("/Library/Keychains/System.keychain", "System.keychain"));
  EXPECT_EQ(agentlens::split("a:b::c", ':'),
            (std::vector<std::string>{"a", "b", "", "c"}));
  EXPECT_EQ(agentlens::join({"one", "two", "three"}, "/"), std::string("one/two/three"));
  EXPECT_EQ(agentlens::lowercase_ascii("AbC-123"), std::string("abc-123"));
  EXPECT_EQ(agentlens::basename_of("/Applications/Agent Runner.app/Contents/MacOS/Agent"),
            std::string("Agent"));
  EXPECT_EQ(agentlens::basename_of("/"), std::string(""));
  EXPECT_EQ(agentlens::basename_of("binary"), std::string("binary"));

  const std::array<uint8_t, 4> bytes = {0x00, 0x0f, 0xa5, 0xff};
  EXPECT_EQ(agentlens::hex_encode(bytes.data(), bytes.size()), std::string("000fa5ff"));
}
