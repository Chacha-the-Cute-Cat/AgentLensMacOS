#include "test_framework.hpp"

#include "agentlens/util/json.hpp"

#include <limits>
#include <string>

using agentlens::json::ParseError;
using agentlens::json::Value;

AL_TEST(json_parse_and_stringify_round_trip) {
  const std::string document = R"({
    "name": "agentlens",
    "enabled": true,
    "count": 42,
    "negative": -7,
    "ratio": 1.25e2,
    "items": [null, false, "x", 3]
  })";

  const Value parsed = agentlens::json::parse(document);
  EXPECT_TRUE(parsed.is_object());
  EXPECT_EQ(parsed.at("name").as_string(), std::string("agentlens"));
  EXPECT_TRUE(parsed.at("enabled").as_bool());
  EXPECT_EQ(parsed.at("count").as_uint64(), uint64_t{42});
  EXPECT_EQ(parsed.at("negative").as_int64(), int64_t{-7});
  EXPECT_NEAR(parsed.at("ratio").as_double(), 125.0, 1e-9);
  EXPECT_EQ(parsed.at("items").size(), std::size_t{4});
  EXPECT_TRUE(parsed.at("items").as_array()[0].is_null());
  EXPECT_FALSE(parsed.at("items").as_array()[1].as_bool());
  EXPECT_EQ(parsed.at("items").as_array()[2].as_string(), std::string("x"));

  const std::string encoded = agentlens::json::stringify(parsed);
  const Value reparsed = agentlens::json::parse(encoded);
  EXPECT_TRUE(parsed == reparsed);
}

AL_TEST(json_string_escapes_and_unicode) {
  const Value parsed = agentlens::json::parse(
      R"({"text":"line\nquote\"slash\\\u4f60\u597d \uD83D\uDE00","tab":"\t"})");
  EXPECT_EQ(parsed.at("text").as_string(), std::string("line\nquote\"slash\\你好 😀"));
  EXPECT_EQ(parsed.at("tab").as_string(), std::string("\t"));

  Value object = Value::object();
  object["control"] = std::string("\x01\b\f\n\r\t");
  const std::string encoded = agentlens::json::stringify(object);
  EXPECT_NE(encoded.find("\\u0001"), std::string::npos);
  EXPECT_NE(encoded.find("\\b"), std::string::npos);
  EXPECT_NE(encoded.find("\\f"), std::string::npos);
  EXPECT_NE(encoded.find("\\n"), std::string::npos);
  EXPECT_NE(encoded.find("\\r"), std::string::npos);
  EXPECT_NE(encoded.find("\\t"), std::string::npos);
  EXPECT_TRUE(agentlens::json::parse(encoded) == object);
}

AL_TEST(json_integer_limits) {
  Value max_u64 = agentlens::json::parse("18446744073709551615");
  EXPECT_TRUE(max_u64.is_uint());
  EXPECT_EQ(max_u64.as_uint64(), std::numeric_limits<uint64_t>::max());

  Value min_i64 = agentlens::json::parse("-9223372036854775808");
  EXPECT_TRUE(min_i64.is_int());
  EXPECT_EQ(min_i64.as_int64(), std::numeric_limits<int64_t>::min());

  Value max_i64 = agentlens::json::parse("9223372036854775807");
  EXPECT_TRUE(max_i64.is_uint());
  EXPECT_EQ(max_i64.as_uint64(), static_cast<uint64_t>(std::numeric_limits<int64_t>::max()));

  Value large_uint = Value(std::numeric_limits<uint64_t>::max());
  Value object = Value::object();
  object["value"] = large_uint;
  EXPECT_TRUE(agentlens::json::parse(agentlens::json::stringify(object)).at("value").is_uint());
}

AL_TEST(json_pretty_output) {
  Value object = Value::object();
  object["b"] = 2;
  object["a"] = Value::object();
  object["a"]["nested"] = true;
  object["list"] = Value::array();
  object["list"].push_back("one");
  object["list"].push_back(2);

  const std::string pretty = agentlens::json::stringify(object, true, 2);
  EXPECT_NE(pretty.find("\n  \"a\": {"), std::string::npos);
  EXPECT_NE(pretty.find("\n    \"nested\": true"), std::string::npos);
  EXPECT_TRUE(agentlens::json::parse(pretty) == object);
  EXPECT_LT(pretty.find("\"a\""), pretty.find("\"b\""));
}

AL_TEST(json_rejects_malformed_documents) {
  EXPECT_THROW(agentlens::json::parse(""), ParseError);
  EXPECT_THROW(agentlens::json::parse("[1,]"), ParseError);
  EXPECT_THROW(agentlens::json::parse("{\"a\":1,}"), ParseError);
  EXPECT_THROW(agentlens::json::parse("01"), ParseError);
  EXPECT_THROW(agentlens::json::parse("{\"a\":1,\"a\":2}"), ParseError);
  EXPECT_THROW(agentlens::json::parse("\"\\uD800\""), ParseError);
  EXPECT_THROW(agentlens::json::parse("\"\\x\""), ParseError);
  EXPECT_THROW(agentlens::json::parse("true false"), ParseError);
  EXPECT_THROW(agentlens::json::parse("{\"a\": }"), ParseError);
}

AL_TEST(json_value_constructors_and_helpers) {
  Value value;
  EXPECT_TRUE(value.is_null());
  value["key"] = "value";
  EXPECT_TRUE(value.is_object());
  EXPECT_EQ(value.at("key").as_string(), std::string("value"));
  EXPECT_TRUE(value.find("key") != nullptr);
  EXPECT_TRUE(value.find("missing") == nullptr);
  EXPECT_THROW((void)value.at("missing"), std::runtime_error);
  EXPECT_THROW((void)Value(true).as_string(), std::runtime_error);
}
