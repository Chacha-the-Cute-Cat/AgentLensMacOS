#include "test_framework.hpp"

#include "agentlens/event/event_json.hpp"
#include "agentlens/version.hpp"

#include <array>
#include <string>

namespace {

agentlens::HostInfo sample_host() {
  return agentlens::HostInfo{
      "test-mac",
      "boot-1234",
      "macOS",
      "15.6",
      "24G231",
      "Darwin 24.6.0",
      "arm64",
  };
}

agentlens::ProcessRecord sample_process() {
  agentlens::ProcessRecord process;
  process.pid = 5100;
  process.ppid = 4100;
  process.uid = 501;
  process.gid = 20;
  process.start_time_ns = 1'700'000'000'000'000'000ULL;
  process.audit_token = {0x0000013eU, 0x00000001U, 0x00000000U, 0x000001f5U,
                         0x00000014U, 0x00000000U, 0x00000007U, 0x00000000U};
  process.has_audit_token = true;
  process.comm = "payload";
  process.exe = "/private/tmp/payload";
  process.argv = {"payload", "--flag", "value with spaces"};
  process.signature.team_id = "TEAM123456";
  process.signature.signing_id = "com.example.payload";
  process.signature.cdhash = "0123456789abcdef0123456789abcdef01234567";
  process.signature.platform_binary = false;
  process.signature.flags = 0x10000;
  return process;
}

agentlens::Event sample_event() {
  agentlens::Event event;
  event.event_id = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
  event.type = agentlens::EventType::FileRename;
  event.sequence = 17;
  event.flags = 3;
  event.time.realtime_ns = 1'700'000'000'123'456'789ULL;
  event.time.monotonic_ns = 42'000'000'000ULL;
  event.process = sample_process();
  event.lineage.push_back(agentlens::ProcessRecord{
      4100, 1, 501, 20, 1'699'999'000'000'000'000ULL, {}, false, "AgentRunner",
      "/Applications/AgentRunner.app/Contents/MacOS/AgentRunner", {},
      agentlens::SignatureInfo{"TEAM000001", "com.example.AgentRunner", "aaaaaaaa", false, 0}});
  agentlens::FileInfo file;
  file.path = "/Users/demo/Library/LaunchAgents/com.example.helper.plist";
  file.old_path = "/Users/demo/Downloads/com.example.helper.plist";
  file.new_path = file.path;
  file.inode = 9001;
  file.device = 16777220;
  file.mode = 0100644;
  file.uid = 501;
  file.gid = 20;
  file.flags = 7;
  file.offset = 12;
  file.length = 512;
  file.volume_id = "/dev/disk3s5";
  file.path_truncated = true;
  file.has_stat = true;
  event.file = file;

  agentlens::NetworkInfo network;
  network.family = "ipv4";
  network.protocol = "tcp";
  network.local_ip = "192.0.2.10";
  network.local_port = 53123;
  network.remote_ip = "203.0.113.10";
  network.remote_port = 443;
  network.state = "connected";
  network.bytes = 1024;
  network.dns_name = "example.invalid";
  event.network = network;

  agentlens::AgentContext agent;
  agent.session_id = 1001;
  agent.correlation_id = 2001;
  agent.conversation_id = 3001;
  agent.tool_call_id = 4001;
  agent.framework = "test-framework";
  agent.tool_name = "shell";
  event.agent = agent;

  event.result.errno_value = 0;
  event.result.exit_code = 0;
  event.result.outcome = "observed";
  event.source.collector = agentlens::CollectorKind::EndpointSecurityNotify;
  event.source.phase = agentlens::EventPhase::Notification;
  event.source.client = "file-notify";
  event.source.native_event = "ES_EVENT_TYPE_NOTIFY_RENAME";
  event.source.source_sequence = 99;
  event.source.version = 1;
  event.attributes["rule_hint"] = "persistence";
  event.attributes["count"] = uint64_t{3};
  event.authorization_decision = "deny";
  event.authorization_rule_id = "block_test";
  return event;
}

}  // namespace

AL_TEST(event_json_serializes_macos_identity_and_context) {
  const agentlens::Event event = sample_event();
  const agentlens::json::Value value = agentlens::event_to_json(event, sample_host());

  EXPECT_EQ(value.at("schema").as_string(), std::string(agentlens::kEventSchema));
  EXPECT_EQ(value.at("event_id").as_string(), event.event_id);
  EXPECT_EQ(value.at("event_type").as_string(), std::string("file.rename"));
  EXPECT_EQ(value.at("sequence").as_uint64(), uint64_t{17});
  EXPECT_EQ(value.at("time").at("utc").as_string(),
            std::string("2023-11-14T22:13:20.123456789Z"));
  EXPECT_EQ(value.at("host").at("architecture").as_string(), std::string("arm64"));

  const auto& process = value.at("process");
  EXPECT_EQ(process.at("pid").as_int64(), int64_t{5100});
  EXPECT_EQ(process.at("audit_token").as_string(),
            agentlens::format_audit_token(event.process));
  EXPECT_EQ(process.at("audit_token").as_string(),
            std::string("0000013e:00000001:00000000:000001f5:00000014:00000000:00000007:00000000"));
  EXPECT_EQ(process.at("signature").at("signing_id").as_string(),
            std::string("com.example.payload"));
  EXPECT_FALSE(process.at("signature").at("platform_binary").as_bool());
  EXPECT_EQ(process.at("argv").size(), std::size_t{3});
  EXPECT_EQ(process.at("lineage").size(), std::size_t{1});
  EXPECT_EQ(process.at("lineage").as_array()[0].at("pid").as_int64(), int64_t{4100});

  EXPECT_EQ(value.at("file").at("old_path").as_string(), event.file->old_path);
  EXPECT_EQ(value.at("file").at("new_path").as_string(), event.file->new_path);
  EXPECT_TRUE(value.at("file").at("path_truncated").as_bool());
  EXPECT_EQ(value.at("network").at("remote_port").as_uint64(), uint64_t{443});
  EXPECT_EQ(value.at("agent").at("tool_name").as_string(), std::string("shell"));
  EXPECT_EQ(value.at("result").at("errno").as_int64(), int64_t{0});
  EXPECT_EQ(value.at("source").at("collector").as_string(),
            std::string("endpoint_security_notify"));
  EXPECT_EQ(value.at("source").at("phase").as_string(), std::string("notification"));
  EXPECT_EQ(value.at("authorization").at("decision").as_string(), std::string("deny"));
  EXPECT_EQ(value.at("authorization").at("rule_id").as_string(), std::string("block_test"));
  EXPECT_EQ(value.at("attributes").at("rule_hint").as_string(), std::string("persistence"));
  EXPECT_EQ(value.at("attributes").at("count").as_uint64(), uint64_t{3});
}

AL_TEST(event_json_round_trips_through_event_from_json) {
  const agentlens::Event original = sample_event();
  const agentlens::json::Value value = agentlens::event_to_json(original, sample_host());

  std::string error;
  const auto parsed = agentlens::event_from_json(value, error);
  EXPECT_TRUE(parsed.has_value());
  if (!parsed.has_value()) {
    return;
  }
  EXPECT_EQ(error, std::string(""));
  EXPECT_EQ(parsed->event_id, original.event_id);
  EXPECT_EQ(parsed->type, original.type);
  EXPECT_EQ(parsed->sequence, original.sequence);
  EXPECT_EQ(parsed->time.realtime_ns, original.time.realtime_ns);
  EXPECT_EQ(parsed->time.monotonic_ns, original.time.monotonic_ns);
  EXPECT_EQ(parsed->process.pid, original.process.pid);
  EXPECT_EQ(parsed->process.ppid, original.process.ppid);
  EXPECT_EQ(parsed->process.audit_token, original.process.audit_token);
  EXPECT_TRUE(parsed->process.has_audit_token);
  EXPECT_EQ(parsed->process.argv, original.process.argv);
  EXPECT_EQ(parsed->process.signature.cdhash, original.process.signature.cdhash);
  EXPECT_EQ(parsed->lineage.size(), original.lineage.size());
  EXPECT_TRUE(parsed->file.has_value());
  EXPECT_EQ(parsed->file->new_path, original.file->new_path);
  EXPECT_TRUE(parsed->network.has_value());
  EXPECT_EQ(parsed->network->remote_ip, original.network->remote_ip);
  EXPECT_TRUE(parsed->agent.has_value());
  EXPECT_EQ(*parsed->agent->tool_call_id, uint64_t{4001});
  EXPECT_EQ(parsed->result.outcome, original.result.outcome);
  EXPECT_TRUE(parsed->result.exit_code.has_value());
  EXPECT_EQ(parsed->source.collector, original.source.collector);
  EXPECT_EQ(parsed->source.phase, original.source.phase);
  EXPECT_EQ(parsed->source.source_sequence, original.source.source_sequence);
  EXPECT_EQ(parsed->authorization_decision, original.authorization_decision);
  EXPECT_EQ(parsed->attributes.at("rule_hint").as_string(), std::string("persistence"));
}

AL_TEST(event_json_telemetry_gap_shape) {
  agentlens::Event gap;
  gap.event_id = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
  gap.type = agentlens::EventType::TelemetryGap;
  gap.time.realtime_ns = 1'700'000'000'000'000'000ULL;
  gap.time.monotonic_ns = 100;
  gap.source.native_event = "telemetry.gap";
  gap.gap.expected_source_sequence = 41;
  gap.gap.received_source_sequence = 44;
  gap.gap.missing = 3;

  const auto value = agentlens::event_to_json(gap, sample_host());
  EXPECT_EQ(value.at("event_type").as_string(), std::string("telemetry.gap"));
  EXPECT_EQ(value.at("gap").at("expected_source_sequence").as_uint64(), uint64_t{41});
  EXPECT_EQ(value.at("gap").at("received_source_sequence").as_uint64(), uint64_t{44});
  EXPECT_EQ(value.at("gap").at("missing").as_uint64(), uint64_t{3});
}

AL_TEST(event_json_parser_rejects_invalid_events) {
  std::string error;

  EXPECT_FALSE(agentlens::event_from_json(agentlens::json::parse("{}"), error).has_value());
  EXPECT_FALSE(error.empty());

  EXPECT_FALSE(agentlens::event_from_json(
                   agentlens::json::parse(R"({"event_type":"process.invalid"})"), error)
                   .has_value());
  EXPECT_FALSE(agentlens::event_from_json(
                   agentlens::json::parse(
                       R"({"schema":"agentlens.event.v2","event_type":"process.exec"})"),
                   error)
                   .has_value());
  EXPECT_FALSE(agentlens::event_from_json(
                   agentlens::json::parse(
                       R"({"event_type":"process.exec","process":{"audit_token":"bad"}})"),
                   error)
                   .has_value());
  EXPECT_FALSE(agentlens::event_from_json_line("not json", error).has_value());

  agentlens::ProcessRecord process;
  EXPECT_FALSE(agentlens::parse_audit_token("1:2:3", process.audit_token));
  EXPECT_TRUE(agentlens::parse_audit_token(
      "00000001:00000002:00000003:00000004:00000005:00000006:00000007:00000008",
      process.audit_token));
  EXPECT_EQ(process.audit_token[7], uint32_t{8});
}
