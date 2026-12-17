#include "test_framework.hpp"

#include "agentlens/agent/session_tracker.hpp"
#include "agentlens/event/event_json.hpp"
#include "agentlens/pipeline/event_pipeline.hpp"
#include "agentlens/policy/policy_engine.hpp"
#include "agentlens/process/lineage.hpp"
#include "agentlens/util/json.hpp"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

using agentlens::AgentSessionTracker;
using agentlens::Event;
using agentlens::EventPhase;
using agentlens::EventPipeline;
using agentlens::EventType;
using agentlens::FileInfo;
using agentlens::HostInfo;
using agentlens::LineSink;
using agentlens::NetworkInfo;
using agentlens::PipelineOptions;
using agentlens::PolicyEngine;
using agentlens::ProcessLineage;
using agentlens::ProcessRecord;
using agentlens::SourceInfo;
using agentlens::StreamLineSink;

namespace {

HostInfo test_host() {
  return HostInfo{"pipeline-host", "boot-pipeline", "macOS", "15.6", "24G231", "Darwin 24.6.0",
                  "arm64"};
}

std::vector<agentlens::json::Value> parse_lines(const std::string& text) {
  std::vector<agentlens::json::Value> values;
  std::istringstream input(text);
  std::string line;
  while (std::getline(input, line)) {
    if (!line.empty()) {
      values.push_back(agentlens::json::parse(line));
    }
  }
  return values;
}

ProcessRecord make_process(int32_t pid, int32_t ppid, uint64_t start_ns, const std::string& exe,
                           bool platform_binary, const std::string& cdhash) {
  ProcessRecord process;
  process.pid = pid;
  process.ppid = ppid;
  process.uid = 501;
  process.gid = 20;
  process.start_time_ns = start_ns;
  process.exe = exe;
  process.comm = exe;
  process.signature.platform_binary = platform_binary;
  process.signature.cdhash = cdhash;
  return process;
}

Event make_event(EventType type, const ProcessRecord& process, uint64_t monotonic_ns,
                 uint64_t source_sequence) {
  Event event;
  event.type = type;
  event.process = process;
  event.time.realtime_ns = 1'700'000'000'000'000'000ULL + monotonic_ns;
  event.time.monotonic_ns = monotonic_ns;
  event.source.collector = agentlens::CollectorKind::EndpointSecurityNotify;
  event.source.phase = EventPhase::Notification;
  event.source.client = "test-notify";
  event.source.native_event = std::string(agentlens::event_type_name(type));
  event.source.source_sequence = source_sequence;
  return event;
}

Event sequence_event(uint64_t source_sequence) {
  Event event;
  event.type = EventType::ProcessExit;
  event.process = make_process(900 + static_cast<int32_t>(source_sequence), 1,
                               9000 + source_sequence, "/usr/bin/tool", true,
                               std::string(40, 'c'));
  event.time.realtime_ns = 1'700'000'000'000'000'000ULL + source_sequence * 1000;
  event.time.monotonic_ns = 1'000'000 + source_sequence * 1000;
  event.source.client = "seq-test";
  event.source.source_sequence = source_sequence;
  return event;
}

class BlockingLineSink final : public LineSink {
 public:
  bool write_line(std::string_view line, std::string& error) override {
    std::unique_lock lock(mutex_);
    entered_ = true;
    cv_.notify_all();
    cv_.wait(lock, [this] { return released_; });
    lines_.emplace_back(line);
    error.clear();
    return true;
  }

  bool flush(std::string& error) override {
    error.clear();
    return true;
  }

  void wait_until_blocked() {
    std::unique_lock lock(mutex_);
    cv_.wait(lock, [this] { return entered_; });
  }

  void release() {
    std::lock_guard lock(mutex_);
    released_ = true;
    cv_.notify_all();
  }

  std::size_t line_count() const {
    std::lock_guard lock(mutex_);
    return lines_.size();
  }

 private:
  mutable std::mutex mutex_;
  std::condition_variable cv_;
  bool entered_ = false;
  bool released_ = false;
  std::vector<std::string> lines_;
};

}  // namespace

AL_TEST(pipeline_end_to_end_gap_alerts_lineage_and_agent_context) {
  std::string error;
  auto loaded_policy = PolicyEngine::load_default(error);
  EXPECT_TRUE(loaded_policy.has_value());
  if (!loaded_policy.has_value()) {
    return;
  }
  auto policy = std::make_shared<PolicyEngine>(std::move(*loaded_policy));

  auto lineage = std::make_shared<ProcessLineage>();
  auto agents = std::make_shared<AgentSessionTracker>(lineage);
  EXPECT_TRUE(agents->start_session(1001, "pipeline-test", "").has_value());
  const auto tool_call = agents->start_tool_call(1001, "shell", 2001, 3001);
  EXPECT_TRUE(tool_call.has_value());

  const ProcessRecord agent_process =
      make_process(4000, 1, 1000, "/Applications/AgentRunner", false, std::string(40, 'a'));
  const ProcessRecord shell_process = make_process(4101, 4000, 2000, "/bin/zsh", true,
                                                    std::string(40, 'b'));
  const ProcessRecord payload_process =
      make_process(4102, 4101, 3000, "/private/tmp/payload", false, "");
  if (tool_call.has_value()) {
    EXPECT_TRUE(agents->bind_process(1001, *tool_call, agent_process.process_key()));
  }

  std::ostringstream event_stream;
  std::ostringstream alert_stream;
  auto event_sink = std::make_shared<StreamLineSink>(event_stream);
  auto alert_sink = std::make_shared<StreamLineSink>(alert_stream);

  std::vector<agentlens::Alert> observed_alerts;
  PipelineOptions options;
  options.queue_capacity = 64;
  options.batch_size = 8;
  options.on_alert = [&observed_alerts](const agentlens::Alert& alert) {
    observed_alerts.push_back(alert);
  };

  EventPipeline pipeline(event_sink, alert_sink, policy, lineage, agents, test_host(), options);
  EXPECT_TRUE(pipeline.start(error));

  Event root_exec = make_event(EventType::ProcessExec, agent_process, 100'000, 10);
  Event child_fork = make_event(EventType::ProcessFork, shell_process, 1'000'000, 11);
  Event child_exec = make_event(EventType::ProcessExec, shell_process, 2'000'000, 12);
  Event persistence = make_event(EventType::FileWrite, shell_process, 3'000'000, 13);
  persistence.file = FileInfo{};
  persistence.file->path = "/Users/demo/Library/LaunchAgents/com.example.plist";
  Event payload_exec = make_event(EventType::ProcessExec, payload_process, 4'000'000, 15);
  Event connect = make_event(EventType::NetworkConnect, payload_process, 5'000'000, 16);
  connect.network = NetworkInfo{"ipv4", "tcp", "192.0.2.1", 55555, "203.0.113.10", 443,
                                "connected", 0, ""};
  Event keychain = make_event(EventType::FileOpen, payload_process, 6'000'000, 17);
  keychain.file = FileInfo{};
  keychain.file->path = "/Users/demo/Library/Keychains/login.keychain-db";

  std::vector<Event> submitted_events;
  submitted_events.push_back(std::move(root_exec));
  submitted_events.push_back(std::move(child_fork));
  submitted_events.push_back(std::move(child_exec));
  submitted_events.push_back(std::move(persistence));
  submitted_events.push_back(std::move(payload_exec));
  submitted_events.push_back(std::move(connect));
  submitted_events.push_back(std::move(keychain));
  for (Event& event : submitted_events) {
    EXPECT_TRUE(pipeline.submit(std::move(event)));
  }

  EXPECT_TRUE(pipeline.flush(error));
  pipeline.stop(true);
  const auto stats = pipeline.stats();
  EXPECT_EQ(stats.submitted, uint64_t{7});
  EXPECT_EQ(stats.accepted, uint64_t{7});
  EXPECT_EQ(stats.emitted_events, uint64_t{8});
  EXPECT_EQ(stats.emitted_alerts, uint64_t{7});
  EXPECT_EQ(stats.detected_gaps, uint64_t{1});
  EXPECT_EQ(stats.queue_dropped, uint64_t{0});
  EXPECT_EQ(stats.write_errors, uint64_t{0});
  EXPECT_EQ(observed_alerts.size(), std::size_t{7});

  const auto events = parse_lines(event_stream.str());
  EXPECT_EQ(events.size(), std::size_t{8});
  for (std::size_t i = 0; i < events.size(); ++i) {
    EXPECT_EQ(events[i].at("schema").as_string(), std::string("agentlens.event.v1"));
    EXPECT_EQ(events[i].at("sequence").as_uint64(), static_cast<uint64_t>(i + 1));
  }

  const auto& gap = events[4];
  EXPECT_EQ(gap.at("event_type").as_string(), std::string("telemetry.gap"));
  EXPECT_EQ(gap.at("gap").at("expected_source_sequence").as_uint64(), uint64_t{14});
  EXPECT_EQ(gap.at("gap").at("received_source_sequence").as_uint64(), uint64_t{15});
  EXPECT_EQ(gap.at("gap").at("missing").as_uint64(), uint64_t{1});
  EXPECT_EQ(gap.at("source").at("source_sequence").as_uint64(), uint64_t{15});

  const auto& payload_exec_json = events[5];
  EXPECT_EQ(payload_exec_json.at("event_type").as_string(), std::string("process.exec"));
  EXPECT_EQ(payload_exec_json.at("agent").at("tool_name").as_string(), std::string("shell"));
  EXPECT_EQ(payload_exec_json.at("agent").at("session_id").as_uint64(), uint64_t{1001});
  const auto& lineage_json = payload_exec_json.at("process").at("lineage");
  EXPECT_EQ(lineage_json.size(), std::size_t{2});
  EXPECT_EQ(lineage_json.as_array()[0].at("pid").as_int64(), int64_t{4101});
  EXPECT_EQ(lineage_json.as_array()[1].at("pid").as_int64(), int64_t{4000});

  const std::string payload_exec_id = payload_exec_json.at("event_id").as_string();
  const auto alerts = parse_lines(alert_stream.str());
  EXPECT_EQ(alerts.size(), std::size_t{7});
  std::vector<std::string> rule_ids;
  bool found_sequence_alert = false;
  for (const auto& alert : alerts) {
    EXPECT_EQ(alert.at("schema").as_string(), std::string("agentlens.alert.v1"));
    rule_ids.push_back(alert.at("rule_id").as_string());
    if (alert.at("rule_id").as_string() == "unsigned_temp_then_network") {
      found_sequence_alert = true;
      EXPECT_EQ(alert.at("severity").as_string(), std::string("high"));
      EXPECT_EQ(alert.at("related_event_ids").size(), std::size_t{1});
      EXPECT_EQ(alert.at("related_event_ids").as_array()[0].as_string(), payload_exec_id);
    }
  }
  EXPECT_TRUE(found_sequence_alert);
  for (const char* expected_rule :
       {"agent_shell_execution", "persistence_location_write", "agent_persistence_write",
        "temporary_unsigned_execution", "agent_temporary_execution", "sensitive_keychain_access"}) {
    EXPECT_TRUE(std::find(rule_ids.begin(), rule_ids.end(), std::string(expected_rule)) !=
                rule_ids.end());
  }
}

AL_TEST(pipeline_bounded_queue_drops_without_blocking_auth_callback) {
  std::string error;
  auto policy = std::make_shared<PolicyEngine>(PolicyEngine());
  auto blocking_sink = std::make_shared<BlockingLineSink>();
  auto alert_sink = std::make_shared<BlockingLineSink>();

  PipelineOptions options;
  options.queue_capacity = 1;
  options.batch_size = 1;
  options.flush_each_batch = false;

  EventPipeline pipeline(blocking_sink, alert_sink, policy, nullptr, nullptr, test_host(), options);
  EXPECT_TRUE(pipeline.start(error));

  EXPECT_TRUE(pipeline.submit(sequence_event(1)));
  blocking_sink->wait_until_blocked();
  EXPECT_TRUE(pipeline.submit(sequence_event(2)));
  EXPECT_FALSE(pipeline.submit(sequence_event(3)));

  blocking_sink->release();
  EXPECT_TRUE(pipeline.flush(error));
  pipeline.stop(true);

  const auto stats = pipeline.stats();
  EXPECT_EQ(stats.submitted, uint64_t{3});
  EXPECT_EQ(stats.accepted, uint64_t{2});
  EXPECT_EQ(stats.queue_dropped, uint64_t{1});
  EXPECT_EQ(stats.emitted_events, uint64_t{2});
  EXPECT_EQ(blocking_sink->line_count(), std::size_t{2});
  EXPECT_EQ(stats.write_errors, uint64_t{0});
}

AL_TEST(pipeline_requires_event_sink_to_start) {
  std::string error;
  EventPipeline pipeline(nullptr, nullptr, nullptr, nullptr, nullptr, test_host());
  EXPECT_FALSE(pipeline.start(error));
  EXPECT_FALSE(error.empty());
  EXPECT_FALSE(pipeline.is_running());
  EXPECT_FALSE(pipeline.submit(sequence_event(1)));
}

AL_TEST(pipeline_auth_audit_records_do_not_mutate_lineage_or_emit_gaps) {
  std::string error;
  auto loaded_policy = PolicyEngine::load_default(error);
  EXPECT_TRUE(loaded_policy.has_value());
  if (!loaded_policy.has_value()) {
    return;
  }
  auto policy = std::make_shared<PolicyEngine>(std::move(*loaded_policy));
  auto lineage = std::make_shared<ProcessLineage>();

  std::ostringstream event_stream;
  std::ostringstream alert_stream;
  auto event_sink = std::make_shared<StreamLineSink>(event_stream);
  auto alert_sink = std::make_shared<StreamLineSink>(alert_stream);

  PipelineOptions options;
  options.queue_capacity = 16;
  EventPipeline pipeline(event_sink, alert_sink, policy, lineage, nullptr, test_host(), options);
  EXPECT_TRUE(pipeline.start(error));

  for (int i = 0; i < 2; ++i) {
    Event event = make_event(EventType::ProcessExec,
                             make_process(800 + i, 1, 8000 + static_cast<uint64_t>(i),
                                          "/private/tmp/payload", false, ""),
                             1'000'000 + static_cast<uint64_t>(i) * 1000,
                             10 + static_cast<uint64_t>(i) * 2);
    event.source.collector = agentlens::CollectorKind::EndpointSecurityAuth;
    event.source.phase = EventPhase::Authorization;
    event.source.client = "auth-exec";
    event.authorization_decision = "deny";
    event.authorization_rule_id = "deny_test";
    EXPECT_TRUE(pipeline.submit(std::move(event)));
  }

  EXPECT_TRUE(pipeline.flush(error));
  pipeline.stop(true);

  const auto stats = pipeline.stats();
  EXPECT_EQ(stats.emitted_events, uint64_t{2});
  EXPECT_EQ(stats.emitted_alerts, uint64_t{0});
  EXPECT_EQ(stats.detected_gaps, uint64_t{0});
  EXPECT_EQ(lineage->size(), std::size_t{0});

  const auto events = parse_lines(event_stream.str());
  EXPECT_EQ(events.size(), std::size_t{2});
  for (const auto& event : events) {
    EXPECT_EQ(event.at("source").at("phase").as_string(), std::string("authorization"));
    EXPECT_EQ(event.at("authorization").at("decision").as_string(), std::string("deny"));
    EXPECT_TRUE(event.at("process").find("lineage") == nullptr);
  }
  EXPECT_TRUE(alert_stream.str().empty());
}
