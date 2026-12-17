#include "test_framework.hpp"

#include "agentlens/policy/policy_engine.hpp"

#include <algorithm>
#include <optional>
#include <string>
#include <vector>

using agentlens::AgentContext;
using agentlens::AuthorizationDecision;
using agentlens::AuthorizationVerdict;
using agentlens::Event;
using agentlens::EventType;
using agentlens::FileInfo;
using agentlens::NetworkInfo;
using agentlens::PolicyEngine;
using agentlens::ProcessLineage;
using agentlens::ProcessRecord;

namespace {

ProcessRecord make_process(int32_t pid, int32_t ppid, uint64_t start, const std::string& exe) {
  ProcessRecord process;
  process.pid = pid;
  process.ppid = ppid;
  process.uid = 501;
  process.gid = 20;
  process.start_time_ns = start;
  process.exe = exe;
  process.comm = exe;
  return process;
}

Event make_event(EventType type, const ProcessRecord& process, uint64_t monotonic_ns,
                 const std::string& id) {
  Event event;
  event.event_id = id;
  event.type = type;
  event.process = process;
  event.time.realtime_ns = 1'700'000'000'000'000'000ULL + monotonic_ns;
  event.time.monotonic_ns = monotonic_ns;
  event.source.collector = agentlens::CollectorKind::Demo;
  return event;
}

bool contains_id(const std::vector<agentlens::AlertMatch>& matches, const std::string& id) {
  return std::any_of(matches.begin(), matches.end(),
                     [&id](const agentlens::AlertMatch& match) { return match.rule_id == id; });
}


PolicyEngine load_or_fail(const std::string& json) {
  std::string error;
  auto policy = PolicyEngine::load_from_json(json, error);
  EXPECT_TRUE(policy.has_value());
  if (!policy.has_value()) {
    throw std::runtime_error("failed to load test policy: " + error);
  }
  return std::move(*policy);
}

void expect_invalid(const std::string& json) {
  std::string error;
  const auto policy = PolicyEngine::load_from_json(json, error);
  EXPECT_FALSE(policy.has_value());
  EXPECT_FALSE(error.empty());
}

}  // namespace

AL_TEST(policy_default_ruleset_loads) {
  std::string error;
  auto policy = PolicyEngine::load_default(error);
  EXPECT_TRUE(policy.has_value());
  if (!policy.has_value()) {
    return;
  }
  EXPECT_EQ(error, std::string(""));
  EXPECT_EQ(policy->rule_count(), std::size_t{9});
  EXPECT_EQ(policy->enabled_rule_count(), std::size_t{8});
  EXPECT_FALSE(policy->has_authorization_rules());

  const std::vector<std::string> ids = policy->rule_ids();
  EXPECT_TRUE(std::find(ids.begin(), ids.end(), "temporary_unsigned_execution") != ids.end());
  EXPECT_TRUE(std::find(ids.begin(), ids.end(), "unsigned_temp_then_network") != ids.end());
  EXPECT_TRUE(std::find(ids.begin(), ids.end(), "deny_blocked_research_payload") != ids.end());

#ifdef AGENTLENS_TEST_SOURCE_DIR
  auto from_file = PolicyEngine::load_from_file(
      std::string(AGENTLENS_TEST_SOURCE_DIR) + "/config/rules.json", error);
  EXPECT_TRUE(from_file.has_value());
  if (from_file.has_value()) {
    EXPECT_EQ(from_file->rule_count(), policy->rule_count());
  }
#endif
}

AL_TEST(policy_default_detects_temporary_and_agent_execution) {
  std::string error;
  auto policy = PolicyEngine::load_default(error);
  EXPECT_TRUE(policy.has_value());
  if (!policy.has_value()) {
    return;
  }

  ProcessLineage lineage;
  ProcessRecord process = make_process(500, 1, 5000, "/private/tmp/payload");
  lineage.observe_process(process);

  Event event = make_event(EventType::ProcessExec, process, 1'000'000, "EVENT-1");
  auto matches = policy->evaluate_detection(event, lineage);
  EXPECT_TRUE(contains_id(matches, "temporary_unsigned_execution"));
  EXPECT_FALSE(contains_id(matches, "agent_temporary_execution"));
  EXPECT_FALSE(contains_id(matches, "agent_shell_execution"));

  event.agent = AgentContext{};
  event.agent->session_id = 1001;
  event.agent->tool_call_id = 5;
  event.agent->framework = "codex";
  event.agent->tool_name = "shell";
  matches = policy->evaluate_detection(event, lineage);
  EXPECT_TRUE(contains_id(matches, "temporary_unsigned_execution"));
  EXPECT_TRUE(contains_id(matches, "agent_temporary_execution"));

  ProcessRecord signed_process = make_process(501, 1, 6000, "/bin/zsh");
  signed_process.signature.platform_binary = true;
  signed_process.signature.cdhash = std::string(40, 'a');
  signed_process.signature.signing_id = "com.apple.zsh";
  lineage.observe_process(signed_process);
  Event signed_event = make_event(EventType::ProcessExec, signed_process, 2'000'000, "EVENT-2");
  signed_event.agent = event.agent;
  matches = policy->evaluate_detection(signed_event, lineage);
  EXPECT_FALSE(contains_id(matches, "temporary_unsigned_execution"));
  EXPECT_FALSE(contains_id(matches, "agent_temporary_execution"));
  EXPECT_TRUE(contains_id(matches, "agent_shell_execution"));
}

AL_TEST(policy_default_detects_persistence_writes) {
  std::string error;
  auto policy = PolicyEngine::load_default(error);
  EXPECT_TRUE(policy.has_value());
  if (!policy.has_value()) {
    return;
  }

  ProcessLineage lineage;
  const ProcessRecord process = make_process(600, 1, 7000, "/bin/zsh");
  lineage.observe_process(process);
  Event event = make_event(EventType::FileWrite, process, 3'000'000, "PERSIST-1");
  FileInfo file;
  file.path = "/Users/demo/Library/LaunchAgents/com.example.helper.plist";
  event.file = file;

  auto matches = policy->evaluate_detection(event, lineage);
  EXPECT_TRUE(contains_id(matches, "persistence_location_write"));
  EXPECT_FALSE(contains_id(matches, "agent_persistence_write"));

  event.agent = AgentContext{};
  event.agent->session_id = 9;
  matches = policy->evaluate_detection(event, lineage);
  EXPECT_TRUE(contains_id(matches, "persistence_location_write"));
  EXPECT_TRUE(contains_id(matches, "agent_persistence_write"));

  event.file->path = "/tmp/not-persistent.txt";
  matches = policy->evaluate_detection(event, lineage);
  EXPECT_FALSE(contains_id(matches, "persistence_location_write"));
  EXPECT_FALSE(contains_id(matches, "agent_persistence_write"));
}

AL_TEST(policy_default_sequence_correlates_same_root_and_window) {
  std::string error;
  auto policy = PolicyEngine::load_default(error);
  EXPECT_TRUE(policy.has_value());
  if (!policy.has_value()) {
    return;
  }

  ProcessLineage lineage;
  const ProcessRecord root = make_process(100, 1, 1000, "/Applications/AgentRunner");
  const ProcessRecord payload = make_process(101, 100, 2000, "/private/tmp/payload");
  lineage.observe_process(root);
  lineage.record_fork(root, payload);

  Event exec_event = make_event(EventType::ProcessExec, payload, 10'000'000'000ULL, "SEQ-1");
  auto matches = policy->evaluate_detection(exec_event, lineage);
  EXPECT_FALSE(contains_id(matches, "unsigned_temp_then_network"));

  Event connect_event = make_event(EventType::NetworkConnect, payload, 20'000'000'000ULL,
                                   "SEQ-2");
  connect_event.network = NetworkInfo{"ipv4", "tcp", "192.0.2.1", 12345, "203.0.113.5", 443,
                                      "connected", 0, ""};
  matches = policy->evaluate_detection(connect_event, lineage);
  EXPECT_TRUE(contains_id(matches, "unsigned_temp_then_network"));
  for (const auto& match : matches) {
    if (match.rule_id == "unsigned_temp_then_network") {
      EXPECT_EQ(match.related_event_ids,
                (std::vector<std::string>{"SEQ-1"}));
    }
  }

  // A fresh engine must not match when the second event is outside the 60s window.
  auto expired_policy = PolicyEngine::load_default(error);
  EXPECT_TRUE(expired_policy.has_value());
  if (expired_policy.has_value()) {
    (void)expired_policy->evaluate_detection(exec_event, lineage);
    Event late_connect = connect_event;
    late_connect.event_id = "SEQ-LATE";
    late_connect.time.monotonic_ns = 80'000'000'000ULL;
    matches = expired_policy->evaluate_detection(late_connect, lineage);
    EXPECT_FALSE(contains_id(matches, "unsigned_temp_then_network"));
  }

  // A different process tree must not complete the sequence.
  auto other_policy = PolicyEngine::load_default(error);
  EXPECT_TRUE(other_policy.has_value());
  if (other_policy.has_value()) {
    (void)other_policy->evaluate_detection(exec_event, lineage);
    const ProcessRecord unrelated = make_process(900, 1, 9000, "/usr/bin/curl");
    lineage.observe_process(unrelated);
    Event other_connect = make_event(EventType::NetworkConnect, unrelated,
                                     15'000'000'000ULL, "SEQ-OTHER");
    other_connect.network = connect_event.network;
    matches = other_policy->evaluate_detection(other_connect, lineage);
    EXPECT_FALSE(contains_id(matches, "unsigned_temp_then_network"));
  }
}

AL_TEST(policy_operators_cover_strings_arrays_numbers_and_missing) {
  const std::string rules = R"JSON({
    "schema": "agentlens.rules.v1",
    "version": 1,
    "rules": [
      {"id":"prefix","match":{"event":"process.exec","where":{"process.exe":{"prefix":["/tmp/","/private/tmp/"]}}}},
      {"id":"suffix","match":{"event":"process.exec","where":{"process.exe":{"suffix":["/zsh"]}}}},
      {"id":"contains","match":{"event":"process.exec","where":{"process.exe":{"contains":["agent"]}}}},
      {"id":"in","match":{"event":"process.exec","where":{"process.exe":{"in":["/bin/zsh"]}}}},
      {"id":"not_in","match":{"event":"process.exec","where":{"process.exe":{"not_in":["/bin/bash"]}}}},
      {"id":"arg_prefix","match":{"event":"process.exec","where":{"process.argv":{"prefix":["--"]}}}},
      {"id":"arg_not_in","match":{"event":"process.exec","where":{"process.argv":{"not_in":["forbidden"]}}}},
      {"id":"gt","match":{"event":"file.write","where":{"file.length":{"gt":100}}}},
      {"id":"gte","match":{"event":"file.write","where":{"file.length":{"gte":100}}}},
      {"id":"lt","match":{"event":"file.write","where":{"file.length":{"lt":100}}}},
      {"id":"lte","match":{"event":"file.write","where":{"file.length":{"lte":100}}}},
      {"id":"bool","match":{"event":"process.exec","where":{"process.signature.platform_binary":{"equals":true}}}},
      {"id":"exists_false","match":{"event":"process.exec","where":{"process.signature.cdhash":{"exists":false}}}},
      {"id":"exists_true","match":{"event":"process.exec","where":{"agent.session_id":{"exists":true}}}},
      {"id":"and_fields","match":{"event":"process.exec","where":{"process.uid":{"equals":501},"process.exe":{"prefix":["/bin/"]}}}},
      {"id":"missing_not_in","match":{"event":"file.write","where":{"file.path":{"not_in":["/safe"]}}}}
    ]
  })JSON";

  auto policy = load_or_fail(rules);
  ProcessLineage lineage;
  ProcessRecord process = make_process(700, 1, 9000, "/bin/zsh");
  process.uid = 501;
  process.argv = {"zsh", "--interactive"};
  process.signature.platform_binary = true;
  lineage.observe_process(process);

  Event process_event = make_event(EventType::ProcessExec, process, 1'000'000, "OP-1");
  process_event.agent = AgentContext{};
  process_event.agent->session_id = 77;

  const auto process_matches = policy.evaluate_detection(process_event, lineage);
  const std::vector<std::string> expected = {
      "suffix", "in",      "not_in",     "arg_prefix", "arg_not_in",
      "bool",   "exists_false", "exists_true", "and_fields",
  };
  for (const std::string& id : expected) {
    EXPECT_TRUE(contains_id(process_matches, id));
  }
  EXPECT_FALSE(contains_id(process_matches, "prefix"));
  EXPECT_FALSE(contains_id(process_matches, "contains"));
  EXPECT_FALSE(contains_id(process_matches, "gt"));
  EXPECT_FALSE(contains_id(process_matches, "gte"));
  EXPECT_FALSE(contains_id(process_matches, "lt"));
  EXPECT_FALSE(contains_id(process_matches, "lte"));

  Event file_event = make_event(EventType::FileWrite, process, 2'000'000, "OP-2");
  file_event.file = FileInfo{};
  file_event.file->path = "/tmp/file";
  file_event.file->length = 100;
  const auto file_matches = policy.evaluate_detection(file_event, lineage);
  EXPECT_TRUE(contains_id(file_matches, "gte"));
  EXPECT_TRUE(contains_id(file_matches, "lte"));
  EXPECT_TRUE(contains_id(file_matches, "missing_not_in"));
  EXPECT_FALSE(contains_id(file_matches, "gt"));
  EXPECT_FALSE(contains_id(file_matches, "lt"));

  // Missing optional fields do not satisfy ordinary predicates or not_in.
  Event missing_file = make_event(EventType::FileWrite, process, 3'000'000, "OP-3");
  const auto missing_matches = policy.evaluate_detection(missing_file, lineage);
  EXPECT_FALSE(contains_id(missing_matches, "missing_not_in"));
  EXPECT_FALSE(contains_id(missing_matches, "exists_true"));
}

AL_TEST(policy_authorization_deny_wins_and_is_side_effect_free) {
  const std::string rules = R"JSON({
    "schema": "agentlens.rules.v1",
    "rules": [
      {"id":"allow_temp","effect":"allow","match":{"event":"process.exec","where":{"process.exe":{"prefix":["/private/tmp/"]}}}},
      {"id":"allow_shell","effect":"allow","match":{"event":"process.exec","where":{"process.exe":{"equals":["/bin/zsh"]}}}},
      {"id":"deny_temp","effect":"deny","match":{"event":"process.exec","where":{"process.exe":{"prefix":["/private/tmp/"]}}}},
      {"id":"deny_disabled","enabled":false,"effect":"deny","match":{"event":"process.exec","where":{"process.exe":{"equals":["/bin/zsh"]}}}}
    ]
  })JSON";
  auto policy = load_or_fail(rules);
  EXPECT_TRUE(policy.has_authorization_rules());
  EXPECT_EQ(policy.enabled_rule_count(), std::size_t{3});

  ProcessLineage lineage;
  const ProcessRecord payload = make_process(10, 1, 100, "/private/tmp/payload");
  lineage.observe_process(payload);
  const Event temp_event = make_event(EventType::ProcessExec, payload, 1'000'000, "AUTH-1");
  const AuthorizationVerdict denied = policy.evaluate_authorization(temp_event);
  EXPECT_EQ(denied.decision, AuthorizationDecision::Deny);
  EXPECT_TRUE(denied.matched);
  EXPECT_EQ(denied.rule_id, std::string("deny_temp"));

  // Detection evaluation must not emit alerts for allow/deny rules.
  EXPECT_TRUE(policy.evaluate_detection(temp_event, lineage).empty());
  EXPECT_EQ(policy.evaluate_authorization(temp_event).decision, AuthorizationDecision::Deny);

  const ProcessRecord shell = make_process(11, 1, 200, "/bin/zsh");
  const Event shell_event = make_event(EventType::ProcessExec, shell, 2'000'000, "AUTH-2");
  const AuthorizationVerdict allowed = policy.evaluate_authorization(shell_event);
  EXPECT_EQ(allowed.decision, AuthorizationDecision::Allow);
  EXPECT_TRUE(allowed.matched);
  EXPECT_EQ(allowed.rule_id, std::string("allow_shell"));

  const ProcessRecord curl = make_process(12, 1, 300, "/usr/bin/curl");
  const Event curl_event = make_event(EventType::ProcessExec, curl, 3'000'000, "AUTH-3");
  const AuthorizationVerdict default_allow = policy.evaluate_authorization(curl_event);
  EXPECT_EQ(default_allow.decision, AuthorizationDecision::Allow);
  EXPECT_FALSE(default_allow.matched);
  EXPECT_EQ(default_allow.reason, std::string("default allow"));
}

AL_TEST(policy_rejects_invalid_rule_documents) {
  expect_invalid("{");
  expect_invalid(R"({"schema":"agentlens.rules.v2","rules":[]})");
  expect_invalid(R"({"rules":[],"extra":true})");
  expect_invalid(R"({"rules":[{"id":"a","match":{"event":"process.exec"}},{"id":"a","match":{"event":"process.exec"}}]})");
  expect_invalid(R"({"rules":[{"id":"bad id","match":{"event":"process.exec"}}]})");
  expect_invalid(R"({"rules":[{"id":"a","match":{"event":"not.an.event"}}]})");
  expect_invalid(R"({"rules":[{"id":"a","match":{"event":"process.exec","where":{"nope":{"equals":1}}}}]})");
  expect_invalid(R"({"rules":[{"id":"a","match":{"event":"process.exec","where":{"process.pid":{"regex":"1"}}}}]})");
  expect_invalid(R"({"rules":[{"id":"a","match":{"event":"process.exec","where":{"process.exe":{"prefix":[1]}}}}]})");
  expect_invalid(R"({"rules":[{"id":"a","match":{"event":"process.exec","where":{"process.pid":{"prefix":["1"]}}}}]})");
  expect_invalid(R"({"rules":[{"id":"a","match":{"event":"process.exec"},"sequence":[{"event":"process.exec"},{"event":"process.exit"}]}]})");
  expect_invalid(R"({"rules":[{"id":"a","sequence":[{"event":"process.exec"}]}]})");
  expect_invalid(R"({"rules":[{"id":"a","sequence":[{"event":"process.exec"},{"event":"net.connect"}],"window_seconds":0}]})");
  expect_invalid(R"({"rules":[{"id":"a","match":{"event":"process.exec"},"window_seconds":5}]})");
  expect_invalid(R"({"rules":[{"id":"a","effect":"deny","sequence":[{"event":"process.exec"},{"event":"net.connect"}]}]})");
  expect_invalid(R"({"rules":[{"id":"a","effect":"alert","actions":["deny"],"match":{"event":"process.exec"}}]})");
  expect_invalid(R"({"rules":[{"id":"a","severity":"urgent","match":{"event":"process.exec"}}]})");
  expect_invalid(R"({"rules":[{"id":"a","match":{"event":"process.exec","where":{"process.pid":{"exists":[true,false]}}}}]})");
  expect_invalid(R"({"rules":[{"id":"a","match":{"event":"process.exec","where":{"process.pid":{"exists":"yes"}}}}]})");
}
