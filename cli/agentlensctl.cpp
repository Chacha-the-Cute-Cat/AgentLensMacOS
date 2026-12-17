#include "agentlens/event/event_json.hpp"
#include "agentlens/platform/platform.hpp"
#include "agentlens/policy/policy_engine.hpp"
#include "agentlens/process/lineage.hpp"
#include "agentlens/util/json.hpp"
#include "agentlens/util/strings.hpp"
#include "agentlens/util/time.hpp"
#include "agentlens/util/ulid.hpp"
#include "agentlens/version.hpp"

#include <fstream>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

void print_usage(std::ostream& output) {
  output << "AgentLensMacOS agentlensctl " << agentlens::kVersion << "\n"
         << "\n"
         << "Usage:\n"
         << "  agentlensctl version\n"
         << "  agentlensctl platform\n"
         << "  agentlensctl check-rules [FILE]\n"
         << "  agentlensctl policy-test [--rules FILE] --event FILE\n"
         << "\n"
         << "Commands:\n"
         << "  version       Print version and compiled capabilities\n"
         << "  platform      Print detected host metadata and capabilities as JSON\n"
         << "  check-rules   Validate a rules JSON file (or the embedded rule set)\n"
         << "  policy-test   Evaluate an event JSON or JSONL file against policy rules\n";
}

agentlens::json::Value capabilities_to_json() {
  const agentlens::PlatformCapabilities capabilities = agentlens::compiled_capabilities();
  agentlens::json::Value object = agentlens::json::Value::object();
  object["endpoint_security"] = capabilities.endpoint_security;
  object["network_extension_scaffold"] = capabilities.network_extension_scaffold;
  return object;
}

std::optional<agentlens::PolicyEngine> load_policy(const std::string& rules_path,
                                                   std::string& error) {
  if (rules_path.empty()) {
    return agentlens::PolicyEngine::load_default(error);
  }
  return agentlens::PolicyEngine::load_from_file(rules_path, error);
}

int command_version() {
  const auto capabilities = agentlens::compiled_capabilities();
  std::cout << "agentlensctl " << agentlens::kVersion << " (project " << agentlens::kProjectName
            << ")\n"
            << "endpoint_security=" << (capabilities.endpoint_security ? "yes" : "no") << "\n"
            << "network_extension_scaffold="
            << (capabilities.network_extension_scaffold ? "yes" : "no") << "\n";
  return 0;
}

int command_platform() {
  const agentlens::HostInfo host = agentlens::detect_host_info();
  agentlens::json::Value output = agentlens::json::Value::object();
  output["project"] = std::string(agentlens::kProjectName);
  output["version"] = std::string(agentlens::kVersion);
  output["host"] = agentlens::host_to_json(host);
  output["capabilities"] = capabilities_to_json();
  output["schemas"] = agentlens::json::Value::object();
  output["schemas"]["event"] = std::string(agentlens::kEventSchema);
  output["schemas"]["alert"] = std::string(agentlens::kAlertSchema);
  output["schemas"]["rules"] = std::string(agentlens::kRulesSchema);
  std::cout << agentlens::json::stringify(output, true) << "\n";
  return 0;
}

int command_check_rules(const std::string& rules_path) {
  std::string error;
  const auto policy = load_policy(rules_path, error);
  if (!policy.has_value()) {
    std::cerr << "agentlensctl: rule validation failed: " << error << "\n";
    return 1;
  }

  agentlens::json::Value output = agentlens::json::Value::object();
  output["ok"] = true;
  output["schema"] = std::string(agentlens::kRulesSchema);
  output["rules"] = static_cast<uint64_t>(policy->rule_count());
  output["enabled"] = static_cast<uint64_t>(policy->enabled_rule_count());
  output["has_authorization_rules"] = policy->has_authorization_rules();
  agentlens::json::Value ids = agentlens::json::Value::array();
  for (const std::string& id : policy->rule_ids()) {
    ids.push_back(id);
  }
  output["ids"] = std::move(ids);
  std::cout << agentlens::json::stringify(output) << "\n";
  return 0;
}

std::string decision_name(agentlens::AuthorizationDecision decision) {
  return decision == agentlens::AuthorizationDecision::Deny ? "deny" : "allow";
}

agentlens::json::Value alerts_to_json(const std::vector<agentlens::AlertMatch>& alerts) {
  agentlens::json::Value array = agentlens::json::Value::array();
  for (const agentlens::AlertMatch& alert : alerts) {
    agentlens::json::Value item = agentlens::json::Value::object();
    item["rule_id"] = alert.rule_id;
    item["rule_name"] = alert.rule_name;
    item["severity"] = alert.severity;
    item["rule_version"] = static_cast<uint64_t>(alert.rule_version);
    agentlens::json::Value tags = agentlens::json::Value::array();
    for (const std::string& tag : alert.tags) {
      tags.push_back(tag);
    }
    item["tags"] = std::move(tags);
    agentlens::json::Value related = agentlens::json::Value::array();
    for (const std::string& event_id : alert.related_event_ids) {
      related.push_back(event_id);
    }
    item["related_event_ids"] = std::move(related);
    array.push_back(std::move(item));
  }
  return array;
}

int command_policy_test(const std::string& rules_path, const std::string& event_path) {
  std::string error;
  auto loaded_policy = load_policy(rules_path, error);
  if (!loaded_policy.has_value()) {
    std::cerr << "agentlensctl: failed to load rules: " << error << "\n";
    return 1;
  }

  std::ifstream file;
  std::istream* input = &std::cin;
  if (event_path != "-") {
    file.open(event_path);
    if (!file) {
      std::cerr << "agentlensctl: failed to open event file: " << event_path << "\n";
      return 1;
    }
    input = &file;
  }

  std::ostringstream buffer;
  buffer << input->rdbuf();
  if (input->bad()) {
    std::cerr << "agentlensctl: failed while reading " << event_path << "\n";
    return 1;
  }
  const std::string content = buffer.str();
  if (agentlens::trim_ascii(content).empty()) {
    std::cerr << "agentlensctl: no events found in " << event_path << "\n";
    return 1;
  }

  agentlens::ProcessLineage lineage;
  std::size_t event_count = 0;
  const uint64_t now_realtime = agentlens::realtime_time_ns();
  const uint64_t now_monotonic = agentlens::monotonic_time_ns();

  auto evaluate_and_print = [&](agentlens::Event event) {
    if (event.time.realtime_ns == 0) {
      event.time.realtime_ns = now_realtime;
    }
    if (event.time.monotonic_ns == 0) {
      event.time.monotonic_ns = now_monotonic;
    }
    if (event.event_id.empty()) {
      event.event_id = agentlens::generate_ulid();
    }

    lineage.update_from_event(event);
    if (event.lineage.empty()) {
      event.lineage = lineage.ancestors(event.process.process_key(), 16);
    }

    const agentlens::AuthorizationVerdict authorization =
        loaded_policy->evaluate_authorization(event);
    const std::vector<agentlens::AlertMatch> alerts =
        loaded_policy->evaluate_detection(event, lineage);

    agentlens::json::Value result = agentlens::json::Value::object();
    result["event_id"] = event.event_id;
    result["event_type"] = std::string(agentlens::event_type_name(event.type));
    result["source_sequence"] = event.source.source_sequence;

    agentlens::json::Value auth = agentlens::json::Value::object();
    auth["decision"] = decision_name(authorization.decision);
    auth["matched"] = authorization.matched;
    if (!authorization.rule_id.empty()) {
      auth["rule_id"] = authorization.rule_id;
    }
    if (!authorization.reason.empty()) {
      auth["reason"] = authorization.reason;
    }
    result["authorization"] = std::move(auth);
    result["alerts"] = alerts_to_json(alerts);

    std::cout << agentlens::json::stringify(result) << "\n";
    ++event_count;
  };

  // Accept either one JSON object (possibly pretty-printed) or one JSON object
  // per line. The whole-document attempt handles pretty JSON without breaking
  // the normal JSONL replay path.
  std::string whole_error;
  auto whole_event = agentlens::event_from_json_line(agentlens::trim_ascii(content), whole_error);
  if (whole_event.has_value()) {
    evaluate_and_print(std::move(*whole_event));
  } else {
    std::istringstream lines(content);
    std::string line;
    std::size_t line_number = 0;
    while (std::getline(lines, line)) {
      ++line_number;
      const std::string trimmed = agentlens::trim_ascii(line);
      if (trimmed.empty()) {
        continue;
      }
      std::string line_error;
      auto parsed = agentlens::event_from_json_line(trimmed, line_error);
      if (!parsed.has_value()) {
        std::cerr << "agentlensctl: " << event_path << ":" << line_number << ": " << line_error
                  << "\n";
        return 1;
      }
      evaluate_and_print(std::move(*parsed));
    }
  }

  if (event_count == 0) {
    std::cerr << "agentlensctl: no events found in " << event_path << "\n";
    return 1;
  }
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    print_usage(std::cerr);
    return 2;
  }

  const std::string command(argv[1]);
  if (command == "--help" || command == "-h" || command == "help") {
    print_usage(std::cout);
    return 0;
  }
  if (command == "version") {
    return command_version();
  }
  if (command == "platform") {
    return command_platform();
  }
  if (command == "check-rules") {
    if (argc > 3) {
      std::cerr << "agentlensctl: check-rules accepts at most one file argument\n";
      return 2;
    }
    return command_check_rules(argc == 3 ? argv[2] : "");
  }
  if (command == "policy-test") {
    std::string rules_path;
    std::string event_path;
    for (int i = 2; i < argc; ++i) {
      const std::string_view argument(argv[i]);
      if (argument == "--rules") {
        if (i + 1 >= argc) {
          std::cerr << "agentlensctl: --rules requires a value\n";
          return 2;
        }
        rules_path = argv[++i];
      } else if (argument == "--event") {
        if (i + 1 >= argc) {
          std::cerr << "agentlensctl: --event requires a value\n";
          return 2;
        }
        event_path = argv[++i];
      } else {
        std::cerr << "agentlensctl: unknown policy-test option: " << argument << "\n";
        return 2;
      }
    }
    if (event_path.empty()) {
      std::cerr << "agentlensctl: policy-test requires --event FILE\n";
      return 2;
    }
    return command_policy_test(rules_path, event_path);
  }

  std::cerr << "agentlensctl: unknown command: " << command << "\n";
  print_usage(std::cerr);
  return 2;
}
