#include "demo_scenario.hpp"

#include "agentlens/agent/session_tracker.hpp"
#include "agentlens/pipeline/event_pipeline.hpp"
#include "agentlens/pipeline/rotating_file.hpp"
#include "agentlens/platform/platform.hpp"
#include "agentlens/policy/policy_engine.hpp"
#include "agentlens/process/lineage.hpp"
#include "agentlens/version.hpp"

#if AGENTLENS_HAVE_ENDPOINT_SECURITY
#include "endpoint_security/Authorization.hpp"
#include "endpoint_security/FileMonitor.hpp"
#include "endpoint_security/ProcessMonitor.hpp"
#endif

#include <atomic>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>

namespace {

volatile std::sig_atomic_t g_stop_requested = 0;

extern "C" void handle_signal(int) { g_stop_requested = 1; }

struct Options {
  bool demo = false;
  bool esf = false;
  bool esf_enforce = false;
  bool quiet = false;
  bool verbose = false;
  std::string rules_path;
  std::string events_path = "events.jsonl";
  std::string alerts_path = "alerts.jsonl";
  std::uint64_t max_queue = 8192;
  std::uint64_t batch_size = 64;
  std::uint64_t rotate_bytes = 64ULL * 1024ULL * 1024ULL;
  std::uint64_t keep_files = 10;
};

void print_usage(std::ostream& output) {
  output << "AgentLensMacOS agentlensd " << agentlens::kVersion << "\n"
         << "\n"
         << "Usage:\n"
         << "  agentlensd --demo [options]\n"
         << "  agentlensd --esf [--esf-enforce] [options]\n"
         << "\n"
         << "Sources:\n"
         << "  --demo                 Run the built-in cross-platform scenario and exit\n"
         << "  --esf                  Observe host events through Endpoint Security (macOS)\n"
         << "  --esf-enforce          Enable in-memory AUTH_EXEC deny rules (macOS 15+)\n"
         << "\n"
         << "Options:\n"
         << "  --rules FILE           Rules JSON (default: embedded config/rules.json)\n"
         << "  --events FILE          Events JSONL, '-' for stdout (default: events.jsonl)\n"
         << "  --alerts FILE          Alerts JSONL, '-' for stderr (default: alerts.jsonl)\n"
         << "  --max-queue N          Bounded queue capacity (default: 8192)\n"
         << "  --batch-size N         Events processed per batch (default: 64)\n"
         << "  --rotate-bytes N       Rotate JSONL file after N bytes (default: 67108864)\n"
         << "  --keep-files N         Number of rotated backups to retain (default: 10)\n"
         << "  --quiet                Suppress the final statistics summary\n"
         << "  --verbose              Print monitor lifecycle messages to stderr\n"
         << "  --version              Print version and build capabilities\n"
         << "  --help                 Show this help\n";
}

bool parse_u64(std::string_view text, std::string_view option, std::uint64_t& value,
               std::string& error) {
  if (text.empty()) {
    error = std::string(option) + " requires a value";
    return false;
  }
  std::uint64_t parsed = 0;
  const auto result = std::from_chars(text.data(), text.data() + text.size(), parsed);
  if (result.ec != std::errc() || result.ptr != text.data() + text.size()) {
    error = std::string(option) + " must be a non-negative integer";
    return false;
  }
  value = parsed;
  return true;
}

bool parse_options(int argc, char** argv, Options& options, std::string& error) {
  auto require_value = [&](int& index, std::string_view option, std::string& destination) {
    if (index + 1 >= argc) {
      error = std::string(option) + " requires a value";
      return false;
    }
    destination = argv[++index];
    return true;
  };

  for (int i = 1; i < argc; ++i) {
    const std::string_view argument(argv[i]);
    if (argument == "--help" || argument == "-h") {
      print_usage(std::cout);
      std::exit(0);
    }
    if (argument == "--version") {
      const auto capabilities = agentlens::compiled_capabilities();
      std::cout << "agentlensd " << agentlens::kVersion
                << " endpoint_security=" << (capabilities.endpoint_security ? "yes" : "no")
                << " network_extension_scaffold="
                << (capabilities.network_extension_scaffold ? "yes" : "no") << "\n";
      std::exit(0);
    }
    if (argument == "--demo") {
      options.demo = true;
    } else if (argument == "--esf") {
      options.esf = true;
    } else if (argument == "--esf-enforce") {
      options.esf_enforce = true;
    } else if (argument == "--quiet") {
      options.quiet = true;
    } else if (argument == "--verbose") {
      options.verbose = true;
    } else if (argument == "--rules") {
      if (!require_value(i, argument, options.rules_path)) {
        return false;
      }
    } else if (argument == "--events") {
      if (!require_value(i, argument, options.events_path)) {
        return false;
      }
    } else if (argument == "--alerts") {
      if (!require_value(i, argument, options.alerts_path)) {
        return false;
      }
    } else if (argument == "--max-queue" || argument == "--batch-size" ||
               argument == "--rotate-bytes" || argument == "--keep-files") {
      if (i + 1 >= argc) {
        error = std::string(argument) + " requires a value";
        return false;
      }
      const std::string_view value(argv[++i]);
      std::uint64_t parsed = 0;
      if (!parse_u64(value, argument, parsed, error)) {
        return false;
      }
      if (argument == "--max-queue") {
        options.max_queue = parsed;
      } else if (argument == "--batch-size") {
        options.batch_size = parsed;
      } else if (argument == "--rotate-bytes") {
        options.rotate_bytes = parsed;
      } else {
        options.keep_files = parsed;
      }
    } else {
      error = "unknown option: " + std::string(argument);
      return false;
    }
  }

  if (options.demo == options.esf) {
    error = "specify exactly one of --demo or --esf";
    return false;
  }
  if (options.esf_enforce && !options.esf) {
    error = "--esf-enforce can only be used together with --esf";
    return false;
  }
  if (options.max_queue == 0 || options.batch_size == 0) {
    error = "--max-queue and --batch-size must be greater than zero";
    return false;
  }
  if (options.batch_size > options.max_queue) {
    options.batch_size = options.max_queue;
  }
  return true;
}

bool is_stream_name(const std::string& value) {
  return value.empty() || value == "-" || value == "stdout" || value == "stderr";
}

bool same_sink_destination(const Options& options) {
  if (options.events_path != options.alerts_path) {
    return false;
  }
  if (options.events_path.empty() || options.events_path == "-") {
    // '-' resolves to stdout for events and stderr for alerts.
    return false;
  }
  return true;
}

std::shared_ptr<agentlens::LineSink> make_sink(const std::string& path, bool is_event_sink,
                                               const Options& options) {
  if (is_stream_name(path)) {
    if (path == "stderr" || (path == "-" && !is_event_sink)) {
      return std::make_shared<agentlens::StreamLineSink>(std::cerr);
    }
    return std::make_shared<agentlens::StreamLineSink>(std::cout);
  }
  agentlens::RotationPolicy policy;
  policy.max_bytes = options.rotate_bytes;
  policy.keep_files = static_cast<std::size_t>(options.keep_files);
  return std::make_shared<agentlens::RotatingFileSink>(path, policy);
}

void print_stats(const agentlens::PipelineStats& stats, std::ostream& output) {
  output << "agentlensd: submitted=" << stats.submitted << " accepted=" << stats.accepted
         << " emitted_events=" << stats.emitted_events
         << " emitted_alerts=" << stats.emitted_alerts << " gaps=" << stats.detected_gaps
         << " queue_dropped=" << stats.queue_dropped
         << " shutdown_dropped=" << stats.shutdown_dropped
         << " write_errors=" << stats.write_errors;
  if (!stats.last_error.empty()) {
    output << " last_error=\"" << stats.last_error << "\"";
  }
  output << "\n";
}

bool emit_summary(const Options& options, const agentlens::PipelineStats& stats) {
  if (options.quiet) {
    return false;
  }
  const bool alerts_on_stderr = options.alerts_path == "-" || options.alerts_path == "stderr";
  const bool events_on_stdout = options.events_path == "-" || options.events_path == "stdout" ||
                                options.events_path.empty();
  if (!alerts_on_stderr) {
    print_stats(stats, std::cerr);
    return true;
  }
  if (!events_on_stdout) {
    print_stats(stats, std::cout);
    return true;
  }
  return false;
}

}  // namespace

int main(int argc, char** argv) {
  Options options;
  std::string error;
  if (!parse_options(argc, argv, options, error)) {
    std::cerr << "agentlensd: " << error << "\n";
    std::cerr << "Try `agentlensd --help` for usage.\n";
    return 2;
  }

#if !AGENTLENS_HAVE_ENDPOINT_SECURITY
  if (options.esf) {
    std::cerr << "agentlensd: --esf requires a macOS build configured with "
                 "-DAGENTLENS_ENABLE_ESF=ON\n";
    return 1;
  }
#endif

  std::optional<agentlens::PolicyEngine> loaded_policy =
      options.rules_path.empty()
          ? agentlens::PolicyEngine::load_default(error)
          : agentlens::PolicyEngine::load_from_file(options.rules_path, error);
  if (!loaded_policy.has_value()) {
    std::cerr << "agentlensd: failed to load rules: " << error << "\n";
    return 1;
  }

  auto policy = std::make_shared<agentlens::PolicyEngine>(std::move(*loaded_policy));
  const agentlens::HostInfo host = agentlens::detect_host_info();

  auto event_sink = make_sink(options.events_path, true, options);
  auto alert_sink = same_sink_destination(options)
                        ? event_sink
                        : make_sink(options.alerts_path, false, options);

  auto lineage = std::make_shared<agentlens::ProcessLineage>(16384);
  auto agents = std::make_shared<agentlens::AgentSessionTracker>(lineage);

  std::mutex log_mutex;
  agentlens::PipelineOptions pipeline_options;
  pipeline_options.queue_capacity = static_cast<std::size_t>(options.max_queue);
  pipeline_options.batch_size = static_cast<std::size_t>(options.batch_size);
  pipeline_options.on_error = [&log_mutex](std::string_view message) {
    std::lock_guard lock(log_mutex);
    std::cerr << "agentlensd: pipeline error: " << message << "\n";
  };

  auto pipeline = std::make_shared<agentlens::EventPipeline>(
      event_sink, alert_sink, policy, lineage, agents, host, std::move(pipeline_options));

  if (!pipeline->start(error)) {
    std::cerr << "agentlensd: failed to start pipeline: " << error << "\n";
    return 1;
  }

  bool ok = true;
  if (options.demo) {
    if (!agentlens::cli::submit_demo_scenario(pipeline, agents, error)) {
      std::cerr << "agentlensd: " << error << "\n";
      ok = false;
    }
  } else {
#if AGENTLENS_HAVE_ENDPOINT_SECURITY
    agentlens::ErrorCallback monitor_error = [&log_mutex](std::string_view message) {
      std::lock_guard lock(log_mutex);
      std::cerr << "agentlensd: monitor error: " << message << "\n";
    };
    agentlens::EventCallback on_event = [pipeline](agentlens::Event event) {
      if (!pipeline->submit(std::move(event))) {
        // Backpressure is accounted by the pipeline and must never block an ES callback.
      }
    };

    agentlens::macos::ESProcessMonitor process_monitor;
    agentlens::macos::ESFileMonitor file_monitor;
    std::unique_ptr<agentlens::macos::ESAuthorizationMonitor> authorization_monitor;

    if (options.esf_enforce) {
      if (!policy->has_authorization_rules() && !options.quiet) {
        std::lock_guard lock(log_mutex);
        std::cerr << "agentlensd: warning: no enabled authorization rules; "
                     "AUTH_EXEC will allow everything\n";
      }
      agentlens::macos::ESAuthorizationMonitorOptions auth_options;
      auth_options.authorize_exec = true;
      authorization_monitor =
          std::make_unique<agentlens::macos::ESAuthorizationMonitor>(auth_options);
      auto evaluator = [policy, pipeline](const agentlens::Event& event) {
        const agentlens::AuthorizationVerdict verdict = policy->evaluate_authorization(event);
        if (verdict.decision == agentlens::AuthorizationDecision::Deny) {
          agentlens::Event record = event;
          record.authorization_decision = "deny";
          record.authorization_rule_id = verdict.rule_id;
          (void)pipeline->submit(std::move(record));
        }
        return verdict;
      };
      if (!authorization_monitor->start(evaluator, monitor_error, error)) {
        std::cerr << "agentlensd: failed to start ESF authorization monitor: " << error << "\n";
        pipeline->stop(false);
        return 1;
      }
    }

    if (!process_monitor.start(on_event, monitor_error, error)) {
      std::cerr << "agentlensd: failed to start ESF process monitor: " << error << "\n";
      if (authorization_monitor) {
        authorization_monitor->stop();
      }
      pipeline->stop(false);
      return 1;
    }
    if (!file_monitor.start(on_event, monitor_error, error)) {
      std::cerr << "agentlensd: failed to start ESF file monitor: " << error << "\n";
      process_monitor.stop();
      if (authorization_monitor) {
        authorization_monitor->stop();
      }
      pipeline->stop(false);
      return 1;
    }

    if (options.verbose) {
      std::lock_guard lock(log_mutex);
      std::cerr << "agentlensd: ESF monitors started host=" << host.hostname
                << " os=" << host.os_name << " " << host.os_version << " (" << host.os_build
                << ") architecture=" << host.architecture
                << " enforcement=" << (options.esf_enforce ? "auth-exec" : "observe-only")
                << "\n";
    }

    g_stop_requested = 0;
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);
    while (g_stop_requested == 0) {
      std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }

    file_monitor.stop();
    process_monitor.stop();
    if (authorization_monitor) {
      authorization_monitor->stop();
    }
#else
    std::cerr << "agentlensd: --esf requires a macOS build configured with "
                 "-DAGENTLENS_ENABLE_ESF=ON\n";
    pipeline->stop(false);
    return 1;
#endif
  }

  std::string flush_error;
  if (!pipeline->flush(flush_error)) {
    std::cerr << "agentlensd: pipeline flush failed: " << flush_error << "\n";
    ok = false;
  }
  agentlens::PipelineStats stats = pipeline->stats();
  pipeline->stop(true);
  stats = pipeline->stats();

  if (stats.write_errors > 0 || stats.queue_dropped > 0 || stats.shutdown_dropped > 0) {
    ok = false;
  }
  emit_summary(options, stats);
  return ok ? 0 : 1;
}
