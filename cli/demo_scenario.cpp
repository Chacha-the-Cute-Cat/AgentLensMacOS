#include "demo_scenario.hpp"

#include "agentlens/util/time.hpp"

#include <array>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace agentlens::cli {
namespace {

constexpr uint64_t kSecondsInNs = 1'000'000'000ULL;
constexpr uint64_t kAgentStartNs = 1000ULL * kSecondsInNs;
constexpr uint64_t kShellStartNs = 2000ULL * kSecondsInNs;
constexpr uint64_t kPayloadStartNs = 3000ULL * kSecondsInNs;

std::string demo_cdhash(char fill) { return std::string(40, fill); }

ProcessRecord make_process(int32_t pid, int32_t ppid, uint64_t start_time_ns, std::string comm,
                           std::string exe, std::vector<std::string> argv,
                           SignatureInfo signature) {
  ProcessRecord process;
  process.pid = pid;
  process.ppid = ppid;
  process.uid = 501;
  process.gid = 20;
  process.start_time_ns = start_time_ns;
  process.audit_token = {
      static_cast<uint32_t>(pid),
      static_cast<uint32_t>(ppid),
      0U,
      501U,
      20U,
      0U,
      1U,
      0U,
  };
  process.has_audit_token = true;
  process.comm = std::move(comm);
  process.exe = std::move(exe);
  process.argv = std::move(argv);
  process.signature = std::move(signature);
  return process;
}

std::string source_native_event(EventType type) {
  switch (type) {
    case EventType::ProcessExec:
      return "ES_EVENT_TYPE_NOTIFY_EXEC";
    case EventType::ProcessFork:
      return "ES_EVENT_TYPE_NOTIFY_FORK";
    case EventType::ProcessExit:
      return "ES_EVENT_TYPE_NOTIFY_EXIT";
    case EventType::ProcessSignal:
      return "ES_EVENT_TYPE_NOTIFY_SIGNAL";
    case EventType::FileOpen:
      return "ES_EVENT_TYPE_NOTIFY_OPEN";
    case EventType::FileCreate:
      return "ES_EVENT_TYPE_NOTIFY_CREATE";
    case EventType::FileWrite:
      return "ES_EVENT_TYPE_NOTIFY_WRITE";
    case EventType::FileRename:
      return "ES_EVENT_TYPE_NOTIFY_RENAME";
    case EventType::FileDelete:
      return "ES_EVENT_TYPE_NOTIFY_UNLINK";
    case EventType::FileTruncate:
      return "ES_EVENT_TYPE_NOTIFY_TRUNCATE";
    case EventType::FileMount:
      return "ES_EVENT_TYPE_NOTIFY_MOUNT";
    case EventType::NetworkConnect:
      return "NEFilterFlow";
    case EventType::NetworkFlowState:
      return "NEFilterFlowState";
    case EventType::NetworkDnsQuery:
      return "NEDNSQuery";
    case EventType::TelemetryGap:
      return "telemetry.gap";
    case EventType::Unknown:
      return "unknown";
  }
  return "unknown";
}

Event make_event(EventType type, ProcessRecord process, uint64_t base_realtime_ns,
                 uint64_t base_monotonic_ns, uint64_t step, uint64_t source_sequence) {
  Event event;
  event.type = type;
  event.process = std::move(process);
  event.time.realtime_ns = base_realtime_ns + step * kSecondsInNs;
  event.time.monotonic_ns = base_monotonic_ns + step * kSecondsInNs;
  event.source.collector = CollectorKind::Demo;
  event.source.phase = EventPhase::Notification;
  event.source.client = "demo-notify";
  event.source.native_event = source_native_event(type);
  event.source.source_sequence = source_sequence;
  event.source.version = 1;
  return event;
}

}  // namespace

bool submit_demo_scenario(const std::shared_ptr<EventPipeline>& pipeline,
                          const std::shared_ptr<AgentSessionTracker>& agents,
                          std::string& error) {
  if (!pipeline || !agents) {
    error = "demo scenario requires pipeline and agent tracker";
    return false;
  }

  SignatureInfo signed_agent;
  signed_agent.team_id = "AGENTLENS01";
  signed_agent.signing_id = "com.example.AgentRunner";
  signed_agent.cdhash = demo_cdhash('a');
  signed_agent.platform_binary = false;

  SignatureInfo platform_shell;
  platform_shell.team_id = "";
  platform_shell.signing_id = "com.apple.zsh";
  platform_shell.cdhash = demo_cdhash('b');
  platform_shell.platform_binary = true;

  const ProcessRecord agent_process = make_process(
      4000, 1, kAgentStartNs, "AgentRunner",
      "/Applications/AgentRunner.app/Contents/MacOS/AgentRunner",
      {"AgentRunner", "--workspace", "/Users/demo/project"}, signed_agent);
  const ProcessRecord shell_process = make_process(
      4101, 4000, kShellStartNs, "zsh", "/bin/zsh",
      {"zsh", "-lc", "echo agentlens-demo"}, platform_shell);
  const ProcessRecord payload_process = make_process(
      4102, 4101, kPayloadStartNs, "payload", "/private/tmp/agentlens-demo/payload",
      {"/private/tmp/agentlens-demo/payload", "--beacon"}, SignatureInfo{});

  if (!agents->start_session(1001, "agentlens-demo", "Demonstrate agent-to-process correlation")) {
    error = "failed to start demo agent session";
    return false;
  }
  const auto tool_call = agents->start_tool_call(1001, "shell", 2001, 3001);
  if (!tool_call.has_value()) {
    error = "failed to start demo tool call";
    return false;
  }
  if (!agents->bind_process(1001, *tool_call, agent_process.process_key())) {
    error = "failed to bind demo agent process";
    return false;
  }

  const uint64_t base_realtime_ns = realtime_time_ns();
  const uint64_t base_monotonic_ns = monotonic_time_ns();

  std::vector<Event> events;
  events.reserve(9);

  // 1. The long-lived agent runtime starts and becomes the lineage root.
  events.push_back(make_event(EventType::ProcessExec, agent_process, base_realtime_ns,
                              base_monotonic_ns, 0, 1));

  // 2-3. A tool call forks and execs a shell. The child inherits agent context.
  Event shell_fork = make_event(EventType::ProcessFork, shell_process, base_realtime_ns,
                                base_monotonic_ns, 1, 2);
  shell_fork.parent_hint = agent_process;
  events.push_back(std::move(shell_fork));
  events.push_back(make_event(EventType::ProcessExec, shell_process, base_realtime_ns,
                              base_monotonic_ns, 2, 3));

  // 4. The tool writes a LaunchAgent. This triggers persistence detection.
  Event persistence_write = make_event(EventType::FileWrite, shell_process, base_realtime_ns,
                                       base_monotonic_ns, 3, 4);
  FileInfo plist;
  plist.path = "/Users/demo/Library/LaunchAgents/com.example.agent-helper.plist";
  plist.inode = 9001;
  plist.device = 16777220;
  plist.mode = 0100644;
  plist.uid = 501;
  plist.gid = 20;
  plist.length = 512;
  plist.has_stat = true;
  persistence_write.file = plist;
  events.push_back(std::move(persistence_write));

  // 5. Source sequence 5 is intentionally missing, demonstrating sequence-gap accounting.
  events.push_back(make_event(EventType::ProcessExec, payload_process, base_realtime_ns,
                              base_monotonic_ns, 4, 6));

  // 6. The unsigned temporary payload connects to a remote address.
  Event connect = make_event(EventType::NetworkConnect, payload_process, base_realtime_ns,
                             base_monotonic_ns, 5, 7);
  NetworkInfo network;
  network.family = "ipv4";
  network.protocol = "tcp";
  network.local_ip = "192.0.2.10";
  network.local_port = 53123;
  network.remote_ip = "203.0.113.10";
  network.remote_port = 443;
  network.state = "connected";
  connect.network = network;
  events.push_back(std::move(connect));

  // 7. The payload reads a keychain database path.
  Event keychain = make_event(EventType::FileOpen, payload_process, base_realtime_ns,
                              base_monotonic_ns, 6, 8);
  FileInfo keychain_file;
  keychain_file.path = "/Users/demo/Library/Keychains/login.keychain-db";
  keychain_file.inode = 9002;
  keychain_file.device = 16777220;
  keychain_file.mode = 0100600;
  keychain_file.uid = 501;
  keychain_file.gid = 20;
  keychain_file.flags = 0x1;
  keychain_file.has_stat = true;
  keychain.file = keychain_file;
  events.push_back(std::move(keychain));

  // 8. The shell exits.
  Event shell_exit = make_event(EventType::ProcessExit, shell_process, base_realtime_ns,
                                base_monotonic_ns, 7, 9);
  shell_exit.result.exit_code = 0;
  events.push_back(std::move(shell_exit));

  for (Event& event : events) {
    if (!pipeline->submit(std::move(event))) {
      error = "demo event queue rejected an event (increase --max-queue)";
      return false;
    }
  }
  return true;
}

}  // namespace agentlens::cli
