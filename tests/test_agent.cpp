#include "test_framework.hpp"

#include "agentlens/agent/session_tracker.hpp"
#include "agentlens/process/lineage.hpp"

#include <memory>

using agentlens::AgentContext;
using agentlens::AgentSessionTracker;
using agentlens::ProcessKey;
using agentlens::ProcessLineage;
using agentlens::ProcessRecord;

namespace {

ProcessRecord make_process(int32_t pid, int32_t ppid, uint64_t start_time_ns) {
  ProcessRecord process;
  process.pid = pid;
  process.ppid = ppid;
  process.start_time_ns = start_time_ns;
  return process;
}

}  // namespace

AL_TEST(agent_context_inherits_through_process_lineage) {
  auto lineage = std::make_shared<ProcessLineage>();
  const ProcessRecord root = make_process(100, 1, 1000);
  const ProcessRecord child = make_process(101, 100, 2000);
  const ProcessRecord grandchild = make_process(102, 101, 3000);
  lineage->observe_process(root);
  lineage->record_fork(root, child);
  lineage->observe_process(grandchild);

  AgentSessionTracker tracker(lineage);
  const auto session = tracker.start_session(1001, "codex", "Run tests");
  EXPECT_TRUE(session.has_value());
  EXPECT_EQ(tracker.active_session_count(), std::size_t{1});
  EXPECT_FALSE(tracker.start_session(1001, "duplicate", "").has_value());

  const auto tool_call = tracker.start_tool_call(1001, "shell", 2001, 3001);
  EXPECT_TRUE(tool_call.has_value());
  if (!tool_call.has_value()) {
    return;
  }
  EXPECT_TRUE(tracker.bind_process(1001, *tool_call, root.process_key()));
  EXPECT_EQ(tracker.active_tool_call_count(), std::size_t{1});

  const auto root_context = tracker.resolve(root.process_key());
  const auto child_context = tracker.resolve(child.process_key());
  const auto grandchild_context = tracker.resolve(grandchild.process_key());
  EXPECT_TRUE(root_context.has_value());
  EXPECT_TRUE(child_context.has_value());
  EXPECT_TRUE(grandchild_context.has_value());
  if (grandchild_context.has_value()) {
    EXPECT_EQ(*grandchild_context->session_id, uint64_t{1001});
    EXPECT_EQ(*grandchild_context->correlation_id, uint64_t{2001});
    EXPECT_EQ(*grandchild_context->conversation_id, uint64_t{3001});
    EXPECT_EQ(*grandchild_context->tool_call_id, *tool_call);
    EXPECT_EQ(grandchild_context->framework, std::string("codex"));
    EXPECT_EQ(grandchild_context->tool_name, std::string("shell"));
  }

  EXPECT_FALSE(tracker.resolve(ProcessKey{999, 9999}).has_value());
}

AL_TEST(agent_nearest_tool_call_wins_and_ends_cleanly) {
  auto lineage = std::make_shared<ProcessLineage>();
  const ProcessRecord root = make_process(100, 1, 1000);
  const ProcessRecord child = make_process(101, 100, 2000);
  const ProcessRecord grandchild = make_process(102, 101, 3000);
  lineage->observe_process(root);
  lineage->record_fork(root, child);
  lineage->observe_process(grandchild);

  AgentSessionTracker tracker(lineage);
  EXPECT_TRUE(tracker.start_session(7, "framework", "").has_value());
  const auto shell_tool = tracker.start_tool_call(7, "shell", 11, 21);
  const auto file_tool = tracker.start_tool_call(7, "file_write", 12, 22);
  EXPECT_TRUE(shell_tool.has_value());
  EXPECT_TRUE(file_tool.has_value());
  if (!shell_tool.has_value() || !file_tool.has_value()) {
    return;
  }

  EXPECT_TRUE(tracker.bind_process(7, *shell_tool, root.process_key()));
  EXPECT_TRUE(tracker.bind_process(7, *file_tool, child.process_key()));
  EXPECT_FALSE(tracker.bind_process(8, *shell_tool, root.process_key()));
  EXPECT_FALSE(tracker.bind_process(7, 999999, root.process_key()));

  const auto root_context = tracker.resolve(root.process_key());
  const auto child_context = tracker.resolve(child.process_key());
  const auto grandchild_context = tracker.resolve(grandchild.process_key());
  EXPECT_TRUE(root_context.has_value());
  EXPECT_EQ(*root_context->tool_call_id, *shell_tool);

  EXPECT_TRUE(child_context.has_value());
  EXPECT_EQ(*child_context->tool_call_id, *file_tool);

  EXPECT_TRUE(grandchild_context.has_value());
  EXPECT_EQ(*grandchild_context->tool_call_id, *file_tool);
  EXPECT_TRUE(tracker.resolve_exact(grandchild.process_key()) == std::nullopt);

  EXPECT_TRUE(tracker.end_tool_call(*file_tool));
  EXPECT_FALSE(tracker.end_tool_call(*file_tool));
  const auto fallback = tracker.resolve(grandchild.process_key());
  EXPECT_TRUE(fallback.has_value());
  EXPECT_EQ(*fallback->tool_call_id, *shell_tool);

  EXPECT_TRUE(tracker.end_session(7));
  EXPECT_FALSE(tracker.end_session(7));
  EXPECT_FALSE(tracker.resolve(root.process_key()).has_value());
  EXPECT_EQ(tracker.active_session_count(), std::size_t{0});
  EXPECT_EQ(tracker.active_tool_call_count(), std::size_t{0});
}

AL_TEST(agent_rejects_invalid_session_and_tool_calls) {
  auto lineage = std::make_shared<ProcessLineage>();
  AgentSessionTracker tracker(lineage);
  EXPECT_FALSE(tracker.start_session(0, "framework", "").has_value());
  EXPECT_FALSE(tracker.start_tool_call(123, "shell", 0, 0).has_value());

  EXPECT_TRUE(tracker.start_session(1, "framework", "").has_value());
  EXPECT_FALSE(tracker.start_tool_call(1, "", 0, 0).has_value());
  const auto tool = tracker.start_tool_call(1, "shell", 0, 0);
  EXPECT_TRUE(tool.has_value());
  if (tool.has_value()) {
    const auto context = [&]() -> std::optional<AgentContext> {
      const ProcessRecord process = make_process(10, 1, 100);
      lineage->observe_process(process);
      if (!tracker.bind_process(1, *tool, process.process_key())) {
        return std::nullopt;
      }
      return tracker.resolve(process.process_key());
    }();
    EXPECT_TRUE(context.has_value());
    EXPECT_FALSE(context->correlation_id.has_value());
    EXPECT_FALSE(context->conversation_id.has_value());
  }
}
