#include "test_framework.hpp"

#include "agentlens/process/lineage.hpp"

using agentlens::Event;
using agentlens::EventType;
using agentlens::ProcessKey;
using agentlens::ProcessLineage;
using agentlens::ProcessRecord;

namespace {

ProcessRecord make_process(int32_t pid, int32_t ppid, uint64_t start_time_ns,
                           const std::string& exe = "/bin/test") {
  ProcessRecord process;
  process.pid = pid;
  process.ppid = ppid;
  process.start_time_ns = start_time_ns;
  process.exe = exe;
  process.comm = exe;
  return process;
}

}  // namespace

AL_TEST(lineage_fork_exec_and_ancestors) {
  ProcessLineage lineage;
  const ProcessRecord root = make_process(100, 1, 1000, "/Applications/AgentRunner");
  const ProcessRecord child = make_process(101, 100, 2000, "/bin/zsh");
  const ProcessRecord grandchild = make_process(102, 101, 3000, "/usr/bin/curl");

  lineage.observe_process(root);
  lineage.record_fork(root, child);

  ProcessRecord shell_exec = child;
  shell_exec.exe = "/bin/bash";
  lineage.record_exec(shell_exec);

  lineage.observe_process(grandchild);

  const auto child_ancestors = lineage.ancestors(child.process_key());
  EXPECT_EQ(child_ancestors.size(), std::size_t{1});
  EXPECT_EQ(child_ancestors[0].pid, 100);

  const auto grandchild_ancestors = lineage.ancestors(grandchild.process_key());
  EXPECT_EQ(grandchild_ancestors.size(), std::size_t{2});
  EXPECT_EQ(grandchild_ancestors[0].pid, 101);
  EXPECT_EQ(grandchild_ancestors[0].exe, std::string("/bin/bash"));
  EXPECT_EQ(grandchild_ancestors[1].pid, 100);

  EXPECT_TRUE(lineage.root_of(grandchild.process_key()) == root.process_key());
  EXPECT_TRUE(lineage.root_of(root.process_key()) == root.process_key());
  EXPECT_EQ(lineage.size(), std::size_t{3});

  const auto found_child = lineage.find(child.process_key());
  EXPECT_TRUE(found_child.has_value());
  EXPECT_EQ(found_child->exe, std::string("/bin/bash"));
}

AL_TEST(lineage_exec_with_new_start_time_inherits_parent) {
  ProcessLineage lineage;
  const ProcessRecord parent = make_process(100, 1, 1000);
  const ProcessRecord old_exec = make_process(200, 100, 2000, "/bin/old");
  lineage.observe_process(parent);
  lineage.record_fork(parent, old_exec);

  const ProcessRecord new_exec = make_process(200, 100, 2500, "/bin/new");
  lineage.record_exec(new_exec);

  EXPECT_FALSE(lineage.find(old_exec.process_key()).has_value());
  const auto ancestors = lineage.ancestors(new_exec.process_key());
  EXPECT_EQ(ancestors.size(), std::size_t{1});
  EXPECT_EQ(ancestors[0].pid, 100);
  EXPECT_TRUE(lineage.root_of(new_exec.process_key()) == parent.process_key());
  EXPECT_TRUE(lineage.find_latest_by_pid(200)->process_key() == new_exec.process_key());
}

AL_TEST(lineage_pid_reuse_is_distinct) {
  ProcessLineage lineage;
  const ProcessRecord first = make_process(500, 1, 1000, "/bin/first");
  lineage.observe_process(first);

  const ProcessRecord second = make_process(500, 1, 9000, "/bin/second");
  lineage.observe_process(second);

  EXPECT_EQ(lineage.size(), std::size_t{2});
  EXPECT_TRUE(lineage.find(first.process_key()).has_value());
  EXPECT_TRUE(lineage.find(second.process_key()).has_value());
  EXPECT_TRUE(lineage.find_latest_by_pid(500)->process_key() == second.process_key());
  EXPECT_TRUE(lineage.root_of(second.process_key()) == second.process_key());
}

AL_TEST(lineage_exit_retains_history) {
  ProcessLineage lineage;
  const ProcessRecord parent = make_process(100, 1, 1000);
  const ProcessRecord child = make_process(101, 100, 2000);
  lineage.record_fork(parent, child);
  lineage.record_exit(parent.process_key());

  EXPECT_TRUE(lineage.find(parent.process_key()).has_value());
  const auto ancestors = lineage.ancestors(child.process_key());
  EXPECT_EQ(ancestors.size(), std::size_t{1});
  EXPECT_EQ(ancestors[0].pid, 100);
}

AL_TEST(lineage_evicts_oldest_when_bounded) {
  ProcessLineage lineage(3);
  lineage.observe_process(make_process(1, 0, 1000));
  lineage.observe_process(make_process(2, 0, 2000));
  lineage.observe_process(make_process(3, 0, 3000));
  lineage.observe_process(make_process(4, 0, 4000));

  EXPECT_EQ(lineage.size(), std::size_t{3});
  EXPECT_FALSE(lineage.find(ProcessKey{1, 1000}).has_value());
  EXPECT_TRUE(lineage.find(ProcessKey{2, 2000}).has_value());
  EXPECT_TRUE(lineage.find(ProcessKey{4, 4000}).has_value());
}

AL_TEST(lineage_update_from_event) {
  ProcessLineage lineage;
  const ProcessRecord parent = make_process(300, 1, 1000);
  lineage.observe_process(parent);

  Event fork_event;
  fork_event.type = EventType::ProcessFork;
  fork_event.process = make_process(301, 300, 2000);
  lineage.update_from_event(fork_event);

  Event exec_event;
  exec_event.type = EventType::ProcessExec;
  exec_event.process = fork_event.process;
  exec_event.process.exe = "/usr/bin/python3";
  lineage.update_from_event(exec_event);

  const auto ancestors = lineage.ancestors(ProcessKey{301, 2000});
  EXPECT_EQ(ancestors.size(), std::size_t{1});
  EXPECT_EQ(ancestors[0].pid, 300);
}

AL_TEST(lineage_fork_parent_hint_links_without_prior_parent_observation) {
  ProcessLineage lineage;
  const ProcessRecord parent = make_process(700, 1, 1000, "/Applications/AgentRunner");
  const ProcessRecord child = make_process(701, 700, 2000, "/bin/zsh");

  Event fork_event;
  fork_event.type = EventType::ProcessFork;
  fork_event.process = child;
  fork_event.parent_hint = parent;
  lineage.update_from_event(fork_event);

  EXPECT_EQ(lineage.size(), std::size_t{2});
  const auto ancestors = lineage.ancestors(child.process_key());
  EXPECT_EQ(ancestors.size(), std::size_t{1});
  EXPECT_EQ(ancestors[0].pid, 700);
  EXPECT_TRUE(lineage.root_of(child.process_key()) == parent.process_key());
}
