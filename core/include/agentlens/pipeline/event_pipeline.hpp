#pragma once

#include "agentlens/agent/session_tracker.hpp"
#include "agentlens/event/alert.hpp"
#include "agentlens/event/event.hpp"
#include "agentlens/event/sequence_tracker.hpp"
#include "agentlens/pipeline/line_sink.hpp"
#include "agentlens/platform/platform.hpp"
#include "agentlens/policy/policy_engine.hpp"
#include "agentlens/process/lineage.hpp"

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace agentlens {

struct PipelineOptions {
  std::size_t queue_capacity = 8192;
  std::size_t batch_size = 64;
  bool assign_event_ids = true;
  bool assign_global_sequence = true;
  bool detect_sequence_gaps = true;
  bool inject_lineage = true;
  bool resolve_agent_context = true;
  bool flush_each_batch = true;
  std::function<void(std::string_view)> on_error;
  std::function<void(const Alert&)> on_alert;
};

struct PipelineStats {
  uint64_t submitted = 0;
  uint64_t accepted = 0;
  uint64_t queue_dropped = 0;
  uint64_t shutdown_dropped = 0;
  uint64_t emitted_events = 0;
  uint64_t emitted_alerts = 0;
  uint64_t detected_gaps = 0;
  uint64_t sequence_regressions = 0;
  uint64_t write_errors = 0;
  std::size_t queue_depth = 0;
  std::size_t queue_capacity = 0;
  bool running = false;
  std::string last_error;
};

class EventPipeline {
 public:
  EventPipeline(std::shared_ptr<LineSink> event_sink, std::shared_ptr<LineSink> alert_sink,
                std::shared_ptr<PolicyEngine> policy, std::shared_ptr<ProcessLineage> lineage,
                std::shared_ptr<AgentSessionTracker> agents, HostInfo host,
                PipelineOptions options = {});
  ~EventPipeline();

  EventPipeline(const EventPipeline&) = delete;
  EventPipeline& operator=(const EventPipeline&) = delete;

  bool start(std::string& error);
  // Non-blocking enqueue. Returns false when the queue is full or the pipeline is stopping.
  bool submit(Event event);
  void stop(bool drain = true);
  bool flush(std::string& error);
  [[nodiscard]] PipelineStats stats() const;
  [[nodiscard]] bool is_running() const noexcept;

 private:
  void run();
  void process_event(Event& event);
  void emit_gap(const Event& triggering_event, const SequenceTracker::Observation& observation);
  bool write_json_line(const std::shared_ptr<LineSink>& sink, std::string_view line);
  void record_error(const std::string& message);

  std::shared_ptr<LineSink> event_sink_;
  std::shared_ptr<LineSink> alert_sink_;
  std::shared_ptr<PolicyEngine> policy_;
  std::shared_ptr<ProcessLineage> lineage_;
  std::shared_ptr<AgentSessionTracker> agents_;
  HostInfo host_;
  PipelineOptions options_;

  mutable std::mutex queue_mutex_;
  std::condition_variable queue_cv_;
  std::condition_variable idle_cv_;
  std::deque<Event> queue_;
  std::size_t outstanding_ = 0;
  bool stop_requested_ = false;
  bool drain_on_stop_ = true;

  std::mutex lifecycle_mutex_;
  std::thread worker_;
  std::atomic<bool> running_{false};

  mutable std::mutex error_mutex_;
  std::string last_error_;

  std::atomic<uint64_t> submitted_{0};
  std::atomic<uint64_t> accepted_{0};
  std::atomic<uint64_t> queue_dropped_{0};
  std::atomic<uint64_t> shutdown_dropped_{0};
  std::atomic<uint64_t> emitted_events_{0};
  std::atomic<uint64_t> emitted_alerts_{0};
  std::atomic<uint64_t> detected_gaps_{0};
  std::atomic<uint64_t> sequence_regressions_{0};
  std::atomic<uint64_t> write_errors_{0};

  // Accessed only by the pipeline worker thread.
  SequenceTracker sequence_tracker_;
  uint64_t next_output_sequence_ = 1;
};

}  // namespace agentlens
