#include "agentlens/pipeline/event_pipeline.hpp"

#include "agentlens/event/event_json.hpp"
#include "agentlens/util/time.hpp"
#include "agentlens/util/ulid.hpp"

#include <algorithm>
#include <system_error>

namespace agentlens {
namespace {

Alert make_alert(const Event& event, const AlertMatch& match) {
  Alert alert;
  alert.alert_id = event.event_id + ":" + match.rule_id;
  alert.rule_id = match.rule_id;
  alert.rule_name = match.rule_name;
  alert.rule_version = match.rule_version;
  alert.severity = match.severity;
  alert.message = match.description.empty() ? match.rule_name : match.description;
  alert.tags = match.tags;
  alert.event_id = event.event_id;
  alert.event_type = event.type;
  alert.sequence = event.sequence;
  alert.related_event_ids = match.related_event_ids;
  alert.time = event.time;
  alert.process = event.process;
  alert.agent = event.agent;
  alert.source = event.source;
  return alert;
}

std::string sequence_stream_key(const Event& event) {
  std::string key(collector_name(event.source.collector));
  key.push_back(':');
  if (event.source.client.empty()) {
    key.append("default");
  } else {
    key.append(event.source.client);
  }
  return key;
}

}  // namespace

EventPipeline::EventPipeline(std::shared_ptr<LineSink> event_sink,
                             std::shared_ptr<LineSink> alert_sink,
                             std::shared_ptr<PolicyEngine> policy,
                             std::shared_ptr<ProcessLineage> lineage,
                             std::shared_ptr<AgentSessionTracker> agents, HostInfo host,
                             PipelineOptions options)
    : event_sink_(std::move(event_sink)),
      alert_sink_(std::move(alert_sink)),
      policy_(std::move(policy)),
      lineage_(std::move(lineage)),
      agents_(std::move(agents)),
      host_(std::move(host)),
      options_(std::move(options)) {
  if (options_.queue_capacity == 0) {
    options_.queue_capacity = 1;
  }
  if (options_.batch_size == 0) {
    options_.batch_size = 1;
  }
  if (!lineage_) {
    lineage_ = std::make_shared<ProcessLineage>();
  }
}

EventPipeline::~EventPipeline() { stop(true); }

bool EventPipeline::start(std::string& error) {
  std::lock_guard lifecycle_lock(lifecycle_mutex_);
  if (running_.load()) {
    error = "pipeline is already running";
    return false;
  }
  if (!event_sink_) {
    error = "event sink is not configured";
    return false;
  }

  if (!event_sink_->open(error)) {
    return false;
  }
  if (alert_sink_ && !alert_sink_->open(error)) {
    return false;
  }

  {
    std::lock_guard queue_lock(queue_mutex_);
    queue_.clear();
    outstanding_ = 0;
    stop_requested_ = false;
    drain_on_stop_ = true;
  }
  sequence_tracker_.clear();
  next_output_sequence_ = 1;
  last_error_.clear();
  running_.store(true);
  worker_ = std::thread(&EventPipeline::run, this);
  error.clear();
  return true;
}

bool EventPipeline::submit(Event event) {
  submitted_.fetch_add(1, std::memory_order_relaxed);
  if (!running_.load(std::memory_order_acquire)) {
    shutdown_dropped_.fetch_add(1, std::memory_order_relaxed);
    return false;
  }

  {
    std::lock_guard lock(queue_mutex_);
    if (stop_requested_ || queue_.size() >= options_.queue_capacity) {
      if (stop_requested_) {
        shutdown_dropped_.fetch_add(1, std::memory_order_relaxed);
      } else {
        queue_dropped_.fetch_add(1, std::memory_order_relaxed);
      }
      return false;
    }
    queue_.push_back(std::move(event));
    ++outstanding_;
  }
  accepted_.fetch_add(1, std::memory_order_relaxed);
  queue_cv_.notify_one();
  return true;
}

void EventPipeline::stop(bool drain) {
  std::lock_guard lifecycle_lock(lifecycle_mutex_);
  if (!worker_.joinable()) {
    running_.store(false);
    return;
  }

  {
    std::lock_guard lock(queue_mutex_);
    stop_requested_ = true;
    drain_on_stop_ = drain;
    if (!drain) {
      const std::size_t dropped = queue_.size();
      queue_.clear();
      outstanding_ = outstanding_ > dropped ? outstanding_ - dropped : 0;
      shutdown_dropped_.fetch_add(dropped, std::memory_order_relaxed);
    }
  }
  queue_cv_.notify_all();
  idle_cv_.notify_all();

  worker_.join();
  running_.store(false);

  if (event_sink_) {
    std::string ignored;
    (void)event_sink_->flush(ignored);
    event_sink_->close();
  }
  if (alert_sink_ && alert_sink_ != event_sink_) {
    std::string ignored;
    (void)alert_sink_->flush(ignored);
    alert_sink_->close();
  }
}

bool EventPipeline::flush(std::string& error) {
  {
    std::unique_lock lock(queue_mutex_);
    idle_cv_.wait(lock, [this] { return outstanding_ == 0 || !running_.load(); });
  }

  bool ok = true;
  error.clear();
  if (event_sink_) {
    std::string sink_error;
    if (!event_sink_->flush(sink_error)) {
      ok = false;
      error = sink_error;
      record_error(sink_error);
    }
  }
  if (alert_sink_) {
    std::string sink_error;
    if (!alert_sink_->flush(sink_error)) {
      ok = false;
      if (error.empty()) {
        error = sink_error;
      }
      record_error(sink_error);
    }
  }
  return ok;
}

PipelineStats EventPipeline::stats() const {
  PipelineStats snapshot;
  snapshot.submitted = submitted_.load(std::memory_order_relaxed);
  snapshot.accepted = accepted_.load(std::memory_order_relaxed);
  snapshot.queue_dropped = queue_dropped_.load(std::memory_order_relaxed);
  snapshot.shutdown_dropped = shutdown_dropped_.load(std::memory_order_relaxed);
  snapshot.emitted_events = emitted_events_.load(std::memory_order_relaxed);
  snapshot.emitted_alerts = emitted_alerts_.load(std::memory_order_relaxed);
  snapshot.detected_gaps = detected_gaps_.load(std::memory_order_relaxed);
  snapshot.sequence_regressions = sequence_regressions_.load(std::memory_order_relaxed);
  snapshot.write_errors = write_errors_.load(std::memory_order_relaxed);
  snapshot.queue_capacity = options_.queue_capacity;
  snapshot.running = running_.load(std::memory_order_relaxed);

  {
    std::lock_guard lock(queue_mutex_);
    snapshot.queue_depth = queue_.size();
  }
  {
    std::lock_guard lock(error_mutex_);
    snapshot.last_error = last_error_;
  }
  return snapshot;
}

bool EventPipeline::is_running() const noexcept { return running_.load(std::memory_order_acquire); }

void EventPipeline::run() {
  std::vector<Event> batch;
  batch.reserve(options_.batch_size);

  while (true) {
    batch.clear();
    {
      std::unique_lock lock(queue_mutex_);
      queue_cv_.wait(lock, [this] { return stop_requested_ || !queue_.empty(); });
      if (queue_.empty() && stop_requested_) {
        break;
      }
      const std::size_t count = std::min(options_.batch_size, queue_.size());
      for (std::size_t i = 0; i < count; ++i) {
        batch.push_back(std::move(queue_.front()));
        queue_.pop_front();
      }
    }

    for (Event& event : batch) {
      process_event(event);
    }

    {
      std::lock_guard lock(queue_mutex_);
      outstanding_ = outstanding_ > batch.size() ? outstanding_ - batch.size() : 0;
      if (outstanding_ == 0) {
        idle_cv_.notify_all();
      }
    }

    if (options_.flush_each_batch) {
      std::string ignored;
      (void)event_sink_->flush(ignored);
      if (alert_sink_) {
        (void)alert_sink_->flush(ignored);
      }
    }
  }

  {
    std::lock_guard lock(queue_mutex_);
    outstanding_ = 0;
    idle_cv_.notify_all();
  }
  running_.store(false, std::memory_order_release);
}

void EventPipeline::process_event(Event& event) {
  if (event.time.realtime_ns == 0 || event.time.monotonic_ns == 0) {
    const Timestamps now = capture_timestamps();
    if (event.time.realtime_ns == 0) {
      event.time.realtime_ns = now.realtime_ns;
    }
    if (event.time.monotonic_ns == 0) {
      event.time.monotonic_ns = now.monotonic_ns;
    }
  }

  if (options_.assign_event_ids && event.event_id.empty()) {
    event.event_id = generate_ulid();
  }

  if (event.type == EventType::TelemetryGap) {
    if (options_.assign_global_sequence) {
      event.sequence = next_output_sequence_++;
    }
    const std::string line = event_to_json_line(event, host_);
    if (write_json_line(event_sink_, line)) {
      emitted_events_.fetch_add(1, std::memory_order_relaxed);
    }
    return;
  }

  // AUTH events recorded by the daemon are audit records of attempted
  // operations, not confirmed executions. They may be a sparse subset of the
  // native AUTH stream, so they must not drive gap tracking, lineage mutation,
  // or detection rules.
  const bool is_authorization_record = event.source.phase == EventPhase::Authorization;

  if (!is_authorization_record && options_.detect_sequence_gaps &&
      event.source.source_sequence != 0) {
    const SequenceTracker::Observation observation =
        sequence_tracker_.observe(sequence_stream_key(event), event.source.source_sequence);
    if (observation.has_gap) {
      emit_gap(event, observation);
    }
    if (observation.regressed) {
      sequence_regressions_.fetch_add(1, std::memory_order_relaxed);
    }
  }

  if (!is_authorization_record) {
    lineage_->update_from_event(event);
    event.parent_hint.reset();
    if (options_.inject_lineage && event.lineage.empty()) {
      event.lineage = lineage_->ancestors(event.process.process_key(), 16);
    }
    if (options_.resolve_agent_context && agents_ &&
        (!event.agent.has_value() || event.agent->empty())) {
      if (auto context = agents_->resolve(event.process.process_key()); context.has_value()) {
        event.agent = std::move(context);
      }
    }
  }

  if (options_.assign_global_sequence) {
    event.sequence = next_output_sequence_++;
  }

  std::vector<AlertMatch> matches;
  if (!is_authorization_record && policy_) {
    matches = policy_->evaluate_detection(event, *lineage_);
  }

  const std::string event_line = event_to_json_line(event, host_);
  if (write_json_line(event_sink_, event_line)) {
    emitted_events_.fetch_add(1, std::memory_order_relaxed);
  }

  for (const AlertMatch& match : matches) {
    const Alert alert = make_alert(event, match);
    if (alert_sink_) {
      const std::string alert_line = alert_to_json_line(alert, host_);
      if (write_json_line(alert_sink_, alert_line)) {
        emitted_alerts_.fetch_add(1, std::memory_order_relaxed);
      }
    }
    if (options_.on_alert) {
      options_.on_alert(alert);
    }
  }
}

void EventPipeline::emit_gap(const Event& triggering_event,
                             const SequenceTracker::Observation& observation) {
  Event gap;
  if (options_.assign_event_ids) {
    gap.event_id = generate_ulid();
  }
  gap.type = EventType::TelemetryGap;
  gap.time = triggering_event.time;
  gap.source = triggering_event.source;
  gap.source.native_event = "telemetry.gap";
  gap.source.source_sequence = observation.received_source_sequence;
  gap.gap.expected_source_sequence = observation.expected_source_sequence;
  gap.gap.received_source_sequence = observation.received_source_sequence;
  gap.gap.missing = observation.missing;
  gap.attributes["triggering_event_type"] = std::string(event_type_name(triggering_event.type));
  if (options_.assign_global_sequence) {
    gap.sequence = next_output_sequence_++;
  } else {
    gap.sequence = triggering_event.sequence;
  }

  detected_gaps_.fetch_add(1, std::memory_order_relaxed);
  const std::string line = event_to_json_line(gap, host_);
  if (write_json_line(event_sink_, line)) {
    emitted_events_.fetch_add(1, std::memory_order_relaxed);
  }
}

bool EventPipeline::write_json_line(const std::shared_ptr<LineSink>& sink, std::string_view line) {
  if (!sink) {
    return false;
  }
  std::string error;
  if (!sink->write_line(line, error)) {
    write_errors_.fetch_add(1, std::memory_order_relaxed);
    record_error(error);
    return false;
  }
  return true;
}

void EventPipeline::record_error(const std::string& message) {
  {
    std::lock_guard lock(error_mutex_);
    last_error_ = message;
  }
  if (options_.on_error) {
    options_.on_error(message);
  }
}

}  // namespace agentlens
