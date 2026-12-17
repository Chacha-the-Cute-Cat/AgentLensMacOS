#pragma once

#include "agentlens/agent/session_tracker.hpp"
#include "agentlens/pipeline/event_pipeline.hpp"
#include "agentlens/process/lineage.hpp"

#include <memory>
#include <string>

namespace agentlens::cli {

bool submit_demo_scenario(const std::shared_ptr<EventPipeline>& pipeline,
                          const std::shared_ptr<AgentSessionTracker>& agents,
                          std::string& error);

}  // namespace agentlens::cli
