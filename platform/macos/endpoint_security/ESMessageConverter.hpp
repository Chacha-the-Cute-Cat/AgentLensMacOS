#pragma once

#include "agentlens/event/event.hpp"

#include <cstdint>
#include <string>

namespace agentlens::macos {

[[nodiscard]] ProcessRecord es_process_record(const void* process);
[[nodiscard]] Event es_process_event(const void* message, EventPhase phase,
                                     const std::string& client_name);
[[nodiscard]] Event es_file_event(const void* message, EventPhase phase,
                                  const std::string& client_name);

}  // namespace agentlens::macos
