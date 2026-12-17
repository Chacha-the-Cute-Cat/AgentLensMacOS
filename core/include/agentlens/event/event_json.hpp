#pragma once

#include "agentlens/event/alert.hpp"
#include "agentlens/event/event.hpp"
#include "agentlens/platform/platform.hpp"
#include "agentlens/util/json.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace agentlens {

[[nodiscard]] std::string format_audit_token(const ProcessRecord& process);
[[nodiscard]] bool parse_audit_token(std::string_view value,
                                     std::array<uint32_t, 8>& audit_token) noexcept;

[[nodiscard]] json::Value host_to_json(const HostInfo& host);
[[nodiscard]] json::Value time_to_json(const Timestamps& time);
[[nodiscard]] json::Value process_to_json(const ProcessRecord& process, bool compact = false);
[[nodiscard]] json::Value event_to_json(const Event& event, const HostInfo& host);
[[nodiscard]] std::string event_to_json_line(const Event& event, const HostInfo& host);
[[nodiscard]] json::Value alert_to_json(const Alert& alert, const HostInfo& host);
[[nodiscard]] std::string alert_to_json_line(const Alert& alert, const HostInfo& host);

[[nodiscard]] std::optional<Event> event_from_json(const json::Value& value, std::string& error);
[[nodiscard]] std::optional<Event> event_from_json_line(std::string_view line, std::string& error);

}  // namespace agentlens
