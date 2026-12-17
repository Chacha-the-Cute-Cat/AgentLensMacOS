#pragma once

#include <string>

namespace agentlens {

struct HostInfo {
  std::string hostname;
  std::string boot_id;
  std::string os_name;
  std::string os_version;
  std::string os_build;
  std::string kernel;
  std::string architecture;
};

struct PlatformCapabilities {
  bool endpoint_security = false;
  bool network_extension_scaffold = false;
};

[[nodiscard]] HostInfo detect_host_info();
[[nodiscard]] PlatformCapabilities compiled_capabilities() noexcept;

}  // namespace agentlens
