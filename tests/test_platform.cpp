#include "test_framework.hpp"

#include "agentlens/platform/platform.hpp"

#include <string>

#ifndef AGENTLENS_HAVE_ENDPOINT_SECURITY
#define AGENTLENS_HAVE_ENDPOINT_SECURITY 0
#endif

#ifndef AGENTLENS_HAVE_NETWORK_EXTENSION
#define AGENTLENS_HAVE_NETWORK_EXTENSION 0
#endif

AL_TEST(platform_detects_host_metadata) {
  const agentlens::HostInfo host = agentlens::detect_host_info();
  EXPECT_FALSE(host.hostname.empty());
  EXPECT_FALSE(host.boot_id.empty());
  EXPECT_FALSE(host.os_name.empty());
  EXPECT_FALSE(host.kernel.empty());
  EXPECT_FALSE(host.architecture.empty());

#if defined(__linux__)
  EXPECT_FALSE(host.os_version.empty());
#endif
}

AL_TEST(platform_capabilities_follow_build_configuration) {
  const agentlens::PlatformCapabilities capabilities = agentlens::compiled_capabilities();
  EXPECT_EQ(capabilities.endpoint_security, AGENTLENS_HAVE_ENDPOINT_SECURITY != 0);
  EXPECT_EQ(capabilities.network_extension_scaffold, AGENTLENS_HAVE_NETWORK_EXTENSION != 0);
}
