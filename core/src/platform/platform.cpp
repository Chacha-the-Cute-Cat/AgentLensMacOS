#include "agentlens/platform/platform.hpp"

#include "agentlens/util/strings.hpp"

#include <cstdlib>
#include <fstream>
#include <string>

#if !defined(_WIN32)
#include <sys/utsname.h>
#include <unistd.h>
#endif

#if defined(__APPLE__)
#include <sys/sysctl.h>
#endif

#ifndef AGENTLENS_HAVE_ENDPOINT_SECURITY
#define AGENTLENS_HAVE_ENDPOINT_SECURITY 0
#endif

#ifndef AGENTLENS_HAVE_NETWORK_EXTENSION
#define AGENTLENS_HAVE_NETWORK_EXTENSION 0
#endif

namespace agentlens {
namespace {

#if defined(__linux__)
std::string read_file_trimmed(const char* path) {
  std::ifstream input(path);
  if (!input) {
    return {};
  }
  std::string line;
  std::getline(input, line);
  return trim_ascii(line);
}

std::string unquote_os_release_value(std::string value) {
  value = trim_ascii(value);
  if (value.size() >= 2 &&
      ((value.front() == '"' && value.back() == '"') ||
       (value.front() == '\'' && value.back() == '\''))) {
    return value.substr(1, value.size() - 2);
  }
  return value;
}

struct OsReleaseInfo {
  std::string pretty_name;
  std::string version_id;
};

OsReleaseInfo read_os_release() {
  OsReleaseInfo info;
  std::ifstream input("/etc/os-release");
  std::string line;
  while (std::getline(input, line)) {
    if (starts_with(line, "PRETTY_NAME=")) {
      info.pretty_name = unquote_os_release_value(line.substr(12));
    } else if (starts_with(line, "VERSION_ID=")) {
      info.version_id = unquote_os_release_value(line.substr(11));
    }
  }
  return info;
}
#endif

#if defined(__APPLE__)
std::string sysctl_string(const char* name) {
  std::size_t size = 0;
  if (sysctlbyname(name, nullptr, &size, nullptr, 0) != 0 || size == 0) {
    return {};
  }
  std::string value(size, '\0');
  if (sysctlbyname(name, value.data(), &size, nullptr, 0) != 0) {
    return {};
  }
  while (!value.empty() && value.back() == '\0') {
    value.pop_back();
  }
  return value;
}
#endif

#if defined(_WIN32)
std::string environment_value(const char* name) {
  const char* value = std::getenv(name);
  return value == nullptr ? std::string{} : std::string(value);
}

std::string normalize_windows_architecture(std::string value) {
  if (value == "AMD64") {
    return "x86_64";
  }
  if (value == "ARM64") {
    return "arm64";
  }
  if (value == "x86") {
    return "x86";
  }
  return value;
}
#endif

}  // namespace

HostInfo detect_host_info() {
  HostInfo host;

#if defined(_WIN32)
  host.hostname = environment_value("COMPUTERNAME");
  host.os_name = "Windows";
  host.os_version = environment_value("OS");
  host.kernel = "Windows";
  host.architecture = normalize_windows_architecture(environment_value("PROCESSOR_ARCHITECTURE"));
  host.boot_id = "unknown";
#else
  struct utsname system_info {};
  if (uname(&system_info) == 0) {
    host.hostname = system_info.nodename;
    host.kernel = system_info.release;
    host.architecture = system_info.machine;
  }

  if (host.hostname.empty()) {
    char hostname[256] = {};
    if (gethostname(hostname, sizeof(hostname) - 1) == 0) {
      host.hostname = hostname;
    }
  }

#if defined(__APPLE__)
  const std::string sysctl_hostname = sysctl_string("kern.hostname");
  if (!sysctl_hostname.empty()) {
    host.hostname = sysctl_hostname;
  }
  host.boot_id = sysctl_string("kern.bootsessionuuid");
  host.os_name = "macOS";
  host.os_version = sysctl_string("kern.osproductversion");
  host.os_build = sysctl_string("kern.osversion");
  const std::string release = sysctl_string("kern.osrelease");
  if (!release.empty()) {
    host.kernel = "Darwin " + release;
  }
  const std::string machine = sysctl_string("hw.machine");
  if (!machine.empty()) {
    host.architecture = machine;
  }
#elif defined(__linux__)
  const std::string hostname = read_file_trimmed("/proc/sys/kernel/hostname");
  if (!hostname.empty()) {
    host.hostname = hostname;
  }
  host.boot_id = read_file_trimmed("/proc/sys/kernel/random/boot_id");
  const std::string release = read_file_trimmed("/proc/sys/kernel/osrelease");
  if (!release.empty()) {
    host.kernel = release;
  }
  const OsReleaseInfo os_release = read_os_release();
  host.os_name = os_release.pretty_name.empty() ? "Linux" : os_release.pretty_name;
  host.os_version = os_release.version_id;
#else
  host.os_name = "Unix";
  host.boot_id = "unknown";
#endif
#endif

  if (host.hostname.empty()) {
    host.hostname = "unknown";
  }
  if (host.boot_id.empty()) {
    host.boot_id = "unknown";
  }
  if (host.kernel.empty()) {
    host.kernel = "unknown";
  }
  if (host.architecture.empty()) {
    host.architecture = "unknown";
  }
  return host;
}

PlatformCapabilities compiled_capabilities() noexcept {
  PlatformCapabilities capabilities;
  capabilities.endpoint_security = AGENTLENS_HAVE_ENDPOINT_SECURITY != 0;
  capabilities.network_extension_scaffold = AGENTLENS_HAVE_NETWORK_EXTENSION != 0;
  return capabilities;
}

}  // namespace agentlens
