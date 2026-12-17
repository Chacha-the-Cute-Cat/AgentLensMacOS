#pragma once

#include "agentlens/event/event.hpp"
#include "agentlens/process/lineage.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace agentlens {

struct AlertMatch {
  std::string rule_id;
  std::string rule_name;
  std::string description;
  std::string severity;
  uint32_t rule_version = 1;
  std::vector<std::string> tags;
  std::vector<std::string> related_event_ids;
};

enum class AuthorizationDecision { Allow, Deny };

struct AuthorizationVerdict {
  AuthorizationDecision decision = AuthorizationDecision::Allow;
  bool matched = false;
  std::string rule_id;
  std::string reason;
};

class PolicyEngine {
 public:
  PolicyEngine();
  ~PolicyEngine();
  PolicyEngine(PolicyEngine&&) noexcept;
  PolicyEngine& operator=(PolicyEngine&&) noexcept;
  PolicyEngine(const PolicyEngine&) = delete;
  PolicyEngine& operator=(const PolicyEngine&) = delete;

  [[nodiscard]] static std::optional<PolicyEngine> load_default(std::string& error);
  [[nodiscard]] static std::optional<PolicyEngine> load_from_file(
      const std::filesystem::path& path, std::string& error);
  [[nodiscard]] static std::optional<PolicyEngine> load_from_json(std::string_view document,
                                                                  std::string& error);

  // Side-effect-free, in-memory authorization lookup intended for AUTH callbacks.
  // Only single-event deny/allow rules are evaluated. Deny rules take precedence.
  [[nodiscard]] AuthorizationVerdict evaluate_authorization(const Event& event) const;

  // Stateful detection evaluation. Intended to be called by a single pipeline worker.
  [[nodiscard]] std::vector<AlertMatch> evaluate_detection(const Event& event,
                                                           const ProcessLineage& lineage);

  [[nodiscard]] std::size_t rule_count() const noexcept;
  [[nodiscard]] std::size_t enabled_rule_count() const noexcept;
  [[nodiscard]] std::vector<std::string> rule_ids() const;
  [[nodiscard]] bool has_authorization_rules() const noexcept;

 private:
  struct Impl;
  explicit PolicyEngine(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

}  // namespace agentlens
