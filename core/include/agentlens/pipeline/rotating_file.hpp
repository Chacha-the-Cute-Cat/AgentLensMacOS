#pragma once

#include "agentlens/pipeline/line_sink.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <mutex>
#include <string>
#include <string_view>

namespace agentlens {

struct RotationPolicy {
  uint64_t max_bytes = 64ULL * 1024ULL * 1024ULL;
  std::size_t keep_files = 10;
};

class RotatingFileSink final : public LineSink {
 public:
  explicit RotatingFileSink(std::filesystem::path path, RotationPolicy policy = {});
  ~RotatingFileSink() override;

  bool open(std::string& error) override;
  bool write_line(std::string_view line, std::string& error) override;
  bool flush(std::string& error) override;
  void close() override;

  [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }
  [[nodiscard]] uint64_t current_size() const;
  [[nodiscard]] uint64_t rotation_count() const;

 private:
  bool open_locked(std::string& error);
  bool rotate_locked(std::string& error);

  std::filesystem::path path_;
  RotationPolicy policy_;
  mutable std::mutex mutex_;
  std::FILE* file_ = nullptr;
  uint64_t current_size_ = 0;
  uint64_t rotation_count_ = 0;
};

}  // namespace agentlens
