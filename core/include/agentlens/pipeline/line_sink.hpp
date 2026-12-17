#pragma once

#include <mutex>
#include <ostream>
#include <string>
#include <string_view>

namespace agentlens {

class LineSink {
 public:
  virtual ~LineSink() = default;

  virtual bool open(std::string& error) {
    error.clear();
    return true;
  }
  virtual bool write_line(std::string_view line, std::string& error) = 0;
  virtual bool flush(std::string& error) = 0;
  virtual void close() {}
};

class StreamLineSink final : public LineSink {
 public:
  explicit StreamLineSink(std::ostream& stream);

  bool write_line(std::string_view line, std::string& error) override;
  bool flush(std::string& error) override;

 private:
  std::ostream& stream_;
  std::mutex mutex_;
};

}  // namespace agentlens
