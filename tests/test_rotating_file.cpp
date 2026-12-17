#include "test_framework.hpp"

#include "agentlens/pipeline/rotating_file.hpp"
#include "agentlens/util/json.hpp"
#include "agentlens/util/ulid.hpp"

#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

class TempDirectory {
 public:
  TempDirectory() {
    path_ = std::filesystem::temp_directory_path() /
            ("agentlens-test-" + agentlens::generate_ulid());
    std::filesystem::create_directories(path_);
  }

  ~TempDirectory() {
    std::error_code error;
    std::filesystem::remove_all(path_, error);
  }

  TempDirectory(const TempDirectory&) = delete;
  TempDirectory& operator=(const TempDirectory&) = delete;

  const std::filesystem::path& path() const { return path_; }

 private:
  std::filesystem::path path_;
};

std::vector<std::string> read_lines(const std::filesystem::path& path) {
  std::ifstream input(path);
  std::vector<std::string> lines;
  std::string line;
  while (std::getline(input, line)) {
    lines.push_back(line);
  }
  return lines;
}

}  // namespace

AL_TEST(rotating_file_rotates_and_keeps_complete_json_lines) {
  TempDirectory temp;
  const std::filesystem::path path = temp.path() / "events.jsonl";

  agentlens::RotatingFileSink sink(path, agentlens::RotationPolicy{80, 2});
  std::string error;
  EXPECT_TRUE(sink.open(error));

  for (int i = 0; i < 8; ++i) {
    agentlens::json::Value line = agentlens::json::Value::object();
    line["n"] = i;
    line["padding"] = "0123456789abcdef";
    EXPECT_TRUE(sink.write_line(agentlens::json::stringify(line), error));
  }
  EXPECT_TRUE(sink.flush(error));
  sink.close();

  EXPECT_TRUE(std::filesystem::exists(path));
  EXPECT_TRUE(std::filesystem::exists(temp.path() / "events.jsonl.1"));
  EXPECT_TRUE(std::filesystem::exists(temp.path() / "events.jsonl.2"));
  EXPECT_FALSE(std::filesystem::exists(temp.path() / "events.jsonl.3"));
  EXPECT_TRUE(sink.rotation_count() >= 3);
  EXPECT_TRUE(sink.current_size() <= 80);

  int total_lines = 0;
  for (const std::filesystem::path& file :
       {path, temp.path() / "events.jsonl.1", temp.path() / "events.jsonl.2"}) {
    const auto lines = read_lines(file);
    EXPECT_FALSE(lines.empty());
    for (const std::string& line : lines) {
      EXPECT_NO_THROW((void)agentlens::json::parse(line));
      ++total_lines;
    }
  }
  EXPECT_EQ(total_lines, 6);  // Last 6 lines survive with keep_files=2.

#if !defined(_WIN32)
  const auto permissions = std::filesystem::status(path).permissions();
  EXPECT_TRUE((permissions & std::filesystem::perms::owner_read) != std::filesystem::perms::none);
  EXPECT_TRUE((permissions & std::filesystem::perms::owner_write) != std::filesystem::perms::none);
  EXPECT_TRUE((permissions & std::filesystem::perms::group_read) == std::filesystem::perms::none);
  EXPECT_TRUE((permissions & std::filesystem::perms::others_read) == std::filesystem::perms::none);
#endif
}

AL_TEST(rotating_file_reopens_in_append_mode) {
  TempDirectory temp;
  const std::filesystem::path path = temp.path() / "events.jsonl";
  std::string error;

  {
    agentlens::RotatingFileSink sink(path, agentlens::RotationPolicy{1024, 2});
    EXPECT_TRUE(sink.write_line("{\"first\":true}", error));
    sink.close();
  }
  {
    agentlens::RotatingFileSink sink(path, agentlens::RotationPolicy{1024, 2});
    EXPECT_TRUE(sink.open(error));
    EXPECT_TRUE(sink.write_line("{\"second\":true}", error));
    sink.close();
  }

  const auto lines = read_lines(path);
  EXPECT_EQ(lines.size(), std::size_t{2});
  EXPECT_EQ(lines[0], std::string("{\"first\":true}"));
  EXPECT_EQ(lines[1], std::string("{\"second\":true}"));
}

AL_TEST(rotating_file_without_backups_replaces_active_file) {
  TempDirectory temp;
  const std::filesystem::path path = temp.path() / "events.jsonl";
  std::string error;

  agentlens::RotatingFileSink sink(path, agentlens::RotationPolicy{60, 0});
  for (int i = 0; i < 5; ++i) {
    EXPECT_TRUE(sink.write_line("{\"value\":\"0123456789abcdef0123456789\"}", error));
  }
  sink.close();

  EXPECT_TRUE(std::filesystem::exists(path));
  EXPECT_FALSE(std::filesystem::exists(temp.path() / "events.jsonl.1"));
  EXPECT_TRUE(sink.rotation_count() >= 1);
  const auto lines = read_lines(path);
  EXPECT_FALSE(lines.empty());
  for (const std::string& line : lines) {
    EXPECT_NO_THROW((void)agentlens::json::parse(line));
  }
}

AL_TEST(rotating_file_reports_open_errors) {
  TempDirectory temp;
  const std::filesystem::path directory_as_file = temp.path() / "directory";
  std::filesystem::create_directories(directory_as_file);

  agentlens::RotatingFileSink sink(directory_as_file);
  std::string error;
  EXPECT_FALSE(sink.open(error));
  EXPECT_FALSE(error.empty());
  EXPECT_FALSE(sink.write_line("{}", error));
  EXPECT_FALSE(error.empty());
}
