#include <sys/select.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <map>
#include <optional>
#include <regex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

constexpr const char *VERSION = "0.1.0";
constexpr const char *PASS = "PASS";
constexpr const char *FAIL = "FAIL";
constexpr const char *UNKNOWN = "UNKNOWN";

constexpr uint8_t BPF_ALU64_MOV_K = 0xB7;
constexpr uint8_t BPF_EXIT = 0x95;
constexpr uint8_t BPF_LDDW = 0x18;
constexpr size_t BPF_MAP_DEF_RECORD_SIZE = 20;

constexpr uint32_t BPF_MAP_TYPE_HASH = 1;
constexpr uint32_t BPF_MAP_TYPE_ARRAY = 2;
constexpr uint32_t BPF_MAP_TYPE_PROG_ARRAY = 3;
constexpr uint32_t BPF_MAP_TYPE_PERF_EVENT_ARRAY = 4;
constexpr uint32_t BPF_MAP_TYPE_PERCPU_HASH = 5;
constexpr uint32_t BPF_MAP_TYPE_PERCPU_ARRAY = 6;
constexpr uint32_t BPF_MAP_TYPE_STACK_TRACE = 7;
constexpr uint32_t BPF_MAP_TYPE_CGROUP_ARRAY = 8;
constexpr uint32_t BPF_MAP_TYPE_LRU_HASH = 9;
constexpr uint32_t BPF_MAP_TYPE_LRU_PERCPU_HASH = 10;
constexpr uint32_t BPF_MAP_TYPE_RINGBUF = 27;

constexpr uint16_t BTF_MAGIC = 0xEB9F;
constexpr uint32_t BTF_KIND_INT = 1;
constexpr uint32_t BTF_KIND_PTR = 2;
constexpr uint32_t BTF_KIND_ARRAY = 3;
constexpr uint32_t BTF_KIND_STRUCT = 4;
constexpr uint32_t BTF_KIND_UNION = 5;
constexpr uint32_t BTF_KIND_ENUM = 6;
constexpr uint32_t BTF_KIND_FWD = 7;
constexpr uint32_t BTF_KIND_TYPEDEF = 8;
constexpr uint32_t BTF_KIND_VOLATILE = 9;
constexpr uint32_t BTF_KIND_CONST = 10;
constexpr uint32_t BTF_KIND_RESTRICT = 11;
constexpr uint32_t BTF_KIND_FUNC = 12;
constexpr uint32_t BTF_KIND_FUNC_PROTO = 13;
constexpr uint32_t BTF_KIND_VAR = 14;
constexpr uint32_t BTF_KIND_DATASEC = 15;
constexpr uint32_t BTF_KIND_FLOAT = 16;
constexpr uint32_t BTF_KIND_DECL_TAG = 17;
constexpr uint32_t BTF_KIND_TYPE_TAG = 18;
constexpr uint32_t BTF_KIND_ENUM64 = 19;

constexpr int SMT_DEFAULT_PACKET_SIZE = 64;

struct StageResult {
  std::string name;
  std::string result;
  std::string reason;
  std::vector<std::string> command;
  std::optional<int> exit_code;
  std::string stdout_data;
  std::string stderr_data;
};

struct MapRelocation {
  size_t offset = 0;
  std::string symbol;
};

struct SMTMapSpec {
  uint32_t map_type = 0;
  uint32_t key_size = 0;
  uint32_t value_size = 0;
  uint32_t max_entries = 0;
  uint32_t map_flags = 0;
  std::string name;

  std::string to_smt_line(size_t index) const {
    std::ostringstream out;
    out << "map" << index << " { type = " << map_type
        << ", key_size = " << key_size << ", value_size = " << value_size
        << ", max_entries = " << max_entries << ", fd = " << index << " }\n";
    return out.str();
  }
};

bool operator==(const SMTMapSpec &lhs, const SMTMapSpec &rhs) {
  return lhs.map_type == rhs.map_type && lhs.key_size == rhs.key_size &&
         lhs.value_size == rhs.value_size &&
         lhs.max_entries == rhs.max_entries && lhs.map_flags == rhs.map_flags;
}

struct BTFType {
  std::string name;
  uint32_t kind = 0;
  uint32_t type_id = 0;
  uint32_t size = 0;
  std::vector<std::array<uint32_t, 3>> members;
  std::vector<std::string> member_names;
  std::optional<std::array<uint32_t, 3>> array;
  std::vector<std::array<uint32_t, 3>> datasec;
};

class UnsupportedMapTypeError : public std::runtime_error {
 public:
  explicit UnsupportedMapTypeError(const std::string &message)
      : std::runtime_error(message) {}
};

class TempDir {
 public:
  TempDir() {
    std::string pattern = fs::temp_directory_path().string() + "/ebpf-tv-XXXXXX";
    std::vector<char> data(pattern.begin(), pattern.end());
    data.push_back('\0');
    char *created = mkdtemp(data.data());
    if (created == nullptr) {
      throw std::runtime_error(std::string("mkdtemp failed: ") + strerror(errno));
    }
    path_ = created;
  }

  ~TempDir() {
    std::error_code ec;
    fs::remove_all(path_, ec);
  }

  const fs::path &path() const { return path_; }

 private:
  fs::path path_;
};

std::string json_escape(const std::string &value) {
  std::ostringstream out;
  for (unsigned char ch : value) {
    switch (ch) {
      case '"':
        out << "\\\"";
        break;
      case '\\':
        out << "\\\\";
        break;
      case '\b':
        out << "\\b";
        break;
      case '\f':
        out << "\\f";
        break;
      case '\n':
        out << "\\n";
        break;
      case '\r':
        out << "\\r";
        break;
      case '\t':
        out << "\\t";
        break;
      default:
        if (ch < 0x20) {
          char buffer[7];
          snprintf(buffer, sizeof(buffer), "\\u%04x", ch);
          out << buffer;
        } else {
          out << ch;
        }
    }
  }
  return out.str();
}

std::string json_string(const std::string &value) {
  return "\"" + json_escape(value) + "\"";
}

std::string json_string_array(const std::vector<std::string> &items) {
  std::ostringstream out;
  out << "[";
  for (size_t index = 0; index < items.size(); ++index) {
    if (index) {
      out << ", ";
    }
    out << json_string(items[index]);
  }
  out << "]";
  return out.str();
}

std::string stage_to_json(const StageResult &stage, int indent) {
  std::string pad(indent, ' ');
  std::string child(indent + 2, ' ');
  std::ostringstream out;
  out << pad << "{\n";
  out << child << "\"command\": " << json_string_array(stage.command) << ",\n";
  out << child << "\"exit_code\": ";
  if (stage.exit_code) {
    out << *stage.exit_code;
  } else {
    out << "null";
  }
  out << ",\n";
  out << child << "\"name\": " << json_string(stage.name) << ",\n";
  out << child << "\"reason\": " << json_string(stage.reason) << ",\n";
  out << child << "\"result\": " << json_string(stage.result) << ",\n";
  out << child << "\"stderr\": " << json_string(stage.stderr_data) << ",\n";
  out << child << "\"stdout\": " << json_string(stage.stdout_data) << "\n";
  out << pad << "}";
  return out.str();
}

std::string validation_to_json(const std::string &result,
                               const std::vector<StageResult> &stages) {
  std::ostringstream out;
  out << "{\n";
  out << "  \"result\": " << json_string(result) << ",\n";
  out << "  \"stages\": [\n";
  for (size_t index = 0; index < stages.size(); ++index) {
    if (index) {
      out << ",\n";
    }
    out << stage_to_json(stages[index], 4);
  }
  out << "\n  ]\n";
  out << "}\n";
  return out.str();
}

uint16_t read_u16(const std::vector<uint8_t> &data, size_t offset) {
  if (offset + 2 > data.size()) {
    throw std::runtime_error("truncated u16");
  }
  return static_cast<uint16_t>(data[offset]) |
         (static_cast<uint16_t>(data[offset + 1]) << 8);
}

uint32_t read_u32(const std::vector<uint8_t> &data, size_t offset) {
  if (offset + 4 > data.size()) {
    throw std::runtime_error("truncated u32");
  }
  return static_cast<uint32_t>(data[offset]) |
         (static_cast<uint32_t>(data[offset + 1]) << 8) |
         (static_cast<uint32_t>(data[offset + 2]) << 16) |
         (static_cast<uint32_t>(data[offset + 3]) << 24);
}

std::vector<uint8_t> read_binary(const fs::path &path) {
  std::ifstream file(path, std::ios::binary);
  if (!file) {
    throw std::runtime_error("failed to open " + path.string());
  }
  return std::vector<uint8_t>((std::istreambuf_iterator<char>(file)),
                              std::istreambuf_iterator<char>());
}

void write_binary(const fs::path &path, const std::vector<uint8_t> &data) {
  std::ofstream file(path, std::ios::binary | std::ios::trunc);
  if (!file) {
    throw std::runtime_error("failed to write " + path.string());
  }
  file.write(reinterpret_cast<const char *>(data.data()),
             static_cast<std::streamsize>(data.size()));
}

void write_text(const fs::path &path, const std::string &data) {
  std::ofstream file(path, std::ios::binary | std::ios::trunc);
  if (!file) {
    throw std::runtime_error("failed to write " + path.string());
  }
  file << data;
}

bool same_file_bytes(const fs::path &lhs, const fs::path &rhs) {
  std::ifstream left(lhs, std::ios::binary);
  std::ifstream right(rhs, std::ios::binary);
  if (!left || !right) {
    return false;
  }

  std::array<char, 8192> left_buffer{};
  std::array<char, 8192> right_buffer{};
  while (left && right) {
    left.read(left_buffer.data(), left_buffer.size());
    right.read(right_buffer.data(), right_buffer.size());
    if (left.gcount() != right.gcount()) {
      return false;
    }
    if (!std::equal(left_buffer.begin(), left_buffer.begin() + left.gcount(),
                    right_buffer.begin())) {
      return false;
    }
  }
  return left.eof() && right.eof();
}

std::vector<std::string> split_path(const std::string &path) {
  std::vector<std::string> result;
  std::stringstream stream(path);
  std::string item;
  while (std::getline(stream, item, ':')) {
    result.push_back(item.empty() ? "." : item);
  }
  return result;
}

bool is_executable(const fs::path &path) {
  std::error_code ec;
  if (!fs::exists(path, ec) || fs::is_directory(path, ec)) {
    return false;
  }
  return access(path.c_str(), X_OK) == 0;
}

std::optional<std::string> resolve_tool(const std::string &tool) {
  if (tool.find('/') != std::string::npos) {
    return is_executable(tool) ? std::optional<std::string>(tool) : std::nullopt;
  }
  const char *path_env = getenv("PATH");
  if (path_env == nullptr) {
    return std::nullopt;
  }
  for (const auto &entry : split_path(path_env)) {
    fs::path candidate = fs::path(entry) / tool;
    if (is_executable(candidate)) {
      return candidate.string();
    }
  }
  return std::nullopt;
}

std::optional<std::string> resolve_objcopy(const std::string &tool) {
  if (tool != "auto") {
    return resolve_tool(tool);
  }
  if (auto llvm = resolve_tool("llvm-objcopy")) {
    return llvm;
  }
  return resolve_tool("objcopy");
}

std::optional<std::string> resolve_readelf(const std::string &tool) {
  if (tool != "auto") {
    return resolve_tool(tool);
  }
  if (auto llvm = resolve_tool("llvm-readelf")) {
    return llvm;
  }
  return resolve_tool("readelf");
}

void set_nonblocking(int fd) {
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags >= 0) {
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  }
}

void drain_fd(int fd, std::string &target, bool &open) {
  std::array<char, 4096> buffer{};
  while (true) {
    ssize_t count = read(fd, buffer.data(), buffer.size());
    if (count > 0) {
      target.append(buffer.data(), static_cast<size_t>(count));
      continue;
    }
    if (count == 0) {
      close(fd);
      open = false;
      return;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
      return;
    }
    close(fd);
    open = false;
    return;
  }
}

StageResult run_command(const std::vector<std::string> &command, int timeout_seconds) {
  if (command.empty()) {
    return {"command", FAIL, "empty_command", command, std::nullopt, "", ""};
  }
  auto resolved = resolve_tool(command[0]);
  if (!resolved) {
    return {"command", UNKNOWN, "tool_not_found", command, std::nullopt, "", ""};
  }

  int stdout_pipe[2];
  int stderr_pipe[2];
  if (pipe(stdout_pipe) != 0 || pipe(stderr_pipe) != 0) {
    return {"command", UNKNOWN, "pipe_failed", command, std::nullopt, "",
            strerror(errno)};
  }

  pid_t pid = fork();
  if (pid < 0) {
    close(stdout_pipe[0]);
    close(stdout_pipe[1]);
    close(stderr_pipe[0]);
    close(stderr_pipe[1]);
    return {"command", UNKNOWN, "fork_failed", command, std::nullopt, "",
            strerror(errno)};
  }

  if (pid == 0) {
    dup2(stdout_pipe[1], STDOUT_FILENO);
    dup2(stderr_pipe[1], STDERR_FILENO);
    close(stdout_pipe[0]);
    close(stdout_pipe[1]);
    close(stderr_pipe[0]);
    close(stderr_pipe[1]);

    std::vector<std::string> argv_strings = command;
    argv_strings[0] = *resolved;
    std::vector<char *> argv;
    argv.reserve(argv_strings.size() + 1);
    for (auto &part : argv_strings) {
      argv.push_back(part.data());
    }
    argv.push_back(nullptr);
    execv(resolved->c_str(), argv.data());
    _exit(127);
  }

  close(stdout_pipe[1]);
  close(stderr_pipe[1]);
  set_nonblocking(stdout_pipe[0]);
  set_nonblocking(stderr_pipe[0]);

  std::string stdout_data;
  std::string stderr_data;
  bool stdout_open = true;
  bool stderr_open = true;
  bool child_done = false;
  bool timed_out = false;
  int status = 0;
  const int bounded_timeout = timeout_seconds <= 0 ? 1 : timeout_seconds;
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::seconds(bounded_timeout);

  while (stdout_open || stderr_open || !child_done) {
    if (!child_done) {
      pid_t waited = waitpid(pid, &status, WNOHANG);
      if (waited == pid) {
        child_done = true;
      }
    }

    if (!child_done && std::chrono::steady_clock::now() >= deadline) {
      kill(pid, SIGKILL);
      waitpid(pid, &status, 0);
      child_done = true;
      timed_out = true;
    }

    fd_set read_fds;
    FD_ZERO(&read_fds);
    int max_fd = -1;
    if (stdout_open) {
      FD_SET(stdout_pipe[0], &read_fds);
      max_fd = std::max(max_fd, stdout_pipe[0]);
    }
    if (stderr_open) {
      FD_SET(stderr_pipe[0], &read_fds);
      max_fd = std::max(max_fd, stderr_pipe[0]);
    }

    if (max_fd >= 0) {
      timeval tv{};
      tv.tv_sec = 0;
      tv.tv_usec = 100000;
      int ready = select(max_fd + 1, &read_fds, nullptr, nullptr, &tv);
      if (ready > 0) {
        if (stdout_open && FD_ISSET(stdout_pipe[0], &read_fds)) {
          drain_fd(stdout_pipe[0], stdout_data, stdout_open);
        }
        if (stderr_open && FD_ISSET(stderr_pipe[0], &read_fds)) {
          drain_fd(stderr_pipe[0], stderr_data, stderr_open);
        }
      }
    }

    if (child_done) {
      if (stdout_open) {
        drain_fd(stdout_pipe[0], stdout_data, stdout_open);
      }
      if (stderr_open) {
        drain_fd(stderr_pipe[0], stderr_data, stderr_open);
      }
    }
  }

  if (timed_out) {
    return {"command", UNKNOWN, "timeout", command, std::nullopt, stdout_data,
            stderr_data};
  }

  int exit_code = 127;
  if (WIFEXITED(status)) {
    exit_code = WEXITSTATUS(status);
  } else if (WIFSIGNALED(status)) {
    exit_code = 128 + WTERMSIG(status);
  }

  return {"command", exit_code == 0 ? PASS : FAIL, "", command, exit_code,
          stdout_data, stderr_data};
}

StageResult locate_tool_stage(const std::string &name,
                              const std::string &configured_tool,
                              const std::optional<std::string> &resolved_tool,
                              const std::string &found_reason,
                              const std::string &missing_reason) {
  if (resolved_tool) {
    return {name, PASS, found_reason, {configured_tool}, std::nullopt,
            *resolved_tool, ""};
  }
  return {name, UNKNOWN, missing_reason, {configured_tool}, std::nullopt, "", ""};
}

std::vector<std::string> shlex_split(const std::string &input) {
  std::vector<std::string> result;
  std::string current;
  bool in_single = false;
  bool in_double = false;
  bool escaped = false;
  bool active = false;

  for (char ch : input) {
    if (escaped) {
      current.push_back(ch);
      active = true;
      escaped = false;
      continue;
    }
    if (ch == '\\' && !in_single) {
      escaped = true;
      active = true;
      continue;
    }
    if (ch == '\'' && !in_double) {
      in_single = !in_single;
      active = true;
      continue;
    }
    if (ch == '"' && !in_single) {
      in_double = !in_double;
      active = true;
      continue;
    }
    if (std::isspace(static_cast<unsigned char>(ch)) && !in_single && !in_double) {
      if (active) {
        result.push_back(current);
        current.clear();
        active = false;
      }
      continue;
    }
    current.push_back(ch);
    active = true;
  }
  if (escaped || in_single || in_double) {
    throw std::runtime_error("No closing quotation");
  }
  if (active) {
    result.push_back(current);
  }
  return result;
}

void replace_all(std::string &value, const std::string &needle,
                 const std::string &replacement) {
  size_t pos = 0;
  while ((pos = value.find(needle, pos)) != std::string::npos) {
    value.replace(pos, needle.size(), replacement);
    pos += replacement.size();
  }
}

std::string combine(const std::vector<StageResult> &stages) {
  bool saw_unknown = false;
  for (const auto &stage : stages) {
    if (stage.result == FAIL) {
      return FAIL;
    }
    if (stage.result == UNKNOWN) {
      saw_unknown = true;
    }
  }
  return saw_unknown ? UNKNOWN : PASS;
}

void emit_validation_result(const std::string &result,
                            const std::vector<StageResult> &stages,
                            const std::string &output) {
  if (output == "json") {
    std::cout << validation_to_json(result, stages);
    return;
  }
  std::cout << result << "\n";
  for (const auto &stage : stages) {
    std::cout << stage.name << ": " << stage.result;
    if (!stage.reason.empty()) {
      std::cout << " (" << stage.reason << ")";
    }
    if (!stage.stdout_data.empty() &&
        stage.stdout_data.find('\n') == std::string::npos) {
      std::cout << ": " << stage.stdout_data;
    }
    std::cout << "\n";
  }
}

std::map<uint32_t, std::string> supported_smt_map_types() {
  return {
      {BPF_MAP_TYPE_HASH, "BPF_MAP_TYPE_HASH"},
      {BPF_MAP_TYPE_ARRAY, "BPF_MAP_TYPE_ARRAY"},
      {BPF_MAP_TYPE_PROG_ARRAY, "BPF_MAP_TYPE_PROG_ARRAY"},
      {BPF_MAP_TYPE_PERF_EVENT_ARRAY, "BPF_MAP_TYPE_PERF_EVENT_ARRAY"},
      {BPF_MAP_TYPE_PERCPU_HASH, "BPF_MAP_TYPE_PERCPU_HASH"},
      {BPF_MAP_TYPE_PERCPU_ARRAY, "BPF_MAP_TYPE_PERCPU_ARRAY"},
      {BPF_MAP_TYPE_STACK_TRACE, "BPF_MAP_TYPE_STACK_TRACE"},
      {BPF_MAP_TYPE_CGROUP_ARRAY, "BPF_MAP_TYPE_CGROUP_ARRAY"},
      {BPF_MAP_TYPE_LRU_HASH, "BPF_MAP_TYPE_LRU_HASH"},
      {BPF_MAP_TYPE_LRU_PERCPU_HASH, "BPF_MAP_TYPE_LRU_PERCPU_HASH"},
      {BPF_MAP_TYPE_RINGBUF, "BPF_MAP_TYPE_RINGBUF"},
  };
}

void validate_supported_map_type(uint32_t map_type, const std::string &location) {
  auto supported = supported_smt_map_types();
  if (supported.count(map_type)) {
    return;
  }
  std::ostringstream message;
  message << location << " has unsupported map type " << map_type
          << "; supported map types: ";
  bool first = true;
  for (const auto &[value, name] : supported) {
    if (!first) {
      message << ", ";
    }
    first = false;
    message << name << "(" << value << ")";
  }
  throw UnsupportedMapTypeError(message.str());
}

bool map_type_allows_zero_key_value(uint32_t map_type) {
  return map_type == BPF_MAP_TYPE_RINGBUF;
}

std::vector<SMTMapSpec> parse_legacy_map_section(
    const std::vector<uint8_t> &data) {
  if (data.empty()) {
    return {};
  }
  if (data.size() % BPF_MAP_DEF_RECORD_SIZE != 0) {
    std::ostringstream message;
    message << "legacy maps section size " << data.size()
            << " is not a multiple of " << BPF_MAP_DEF_RECORD_SIZE;
    throw std::runtime_error(message.str());
  }

  std::vector<SMTMapSpec> maps;
  for (size_t offset = 0; offset < data.size();
       offset += BPF_MAP_DEF_RECORD_SIZE) {
    SMTMapSpec spec;
    spec.map_type = read_u32(data, offset);
    spec.key_size = read_u32(data, offset + 4);
    spec.value_size = read_u32(data, offset + 8);
    spec.max_entries = read_u32(data, offset + 12);
    spec.map_flags = read_u32(data, offset + 16);
    if (spec.map_type == 0 || spec.max_entries == 0) {
      throw std::runtime_error("legacy map record at offset " +
                               std::to_string(offset) + " has zero fields");
    }
    validate_supported_map_type(spec.map_type,
                                "legacy map record at offset " +
                                    std::to_string(offset));
    if (!map_type_allows_zero_key_value(spec.map_type) &&
        (spec.key_size == 0 || spec.value_size == 0)) {
      throw std::runtime_error("legacy map record at offset " +
                               std::to_string(offset) + " has zero fields");
    }
    maps.push_back(spec);
  }
  return maps;
}

uint32_t btf_info_kind(uint32_t info) { return (info >> 24) & 0x1F; }

uint32_t btf_info_vlen(uint32_t info) { return info & 0xFFFF; }

std::vector<BTFType> parse_btf_types(const std::vector<uint8_t> &data) {
  if (data.size() < 24) {
    throw std::runtime_error("BTF section is shorter than the header");
  }

  uint16_t magic = read_u16(data, 0);
  uint8_t version = data[2];
  uint32_t hdr_len = read_u32(data, 4);
  uint32_t type_off = read_u32(data, 8);
  uint32_t type_len = read_u32(data, 12);
  uint32_t str_off = read_u32(data, 16);
  uint32_t str_len = read_u32(data, 20);
  if (magic != BTF_MAGIC) {
    std::ostringstream message;
    message << "unsupported BTF magic 0x" << std::hex << magic;
    throw std::runtime_error(message.str());
  }
  if (version != 1) {
    throw std::runtime_error("unsupported BTF version " +
                             std::to_string(version));
  }
  if (hdr_len < 24 || hdr_len > data.size()) {
    throw std::runtime_error("invalid BTF header length " +
                             std::to_string(hdr_len));
  }

  size_t type_start = hdr_len + type_off;
  size_t type_end = type_start + type_len;
  size_t str_start = hdr_len + str_off;
  size_t str_end = str_start + str_len;
  if (type_end > data.size() || str_end > data.size()) {
    throw std::runtime_error("BTF type or string section extends past section data");
  }

  auto btf_string = [&](uint32_t name_off) -> std::string {
    if (name_off == 0) {
      return "";
    }
    if (str_start + name_off >= str_end) {
      throw std::runtime_error("BTF string offset " + std::to_string(name_off) +
                               " out of range");
    }
    size_t start = str_start + name_off;
    size_t end = start;
    while (end < str_end && data[end] != 0) {
      ++end;
    }
    if (end == str_end) {
      throw std::runtime_error("BTF string offset " + std::to_string(name_off) +
                               " is not terminated");
    }
    return std::string(reinterpret_cast<const char *>(data.data() + start),
                       end - start);
  };

  std::vector<BTFType> types;
  size_t offset = type_start;
  while (offset < type_end) {
    if (offset + 12 > type_end) {
      throw std::runtime_error("truncated BTF type record");
    }
    uint32_t name_off = read_u32(data, offset);
    uint32_t info = read_u32(data, offset + 4);
    uint32_t size_or_type = read_u32(data, offset + 8);
    offset += 12;
    uint32_t kind = btf_info_kind(info);
    uint32_t vlen = btf_info_vlen(info);

    BTFType type;
    type.name = btf_string(name_off);
    type.kind = kind;
    type.type_id = size_or_type;
    type.size = size_or_type;

    if (kind == BTF_KIND_INT) {
      offset += 4;
    } else if (kind == BTF_KIND_ARRAY) {
      if (offset + 12 > type_end) {
        throw std::runtime_error("truncated BTF array record");
      }
      type.array = {read_u32(data, offset), read_u32(data, offset + 4),
                    read_u32(data, offset + 8)};
      offset += 12;
    } else if (kind == BTF_KIND_STRUCT || kind == BTF_KIND_UNION) {
      for (uint32_t index = 0; index < vlen; ++index) {
        if (offset + 12 > type_end) {
          throw std::runtime_error("truncated BTF struct member");
        }
        uint32_t member_name_off = read_u32(data, offset);
        uint32_t member_type = read_u32(data, offset + 4);
        uint32_t member_offset = read_u32(data, offset + 8);
        type.member_names.push_back(btf_string(member_name_off));
        type.members.push_back({member_name_off, member_type, member_offset});
        offset += 12;
      }
    } else if (kind == BTF_KIND_ENUM) {
      offset += 8 * vlen;
    } else if (kind == BTF_KIND_FUNC_PROTO) {
      offset += 8 * vlen;
    } else if (kind == BTF_KIND_VAR) {
      offset += 4;
    } else if (kind == BTF_KIND_DATASEC) {
      for (uint32_t index = 0; index < vlen; ++index) {
        if (offset + 12 > type_end) {
          throw std::runtime_error("truncated BTF datasec entry");
        }
        type.datasec.push_back({read_u32(data, offset), read_u32(data, offset + 4),
                                read_u32(data, offset + 8)});
        offset += 12;
      }
    } else if (kind == BTF_KIND_DECL_TAG) {
      offset += 4;
    } else if (kind == BTF_KIND_ENUM64) {
      offset += 12 * vlen;
    } else if (kind == BTF_KIND_PTR || kind == BTF_KIND_FWD ||
               kind == BTF_KIND_TYPEDEF || kind == BTF_KIND_VOLATILE ||
               kind == BTF_KIND_CONST || kind == BTF_KIND_RESTRICT ||
               kind == BTF_KIND_FUNC || kind == BTF_KIND_FLOAT ||
               kind == BTF_KIND_TYPE_TAG) {
    } else {
      throw std::runtime_error("unsupported BTF kind " + std::to_string(kind));
    }

    if (offset > type_end) {
      throw std::runtime_error("BTF type record extends past type section");
    }
    types.push_back(type);
  }
  if (offset != type_end) {
    throw std::runtime_error("BTF type parser stopped before type section end");
  }
  return types;
}

const BTFType &btf_type_by_id(const std::vector<BTFType> &types, uint32_t type_id) {
  if (type_id == 0 || type_id > types.size()) {
    throw std::runtime_error("BTF type id " + std::to_string(type_id) +
                             " out of range");
  }
  return types[type_id - 1];
}

bool is_btf_modifier_kind(uint32_t kind) {
  return kind == BTF_KIND_TYPEDEF || kind == BTF_KIND_VOLATILE ||
         kind == BTF_KIND_CONST || kind == BTF_KIND_RESTRICT ||
         kind == BTF_KIND_TYPE_TAG;
}

uint32_t btf_unwrap_modifier(const std::vector<BTFType> &types, uint32_t type_id) {
  std::set<uint32_t> seen;
  while (!seen.count(type_id)) {
    seen.insert(type_id);
    const auto &type = btf_type_by_id(types, type_id);
    if (!is_btf_modifier_kind(type.kind)) {
      return type_id;
    }
    type_id = type.type_id;
  }
  throw std::runtime_error("BTF modifier cycle");
}

uint32_t btf_resolve_size(const std::vector<BTFType> &types, uint32_t type_id) {
  type_id = btf_unwrap_modifier(types, type_id);
  const auto &type = btf_type_by_id(types, type_id);
  if (type.kind == BTF_KIND_INT || type.kind == BTF_KIND_STRUCT ||
      type.kind == BTF_KIND_UNION || type.kind == BTF_KIND_ENUM ||
      type.kind == BTF_KIND_FLOAT) {
    return type.size;
  }
  if (type.kind == BTF_KIND_ARRAY && type.array) {
    return btf_resolve_size(types, (*type.array)[0]) * (*type.array)[2];
  }
  throw std::runtime_error("BTF type " + std::to_string(type_id) +
                           " does not have a concrete size");
}

uint32_t btf_array_nelems_from_pointer(const std::vector<BTFType> &types,
                                       uint32_t type_id) {
  type_id = btf_unwrap_modifier(types, type_id);
  const auto &type = btf_type_by_id(types, type_id);
  if (type.kind != BTF_KIND_PTR) {
    throw std::runtime_error("BTF map integer field is not encoded as a pointer");
  }
  uint32_t target_id = btf_unwrap_modifier(types, type.type_id);
  const auto &target = btf_type_by_id(types, target_id);
  if (target.kind != BTF_KIND_ARRAY || !target.array) {
    throw std::runtime_error("BTF map integer field is not encoded as an array");
  }
  return (*target.array)[2];
}

uint32_t btf_pointee_size(const std::vector<BTFType> &types, uint32_t type_id) {
  type_id = btf_unwrap_modifier(types, type_id);
  const auto &type = btf_type_by_id(types, type_id);
  if (type.kind != BTF_KIND_PTR) {
    throw std::runtime_error("BTF map key/value field is not encoded as a pointer");
  }
  return btf_resolve_size(types, type.type_id);
}

std::string missing_fields_message(const std::set<std::string> &missing) {
  std::ostringstream out;
  out << "BTF map is missing required attributes: [";
  bool first = true;
  for (const auto &field : missing) {
    if (!first) {
      out << ", ";
    }
    first = false;
    out << "'" << field << "'";
  }
  out << "]";
  return out.str();
}

std::vector<SMTMapSpec> parse_btf_map_specs(const std::vector<uint8_t> &data) {
  std::vector<BTFType> types = parse_btf_types(data);
  std::vector<SMTMapSpec> maps;
  for (const auto &type : types) {
    if (type.kind != BTF_KIND_DATASEC || type.name != ".maps") {
      continue;
    }
    std::vector<std::array<uint32_t, 3>> datasec = type.datasec;
    std::sort(datasec.begin(), datasec.end(),
              [](const auto &lhs, const auto &rhs) { return lhs[1] < rhs[1]; });
    for (const auto &entry : datasec) {
      uint32_t var_type_id = entry[0];
      const auto &var_type =
          btf_type_by_id(types, btf_unwrap_modifier(types, var_type_id));
      if (var_type.kind != BTF_KIND_VAR) {
        throw std::runtime_error(".maps DATASEC entry does not point to a BTF VAR");
      }
      const auto &struct_type =
          btf_type_by_id(types, btf_unwrap_modifier(types, var_type.type_id));
      if (struct_type.kind != BTF_KIND_STRUCT) {
        throw std::runtime_error("BTF map variable does not point to a struct");
      }

      std::map<std::string, uint32_t> attrs;
      attrs["map_flags"] = 0;
      for (size_t index = 0; index < struct_type.members.size(); ++index) {
        const std::string &member_name = struct_type.member_names[index];
        uint32_t member_type_id = struct_type.members[index][1];
        if (member_name == "type" || member_name == "max_entries" ||
            member_name == "map_flags" || member_name == "key_size" ||
            member_name == "value_size") {
          attrs[member_name] =
              btf_array_nelems_from_pointer(types, member_type_id);
        } else if (member_name == "key") {
          attrs["key_size"] = btf_pointee_size(types, member_type_id);
        } else if (member_name == "value") {
          attrs["value_size"] = btf_pointee_size(types, member_type_id);
        }
      }

      std::set<std::string> missing;
      for (const char *field : {"type", "max_entries"}) {
        std::string key(field);
        if (!attrs.count(key) || attrs[key] == 0) {
          missing.insert(key);
        }
      }
      if (!missing.empty()) {
        throw std::runtime_error(missing_fields_message(missing));
      }
      validate_supported_map_type(attrs["type"], "BTF map " + var_type.name);
      if (map_type_allows_zero_key_value(attrs["type"])) {
        if (!attrs.count("key_size")) {
          attrs["key_size"] = 0;
        }
        if (!attrs.count("value_size")) {
          attrs["value_size"] = 0;
        }
      } else {
        for (const char *field : {"key_size", "value_size"}) {
          std::string key(field);
          if (!attrs.count(key) || attrs[key] == 0) {
            missing.insert(key);
          }
        }
        if (!missing.empty()) {
          throw std::runtime_error(missing_fields_message(missing));
        }
      }

      SMTMapSpec spec;
      spec.map_type = attrs["type"];
      spec.key_size = attrs["key_size"];
      spec.value_size = attrs["value_size"];
      spec.max_entries = attrs["max_entries"];
      spec.map_flags = attrs["map_flags"];
      spec.name = var_type.name;
      maps.push_back(spec);
    }
  }
  return maps;
}

std::string smt_maps_text(const std::vector<SMTMapSpec> &maps) {
  std::ostringstream out;
  for (size_t index = 0; index < maps.size(); ++index) {
    out << maps[index].to_smt_line(index);
  }
  return out.str();
}

void write_smt_maps(const fs::path &path, const std::vector<SMTMapSpec> &maps) {
  write_text(path, smt_maps_text(maps));
}

StageResult run_identity_equivalence(const fs::path &old_path,
                                     const fs::path &new_path) {
  if (same_file_bytes(old_path, new_path)) {
    return {"equivalence", PASS, "byte_identical", {}, std::nullopt, "", ""};
  }
  return {"equivalence", UNKNOWN, "non_identical_requires_equivalence_backend", {},
          std::nullopt, "", ""};
}

std::string infer_section_program_type(const std::string &section) {
  std::string normalized = section;
  std::transform(normalized.begin(), normalized.end(), normalized.begin(),
                 [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });

  const std::vector<std::pair<std::string, std::vector<std::string>>> prefixes = {
      {"xdp", {"xdp", "xdp/", "xdp."}},
      {"tracepoint", {"tracepoint/", "tp/"}},
      {"sched_cls", {"classifier", "tc", "tc/", "sched_cls", "sched_cls/"}},
      {"kprobe", {"kprobe/", "kretprobe/"}},
      {"uprobe", {"uprobe/", "uretprobe/"}}};
  for (const auto &[program_type, values] : prefixes) {
    for (const auto &prefix : values) {
      bool prefix_style = !prefix.empty() &&
                          (prefix.back() == '/' || prefix.back() == '.');
      if (normalized == prefix ||
          (prefix_style && normalized.rfind(prefix, 0) == 0)) {
        return program_type;
      }
    }
  }
  return "unknown";
}

std::string infer_smt_input_type(const std::string &section) {
  std::string normalized = section;
  std::transform(normalized.begin(), normalized.end(), normalized.begin(),
                 [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
  if (normalized == "xdp" || normalized.rfind("xdp/", 0) == 0 ||
      normalized.rfind("xdp.", 0) == 0) {
    return "pkt";
  }
  if (infer_section_program_type(section) == "sched_cls") {
    return "skb";
  }
  return "constant";
}

StageResult compare_section_program_types(const std::string &old_section,
                                          const std::string &new_section,
                                          bool require_known) {
  std::string old_type = infer_section_program_type(old_section);
  std::string new_type = infer_section_program_type(new_section);
  std::ostringstream payload;
  payload << "{\"new_program_type\": " << json_string(new_type)
          << ", \"new_section\": " << json_string(new_section)
          << ", \"old_program_type\": " << json_string(old_type)
          << ", \"old_section\": " << json_string(old_section) << "}";
  if ((old_type == "unknown" || new_type == "unknown") && require_known) {
    return {"smt_program_type", UNKNOWN, "program_type_unknown", {},
            std::nullopt, payload.str(), ""};
  }
  if (old_type != new_type) {
    return {"smt_program_type", FAIL, "program_type_mismatch", {},
            std::nullopt, payload.str(), ""};
  }
  return {"smt_program_type", PASS, "program_type_compatible", {}, std::nullopt,
          payload.str(), ""};
}

std::pair<std::string, int> resolve_smt_desc_inputs(
    const std::string &section, const std::string &requested_input_type,
    int requested_max_pkt_size) {
  std::string input_type =
      requested_input_type == "auto" ? infer_smt_input_type(section)
                                     : requested_input_type;
  int max_pkt_size = requested_max_pkt_size;
  if ((input_type == "pkt" || input_type == "pkt-ptrs" || input_type == "skb") &&
      max_pkt_size <= 0) {
    max_pkt_size = SMT_DEFAULT_PACKET_SIZE;
  }
  return {input_type, max_pkt_size};
}

int smt_input_type_value(const std::string &name) {
  if (name == "constant") {
    return 0;
  }
  if (name == "pkt") {
    return 1;
  }
  if (name == "pkt-ptrs") {
    return 2;
  }
  if (name == "skb") {
    return 3;
  }
  throw std::runtime_error("unknown SMT input type " + name);
}

StageResult compare_smt_desc_pair(const fs::path &old_desc,
                                  const fs::path &new_desc) {
  try {
    if (read_binary(old_desc) != read_binary(new_desc)) {
      return {"smt_desc_env", FAIL, "program_description_mismatch", {},
              std::nullopt, "", ""};
    }
  } catch (const std::exception &error) {
    return {"smt_desc_env", UNKNOWN, "program_description_read_failed", {},
            std::nullopt, "", error.what()};
  }
  return {"smt_desc_env", PASS, "program_description_match", {}, std::nullopt, "",
          ""};
}

StageResult run_objcopy_dump_section(const std::string &name, const fs::path &obj,
                                     const std::string &section,
                                     const fs::path &output,
                                     const std::string &objcopy_bin,
                                     int timeout) {
  auto tool = resolve_objcopy(objcopy_bin);
  if (!tool) {
    return {name, UNKNOWN, "objcopy_not_found", {}, std::nullopt, "", ""};
  }
  StageResult stage =
      run_command({*tool, "--dump-section=" + section + "=" + output.string(),
                   obj.string()},
                  timeout);
  stage.name = name;
  std::error_code ec;
  if (stage.exit_code && *stage.exit_code == 0 && fs::exists(output, ec) &&
      fs::file_size(output, ec) > 0) {
    stage.result = PASS;
    stage.reason = "section_extracted";
  } else if (stage.exit_code && *stage.exit_code == 0) {
    stage.result = UNKNOWN;
    stage.reason = "empty_or_missing_section_dump";
  } else {
    stage.result = UNKNOWN;
    stage.reason = "section_extract_failed";
  }
  return stage;
}

std::pair<StageResult, std::vector<SMTMapSpec>> run_legacy_map_extract(
    const std::string &name, const fs::path &obj, const fs::path &output,
    const std::string &objcopy_bin, int timeout) {
  auto tool = resolve_objcopy(objcopy_bin);
  if (!tool) {
    return {{name, UNKNOWN, "objcopy_not_found", {}, std::nullopt, "", ""}, {}};
  }
  StageResult stage =
      run_command({*tool, "--dump-section=maps=" + output.string(), obj.string()},
                  timeout);
  stage.name = name;
  if (!stage.exit_code || *stage.exit_code != 0) {
    stage.result = PASS;
    stage.reason = "legacy_maps_not_found";
    return {stage, {}};
  }
  std::error_code ec;
  if (!fs::exists(output, ec)) {
    stage.result = UNKNOWN;
    stage.reason = "legacy_maps_dump_missing";
    return {stage, {}};
  }
  try {
    auto maps = parse_legacy_map_section(read_binary(output));
    stage.result = PASS;
    stage.reason = maps.empty() ? "legacy_maps_empty" : "legacy_maps_extracted";
    stage.stdout_data = smt_maps_text(maps);
    return {stage, maps};
  } catch (const UnsupportedMapTypeError &error) {
    stage.result = UNKNOWN;
    stage.reason = "legacy_map_type_unsupported";
    stage.stderr_data =
        stage.stderr_data.empty() ? error.what() : stage.stderr_data + "\n" + error.what();
  } catch (const std::exception &error) {
    stage.result = UNKNOWN;
    stage.reason = "legacy_maps_malformed";
    stage.stderr_data =
        stage.stderr_data.empty() ? error.what() : stage.stderr_data + "\n" + error.what();
  }
  return {stage, {}};
}

std::pair<StageResult, bool> run_btf_section_probe(
    const std::string &name, const fs::path &obj, const fs::path &output,
    const std::string &objcopy_bin, int timeout) {
  auto tool = resolve_objcopy(objcopy_bin);
  if (!tool) {
    return {{name, UNKNOWN, "objcopy_not_found", {}, std::nullopt, "", ""},
            false};
  }
  StageResult stage =
      run_command({*tool, "--dump-section=.BTF=" + output.string(), obj.string()},
                  timeout);
  stage.name = name;
  if (!stage.exit_code || *stage.exit_code != 0) {
    stage.result = PASS;
    stage.reason = "btf_section_not_found";
    return {stage, false};
  }
  std::error_code ec;
  if (fs::exists(output, ec) && fs::file_size(output, ec) > 0) {
    stage.result = PASS;
    stage.reason = "btf_section_present";
    return {stage, true};
  }
  stage.result = PASS;
  stage.reason = "btf_section_empty";
  return {stage, false};
}

std::pair<StageResult, std::vector<SMTMapSpec>> run_btf_map_extract(
    const std::string &name, const fs::path &obj, const fs::path &output,
    const std::string &objcopy_bin, int timeout) {
  auto [stage, has_btf] =
      run_btf_section_probe(name, obj, output, objcopy_bin, timeout);
  if (stage.result != PASS || !has_btf) {
    return {stage, {}};
  }
  try {
    auto maps = parse_btf_map_specs(read_binary(output));
    stage.result = PASS;
    stage.reason = maps.empty() ? "btf_maps_not_found" : "btf_maps_extracted";
    stage.stdout_data = smt_maps_text(maps);
    return {stage, maps};
  } catch (const UnsupportedMapTypeError &error) {
    stage.result = UNKNOWN;
    stage.reason = "btf_map_type_unsupported";
    stage.stderr_data =
        stage.stderr_data.empty() ? error.what() : stage.stderr_data + "\n" + error.what();
  } catch (const std::exception &error) {
    stage.result = UNKNOWN;
    stage.reason = "btf_map_metadata_malformed";
    stage.stderr_data =
        stage.stderr_data.empty() ? error.what() : stage.stderr_data + "\n" + error.what();
  }
  return {stage, {}};
}

std::vector<std::string> split_words(const std::string &line) {
  std::istringstream input(line);
  std::vector<std::string> parts;
  std::string part;
  while (input >> part) {
    parts.push_back(part);
  }
  return parts;
}

std::pair<StageResult, std::vector<MapRelocation>> run_readelf_relocations(
    const std::string &name, const fs::path &obj, const std::string &section,
    const std::string &readelf_bin, int timeout) {
  auto tool = resolve_readelf(readelf_bin);
  if (!tool) {
    return {{name, PASS, "readelf_not_found", {}, std::nullopt, "", ""}, {}};
  }
  StageResult stage = run_command({*tool, "-r", obj.string()}, timeout);
  stage.name = name;
  if (!stage.exit_code || *stage.exit_code != 0) {
    stage.result = PASS;
    stage.reason = "relocation_read_failed";
    stage.stdout_data = "{\"offsets\": [], \"section\": " + json_string(section) + "}";
    return {stage, {}};
  }

  std::vector<MapRelocation> relocations;
  bool matching_section = false;
  std::set<std::string> section_names = {".rel" + section, ".rel." + section};
  std::regex offset_regex("^\\s*([0-9a-fA-F]+)\\s+");
  std::istringstream lines(stage.stdout_data);
  std::string line;
  while (std::getline(lines, line)) {
    if (line.rfind("Relocation section", 0) == 0) {
      size_t first = line.find('\'');
      size_t second = first == std::string::npos ? std::string::npos
                                                 : line.find('\'', first + 1);
      std::string reloc_section =
          (first != std::string::npos && second != std::string::npos)
              ? line.substr(first + 1, second - first - 1)
              : "";
      matching_section = section_names.count(reloc_section) > 0;
      continue;
    }
    if (!matching_section || line.find("R_BPF_64_64") == std::string::npos) {
      continue;
    }
    std::smatch match;
    if (!std::regex_search(line, match, offset_regex)) {
      continue;
    }
    auto parts = split_words(line);
    std::string symbol;
    auto type_it = std::find(parts.begin(), parts.end(), "R_BPF_64_64");
    if (type_it != parts.end()) {
      size_t type_index = static_cast<size_t>(type_it - parts.begin());
      if (parts.size() > type_index + 2) {
        symbol = parts[type_index + 2];
      }
    }
    relocations.push_back(
        {static_cast<size_t>(std::stoull(match[1].str(), nullptr, 16)), symbol});
  }

  stage.result = PASS;
  stage.reason =
      relocations.empty() ? "map_relocations_not_found" : "map_relocations_found";
  std::ostringstream payload;
  payload << "{\"relocations\": [";
  for (size_t index = 0; index < relocations.size(); ++index) {
    if (index) {
      payload << ", ";
    }
    payload << "{\"offset\": " << relocations[index].offset
            << ", \"symbol\": " << json_string(relocations[index].symbol) << "}";
  }
  payload << "], \"section\": " << json_string(section) << "}";
  stage.stdout_data = payload.str();
  return {stage, relocations};
}

StageResult patch_map_lddw_relocations(
    const fs::path &insn_path, const std::vector<MapRelocation> &relocations,
    const std::map<std::string, int> &map_id_by_name, size_t map_count) {
  if (relocations.empty()) {
    return {"smt_map_relocations", PASS, "map_relocations_not_needed", {},
            std::nullopt, "", ""};
  }

  std::vector<uint8_t> data;
  try {
    data = read_binary(insn_path);
  } catch (const std::exception &error) {
    return {"smt_map_relocations", UNKNOWN, "map_relocation_read_failed", {},
            std::nullopt, "", error.what()};
  }

  struct Patched {
    size_t offset;
    std::string symbol;
    int map_id;
  };
  std::vector<Patched> patched;
  for (const auto &relocation : relocations) {
    size_t offset = relocation.offset;
    if (offset + 16 > data.size()) {
      return {"smt_map_relocations", UNKNOWN, "map_relocation_out_of_range", {},
              std::nullopt, "", ""};
    }
    if (data[offset] != BPF_LDDW) {
      return {"smt_map_relocations", UNKNOWN, "map_relocation_not_lddw", {},
              std::nullopt, "", ""};
    }
    int map_id = -1;
    if (!relocation.symbol.empty()) {
      auto found = map_id_by_name.find(relocation.symbol);
      if (found != map_id_by_name.end()) {
        map_id = found->second;
      } else if (map_count == 1) {
        map_id = 0;
      } else {
        return {"smt_map_relocations", UNKNOWN,
                "map_relocation_symbol_unmapped", {}, std::nullopt, "",
                relocation.symbol};
      }
    } else if (map_count == 1) {
      map_id = 0;
    } else {
      return {"smt_map_relocations", UNKNOWN,
              "map_relocation_symbol_missing", {}, std::nullopt, "", ""};
    }

    data[offset + 1] = static_cast<uint8_t>((data[offset + 1] & 0x0F) | 0x10);
    uint32_t encoded = static_cast<uint32_t>(map_id);
    data[offset + 4] = encoded & 0xFF;
    data[offset + 5] = (encoded >> 8) & 0xFF;
    data[offset + 6] = (encoded >> 16) & 0xFF;
    data[offset + 7] = (encoded >> 24) & 0xFF;
    std::fill(data.begin() + offset + 8, data.begin() + offset + 16, 0);
    patched.push_back({offset, relocation.symbol, map_id});
  }

  try {
    write_binary(insn_path, data);
  } catch (const std::exception &error) {
    return {"smt_map_relocations", UNKNOWN, "map_relocation_write_failed", {},
            std::nullopt, "", error.what()};
  }

  std::ostringstream payload;
  payload << "{\"patched\": [";
  for (size_t index = 0; index < patched.size(); ++index) {
    if (index) {
      payload << ", ";
    }
    payload << "{\"map_id\": " << patched[index].map_id
            << ", \"offset\": " << patched[index].offset
            << ", \"symbol\": " << json_string(patched[index].symbol) << "}";
  }
  payload << "]}";
  return {"smt_map_relocations", PASS, "map_relocations_patched", {},
          std::nullopt, payload.str(), ""};
}

StageResult run_smt_equiv(const std::string &smt_equiv, const fs::path &old_path,
                          const fs::path &new_path, const fs::path &maps,
                          const fs::path &desc, int timeout) {
  return run_command({smt_equiv, "--old", old_path.string(), "--new",
                      new_path.string(), "--map", maps.string(), "--desc",
                      desc.string()},
                     timeout);
}

std::vector<StageResult> run_smt_elf_equivalence(
    const fs::path &old_path, const fs::path &new_path,
    const std::string &old_section, const std::string &new_section,
    const std::string &smt_equiv, const std::optional<std::string> &smt_map,
    const std::optional<std::string> &smt_desc,
    const std::optional<std::string> &smt_old_desc,
    const std::optional<std::string> &smt_new_desc,
    const std::string &smt_input_type, int smt_max_pkt_size,
    const std::string &objcopy_bin, const std::string &readelf_bin, int timeout) {
  std::vector<StageResult> stages;
  auto tool = resolve_tool(smt_equiv);
  if (!tool) {
    return {{"equivalence", UNKNOWN, "smt_equiv_not_found", {}, std::nullopt, "",
             ""}};
  }

  std::vector<std::pair<std::string, fs::path>> required_paths;
  if (smt_map) {
    required_paths.push_back({"input_smt_map", *smt_map});
  }
  if (smt_desc) {
    required_paths.push_back({"input_smt_desc", *smt_desc});
  }
  if (smt_old_desc) {
    required_paths.push_back({"input_smt_old_desc", *smt_old_desc});
  }
  if (smt_new_desc) {
    required_paths.push_back({"input_smt_new_desc", *smt_new_desc});
  }
  for (const auto &[name, path] : required_paths) {
    std::error_code ec;
    if (!fs::exists(path, ec)) {
      stages.push_back({name, FAIL, "file_not_found", {}, std::nullopt, "", ""});
    }
  }
  if (!stages.empty()) {
    return stages;
  }

  TempDir tmp;
  fs::path tmp_path = tmp.path();
  fs::path old_insns = tmp_path / "old.ins";
  fs::path new_insns = tmp_path / "new.ins";
  bool using_desc_pair = smt_old_desc.has_value() && smt_new_desc.has_value();
  fs::path map_path = smt_map ? fs::path(*smt_map) : tmp_path / "generated.maps";
  fs::path desc_path;
  if (smt_desc) {
    desc_path = *smt_desc;
  } else if (using_desc_pair) {
    desc_path = *smt_old_desc;
  } else {
    desc_path = tmp_path / "generated.desc";
  }
  bool generated_map = !smt_map.has_value();
  bool generated_desc = !smt_desc.has_value() && !using_desc_pair;
  std::vector<SMTMapSpec> auto_maps;
  std::string auto_map_source = "none";
  std::vector<MapRelocation> old_relocations;
  std::vector<MapRelocation> new_relocations;
  std::map<std::string, int> old_map_id_by_name;
  std::map<std::string, int> new_map_id_by_name;

  if (using_desc_pair) {
    stages.push_back(compare_smt_desc_pair(*smt_old_desc, *smt_new_desc));
    if (combine(stages) != PASS) {
      return stages;
    }
  }
  if (old_section != new_section) {
    stages.push_back(compare_section_program_types(old_section, new_section,
                                                   generated_desc));
    if (combine(stages) != PASS) {
      return stages;
    }
  }

  if (!smt_map) {
    auto [old_maps_stage, old_maps] = run_legacy_map_extract(
        "smt_maps_old", old_path, tmp_path / "old.maps.raw", objcopy_bin,
        timeout);
    auto [new_maps_stage, new_maps] = run_legacy_map_extract(
        "smt_maps_new", new_path, tmp_path / "new.maps.raw", objcopy_bin,
        timeout);
    stages.push_back(old_maps_stage);
    stages.push_back(new_maps_stage);
    if (combine(stages) != PASS) {
      return stages;
    }
    if (old_maps != new_maps) {
      stages.push_back({"smt_map_env", FAIL, "legacy_map_metadata_mismatch", {},
                        std::nullopt, "", ""});
      return stages;
    }

    if (old_maps.empty() && new_maps.empty()) {
      auto [old_btf_stage, old_btf_maps] = run_btf_map_extract(
          "smt_btf_old", old_path, tmp_path / "old.btf.raw", objcopy_bin,
          timeout);
      auto [new_btf_stage, new_btf_maps] = run_btf_map_extract(
          "smt_btf_new", new_path, tmp_path / "new.btf.raw", objcopy_bin,
          timeout);
      stages.push_back(old_btf_stage);
      stages.push_back(new_btf_stage);
      if (combine(stages) != PASS) {
        return stages;
      }
      if (old_btf_maps != new_btf_maps) {
        stages.push_back({"smt_map_env", FAIL, "btf_map_metadata_mismatch", {},
                          std::nullopt, "", ""});
        return stages;
      }
      if (!old_btf_maps.empty() || !new_btf_maps.empty()) {
        auto_maps = old_btf_maps;
        auto_map_source = "btf";
        for (size_t index = 0; index < old_btf_maps.size(); ++index) {
          if (!old_btf_maps[index].name.empty()) {
            old_map_id_by_name[old_btf_maps[index].name] =
                static_cast<int>(index);
          }
        }
        for (size_t index = 0; index < new_btf_maps.size(); ++index) {
          if (!new_btf_maps[index].name.empty()) {
            new_map_id_by_name[new_btf_maps[index].name] =
                static_cast<int>(index);
          }
        }
      }
    } else {
      auto_maps = old_maps;
      auto_map_source = "legacy";
    }

    write_smt_maps(map_path, auto_maps);
    auto [old_reloc_stage, old_relocs] = run_readelf_relocations(
        "smt_reloc_old", old_path, old_section, readelf_bin, timeout);
    auto [new_reloc_stage, new_relocs] = run_readelf_relocations(
        "smt_reloc_new", new_path, new_section, readelf_bin, timeout);
    stages.push_back(old_reloc_stage);
    stages.push_back(new_reloc_stage);
    if (combine(stages) != PASS) {
      return stages;
    }
    if (!old_relocs.empty() || !new_relocs.empty()) {
      if (auto_maps.empty()) {
        stages.push_back({"smt_map_relocations", UNKNOWN,
                          "map_relocations_without_map_metadata", {},
                          std::nullopt, "", ""});
        return stages;
      }
      old_relocations = old_relocs;
      new_relocations = new_relocs;
    }
  }

  if (generated_desc) {
    auto [input_type_name, max_pkt_size] =
        resolve_smt_desc_inputs(old_section, smt_input_type, smt_max_pkt_size);
    std::ostringstream desc;
    desc << "{ pgm_input_type = " << smt_input_type_value(input_type_name)
         << ", }\n";
    desc << "{ max_pkt_sz = " << max_pkt_size << ", }\n";
    write_text(desc_path, desc.str());
  }

  if (generated_map || generated_desc) {
    stages.push_back({"smt_env", PASS, "generated_smt_environment", {},
                      std::nullopt,
                      "{\"map_source\": " + json_string(auto_map_source) + "}",
                      ""});
  }

  stages.push_back(run_objcopy_dump_section("extract_old", old_path, old_section,
                                            old_insns, objcopy_bin, timeout));
  stages.push_back(run_objcopy_dump_section("extract_new", new_path, new_section,
                                            new_insns, objcopy_bin, timeout));

  if (combine(stages) == PASS && generated_map) {
    stages.push_back(patch_map_lddw_relocations(
        old_insns, old_relocations, old_map_id_by_name, auto_maps.size()));
    stages.push_back(patch_map_lddw_relocations(
        new_insns, new_relocations, new_map_id_by_name, auto_maps.size()));
  }

  if (combine(stages) == PASS) {
    StageResult stage =
        run_smt_equiv(*tool, old_insns, new_insns, map_path, desc_path, timeout);
    stage.name = "equivalence";
    if (stage.exit_code && *stage.exit_code == 0) {
      stage.result = PASS;
      stage.reason = "smt_equivalence_pass";
    } else if (stage.exit_code && *stage.exit_code == 1) {
      stage.result = FAIL;
      stage.reason = "smt_equivalence_fail";
    } else if (stage.exit_code && *stage.exit_code == 2) {
      stage.result = UNKNOWN;
      stage.reason = "smt_equivalence_unknown";
    } else if (stage.result == FAIL) {
      stage.result = UNKNOWN;
      stage.reason = "smt_equivalence_error";
    }
    stages.push_back(stage);
  }

  return stages;
}

void append_insn(std::vector<uint8_t> &data, uint8_t opcode, uint8_t dst = 0,
                 uint8_t src = 0, int16_t off = 0, int32_t imm = 0) {
  uint8_t regs = static_cast<uint8_t>((dst & 0x0F) | ((src & 0x0F) << 4));
  data.push_back(opcode);
  data.push_back(regs);
  data.push_back(static_cast<uint8_t>(off & 0xFF));
  data.push_back(static_cast<uint8_t>((off >> 8) & 0xFF));
  uint32_t encoded = static_cast<uint32_t>(imm);
  data.push_back(static_cast<uint8_t>(encoded & 0xFF));
  data.push_back(static_cast<uint8_t>((encoded >> 8) & 0xFF));
  data.push_back(static_cast<uint8_t>((encoded >> 16) & 0xFF));
  data.push_back(static_cast<uint8_t>((encoded >> 24) & 0xFF));
}

std::vector<uint8_t> raw_return_constant(int value) {
  std::vector<uint8_t> data;
  append_insn(data, BPF_ALU64_MOV_K, 0, 0, 0, value);
  append_insn(data, BPF_EXIT);
  return data;
}

StageResult run_smt_equiv_smoke(const std::optional<std::string> &smt_equiv,
                                int timeout) {
  if (!smt_equiv) {
    return {"smt_equiv_smoke", UNKNOWN, "smt_equiv_not_configured", {},
            std::nullopt, "", ""};
  }
  auto tool = resolve_tool(*smt_equiv);
  if (!tool) {
    return {"smt_equiv_smoke", UNKNOWN, "smt_equiv_not_found", {}, std::nullopt,
            "", ""};
  }

  TempDir tmp;
  fs::path ret0 = tmp.path() / "ret0.ins";
  fs::path ret0_copy = tmp.path() / "ret0-copy.ins";
  fs::path ret1 = tmp.path() / "ret1.ins";
  fs::path maps = tmp.path() / "empty.maps";
  fs::path desc = tmp.path() / "constant.desc";
  write_binary(ret0, raw_return_constant(0));
  write_binary(ret0_copy, raw_return_constant(0));
  write_binary(ret1, raw_return_constant(1));
  write_text(maps, "");
  write_text(desc, "{ pgm_input_type = 0, }\n{ max_pkt_sz = 0, }\n");

  StageResult pass_stage = run_smt_equiv(*tool, ret0, ret0_copy, maps, desc, timeout);
  StageResult fail_stage = run_smt_equiv(*tool, ret0, ret1, maps, desc, timeout);
  std::string stdout_data = "PASS case stdout:\n" + pass_stage.stdout_data +
                            "\nFAIL case stdout:\n" + fail_stage.stdout_data;
  std::string stderr_data = "PASS case stderr:\n" + pass_stage.stderr_data +
                            "\nFAIL case stderr:\n" + fail_stage.stderr_data;
  if (pass_stage.exit_code && *pass_stage.exit_code == 0 && fail_stage.exit_code &&
      *fail_stage.exit_code == 1) {
    return {"smt_equiv_smoke", PASS, "smt_equiv_pass_fail_smoke", {*tool},
            std::nullopt, stdout_data, stderr_data};
  }
  return {"smt_equiv_smoke", FAIL, "smt_equiv_smoke_failed", {*tool},
          std::nullopt, stdout_data, stderr_data};
}

std::string canonical_equiv_backend(const std::string &name) {
  if (name == "smt" || name == "builtin" || name == "experimental-smt") {
    return "smt";
  }
  return name;
}

StageResult run_rule_command(
    int index, const fs::path &old_path, const fs::path &new_path,
    const std::string &section, const std::string &old_section,
    const std::string &new_section, const std::optional<std::string> &function,
    const std::string &command_template, int timeout) {
  std::vector<std::string> command_parts;
  try {
    command_parts = shlex_split(command_template);
  } catch (const std::exception &error) {
    return {"rule_" + std::to_string(index), FAIL, "rule_command_invalid", {},
            std::nullopt, "", error.what()};
  }
  if (command_parts.empty()) {
    return {"rule_" + std::to_string(index), FAIL, "rule_command_empty", {},
            std::nullopt, "", ""};
  }

  std::map<std::string, std::string> replacements = {
      {"{old}", old_path.string()},
      {"{new}", new_path.string()},
      {"{section}", section},
      {"{old_section}", old_section},
      {"{new_section}", new_section},
      {"{function}", function.value_or("")}};
  for (auto &part : command_parts) {
    for (const auto &[placeholder, value] : replacements) {
      replace_all(part, placeholder, value);
    }
  }

  StageResult stage = run_command(command_parts, timeout);
  stage.name = "rule_" + std::to_string(index);
  if (stage.exit_code && *stage.exit_code == 0) {
    stage.result = PASS;
    stage.reason = "rule_pass";
  } else if (stage.exit_code && *stage.exit_code == 1) {
    stage.result = FAIL;
    stage.reason = "rule_fail";
  } else if (stage.exit_code && *stage.exit_code == 2) {
    stage.result = UNKNOWN;
    stage.reason = "rule_unknown";
  } else if (stage.result == FAIL) {
    stage.result = UNKNOWN;
    stage.reason = "rule_error";
  }
  return stage;
}

struct CheckOptions {
  std::string old_path;
  std::string new_path;
  std::optional<std::string> section;
  std::optional<std::string> old_section;
  std::optional<std::string> new_section;
  std::optional<std::string> function;
  std::string equiv_backend = "identity";
  std::string smt_equiv = "smt_ebpf_equiv";
  std::optional<std::string> smt_map;
  std::optional<std::string> smt_desc;
  std::optional<std::string> smt_old_desc;
  std::optional<std::string> smt_new_desc;
  std::string smt_input_type = "auto";
  int smt_max_pkt_size = 0;
  std::string objcopy_bin = "auto";
  std::string readelf_bin = "auto";
  std::vector<std::string> rule_commands;
  int timeout = 30;
  std::string output = "json";
};

int check(const CheckOptions &args) {
  fs::path old_path = args.old_path;
  fs::path new_path = args.new_path;
  std::string old_section = args.old_section.value_or(*args.section);
  std::string new_section = args.new_section.value_or(*args.section);
  std::string section = args.section.value_or(old_section);
  std::vector<StageResult> stages;

  std::error_code ec;
  if (!fs::exists(old_path, ec)) {
    stages.push_back({"input_old", FAIL, "file_not_found", {}, std::nullopt, "",
                      ""});
  }
  if (!fs::exists(new_path, ec)) {
    stages.push_back({"input_new", FAIL, "file_not_found", {}, std::nullopt, "",
                      ""});
  }

  if (stages.empty()) {
    if (args.equiv_backend == "identity") {
      stages.push_back(run_identity_equivalence(old_path, new_path));
    } else {
      auto smt_stages = run_smt_elf_equivalence(
          old_path, new_path, old_section, new_section, args.smt_equiv,
          args.smt_map, args.smt_desc, args.smt_old_desc, args.smt_new_desc,
          args.smt_input_type, args.smt_max_pkt_size, args.objcopy_bin,
          args.readelf_bin, args.timeout);
      stages.insert(stages.end(), smt_stages.begin(), smt_stages.end());
    }

    if (combine(stages) == PASS) {
      int index = 1;
      for (const auto &rule_command : args.rule_commands) {
        stages.push_back(run_rule_command(index++, old_path, new_path, section,
                                          old_section, new_section, args.function,
                                          rule_command, args.timeout));
      }
    }
  }

  std::string result = combine(stages);
  emit_validation_result(result, stages, args.output);
  return result == PASS ? 0 : 1;
}

StageResult diagnose_smt_equiv(const std::string &smt_equiv, int timeout) {
  auto tool = resolve_tool(smt_equiv);
  if (!tool) {
    return {"doctor_smt_equiv", UNKNOWN, "smt_equiv_not_found", {smt_equiv},
            std::nullopt, "", ""};
  }
  StageResult stage = run_command({*tool, "--version"}, timeout);
  stage.name = "doctor_smt_equiv";
  if (stage.exit_code && *stage.exit_code == 0) {
    auto first = stage.stdout_data.find_first_not_of(" \t\r\n");
    if (first != std::string::npos && stage.stdout_data[first] == '{') {
      stage.result = PASS;
      stage.reason = "smt_equiv_version";
    } else {
      stage.result = UNKNOWN;
      stage.reason = "smt_equiv_version_unrecognized";
    }
  } else if (stage.result == FAIL) {
    stage.result = UNKNOWN;
    stage.reason = "smt_equiv_version_failed";
  }
  return stage;
}

int doctor(const std::string &smt_equiv, const std::string &objcopy_bin,
           const std::string &readelf_bin, int timeout, const std::string &output) {
  std::vector<StageResult> stages = {
      {"doctor_ebpf_tv", PASS, "binary_version", {}, std::nullopt, VERSION, ""},
      locate_tool_stage("doctor_objcopy", objcopy_bin, resolve_objcopy(objcopy_bin),
                        "objcopy_found", "objcopy_not_found"),
      locate_tool_stage("doctor_readelf", readelf_bin, resolve_readelf(readelf_bin),
                        "readelf_found", "readelf_not_found"),
      diagnose_smt_equiv(smt_equiv, timeout)};
  std::string result = combine(stages);
  emit_validation_result(result, stages, output);
  return result == PASS ? 0 : 1;
}

int selftest(const std::optional<std::string> &smt_inst_codegen_test,
             const std::optional<std::string> &smt_equiv, int timeout) {
  std::vector<StageResult> stages;
  if (smt_inst_codegen_test) {
    stages.push_back(run_command({*smt_inst_codegen_test}, timeout));
    stages.back().name = "smt_inst_codegen_test";
    stages.back().reason = "smt_modern_z3_smoke";
  } else {
    stages.push_back({"smt_inst_codegen_test", UNKNOWN,
                      "smt_inst_codegen_test_not_configured", {}, std::nullopt,
                      "", ""});
  }
  if (smt_equiv) {
    stages.push_back(run_smt_equiv_smoke(smt_equiv, timeout));
  }
  std::string result = combine(stages);
  emit_validation_result(result, stages, "json");
  return result == PASS ? 0 : 1;
}

std::string capabilities_json() {
  return R"JSON({
  "custom_rules": {
    "exit_codes": {
      "0": "PASS",
      "1": "FAIL",
      "2": "UNKNOWN"
    },
    "interface": "--rule-command",
    "scope": "optional post-equivalence checks with placeholders for old/new objects and selected sections"
  },
  "dependency_policy": {
    "smt": {
      "mode": "first_party",
      "modernization": "project CMake build against system Z3",
      "path": "lib/ebpf_smt"
    },
    "z3": {
      "default_submodule": false,
      "mode": "system",
      "package": "libz3-dev",
      "upstream_release_smoke": "make test-smt-z3-release",
      "upstream_release_version": "4.16.0"
    }
  },
  "docs": {
    "backend_contract": "docs/backend-contract.md",
    "dependency_policy": "docs/dependency-policy.md",
    "support_matrix": "docs/support-matrix.md",
    "test_plan": "docs/test-plan.md"
  },
  "equivalence_backends": {
    "identity": {
      "scope": [
        "byte-identical object PASS",
        "non-identical object UNKNOWN"
      ],
      "status": "stable"
    },
    "smt": {
      "features": [
        "raw .ins equivalence through smt_ebpf_equiv",
        "ELF section extraction through llvm-objcopy or objcopy",
        "old/new ELF section overrides",
        "section-inferred program-type compatibility precheck",
        "legacy SEC(\"maps\") struct bpf_map_def extraction",
        "libbpf-style BTF .maps metadata extraction",
        "named map ELF relocation patching for one or more maps",
        "generated empty map environment",
        "XDP section prefix to packet-input desc inference",
        "TC classifier section prefix to skb-input desc inference",
        "constant-input desc generation for unknown sections",
        "shared old/new SMT environment",
        "system Z3 library integration"
      ],
      "status": "experimental-supported-slice",
      "tested_conservative_unknown_cases": [
        "malformed BTF map metadata",
        "unsupported map types outside the modeled map set",
        "unsupported helpers and unsupported helper arguments outside the modeled subset"
      ],
      "tested_negative_cases": [
        "different return constants",
        "section-inferred program type mismatch",
        "map metadata mismatch",
        "program description metadata mismatch"
      ],
      "tested_positive_cases": [
        "byte-identical programs",
        "ALU rewrite",
        "stack store/load rewrite",
        "map update/lookup/delete rewrites",
        "packet read/write helper rewrites",
        "symbolic scalar helper rewrites",
        "compiled real-app corpus"
      ]
    }
  },
  "known_gaps": [
    "BTF map forms beyond libbpf __uint/__type metadata",
    "CO-RE relocation modeling",
    "complete modeling of every eBPF helper and map type",
    "helper-specific monotonic, range, and stability constraints",
    "counterexample minimization",
    "load-time safety and verifier acceptance checks"
  ],
  "modeled_maps": {
    "btf_defined_maps": {
      "map_types": [
        "BPF_MAP_TYPE_HASH",
        "BPF_MAP_TYPE_ARRAY",
        "BPF_MAP_TYPE_PROG_ARRAY",
        "BPF_MAP_TYPE_PERF_EVENT_ARRAY",
        "BPF_MAP_TYPE_PERCPU_HASH",
        "BPF_MAP_TYPE_PERCPU_ARRAY",
        "BPF_MAP_TYPE_STACK_TRACE",
        "BPF_MAP_TYPE_CGROUP_ARRAY",
        "BPF_MAP_TYPE_LRU_HASH",
        "BPF_MAP_TYPE_LRU_PERCPU_HASH",
        "BPF_MAP_TYPE_RINGBUF"
      ],
      "status": "modeled-subset"
    },
    "legacy_bpf_map_def": {
      "map_types": [
        "BPF_MAP_TYPE_HASH",
        "BPF_MAP_TYPE_ARRAY",
        "BPF_MAP_TYPE_PROG_ARRAY",
        "BPF_MAP_TYPE_PERF_EVENT_ARRAY",
        "BPF_MAP_TYPE_PERCPU_HASH",
        "BPF_MAP_TYPE_PERCPU_ARRAY",
        "BPF_MAP_TYPE_STACK_TRACE",
        "BPF_MAP_TYPE_CGROUP_ARRAY",
        "BPF_MAP_TYPE_LRU_HASH",
        "BPF_MAP_TYPE_LRU_PERCPU_HASH",
        "BPF_MAP_TYPE_RINGBUF"
      ],
      "status": "modeled"
    }
  },
  "pass_rule": [
    "equivalence(old, new) PASS",
    "all configured rule commands PASS"
  ],
  "result_model": {
    "precedence": [
      "FAIL",
      "UNKNOWN",
      "PASS"
    ],
    "values": [
      "PASS",
      "FAIL",
      "UNKNOWN"
    ]
  },
  "test_gates": {
    "cli": "make test-cli",
    "default": "make test",
    "real_app_corpus": "make test-corpus",
    "z3_release": "make test-smt-z3-release"
  },
  "version": "0.1.0"
})JSON";
}

int capabilities(const std::string &output) {
  if (output == "json") {
    std::cout << capabilities_json() << "\n";
    return 0;
  }
  std::cout << "ebpf-tv " << VERSION << "\n";
  std::cout << "PASS rule: equivalence PASS AND all configured rule commands PASS\n";
  std::cout << "Dependencies: SMT=first_party, Z3=system\n";
  std::cout << "Equivalence backends:\n";
  std::cout << "  identity: stable\n";
  std::cout << "  smt: experimental-supported-slice\n";
  std::cout << "Known gaps:\n";
  std::cout << "  - CO-RE relocation modeling\n";
  std::cout << "  - complete modeling of every eBPF helper and map type\n";
  std::cout << "  - load-time safety and verifier acceptance checks\n";
  return 0;
}

void print_main_help() {
  std::cout
      << "usage: ebpf-tv {check,selftest,doctor,capabilities} ...\n\n"
      << "Check eBPF transformation equivalence within the modeled semantics.\n\n"
      << "commands:\n"
      << "  check          validate old/new objects\n"
      << "  selftest       run backend smoke tests\n"
      << "  doctor         diagnose SMT, Z3, and objcopy wiring\n"
      << "  capabilities   print supported dependency and backend slice\n";
}

void print_check_help() {
  std::cout
      << "usage: ebpf-tv check OLD NEW [options]\n\n"
      << "Options:\n"
      << "  --section SECTION\n"
      << "  --old-section SECTION\n"
      << "  --new-section SECTION\n"
      << "  --function NAME\n"
      << "  --equiv-backend {identity,smt,builtin,experimental-smt}\n"
      << "  --smt-equiv PATH\n"
      << "  --smt-map PATH\n"
      << "  --smt-desc PATH\n"
      << "  --smt-old-desc PATH\n"
      << "  --smt-new-desc PATH\n"
      << "  --smt-input-type {auto,constant,pkt,pkt-ptrs,skb}\n"
      << "  --smt-max-pkt-size N\n"
      << "  --objcopy-bin TOOL\n"
      << "  --readelf-bin TOOL\n"
      << "  --rule-command COMMAND\n"
      << "  --timeout SECONDS\n"
      << "  --output {json,text}\n";
}

[[noreturn]] void usage_error(const std::string &message) {
  std::cerr << "ebpf-tv: error: " << message << "\n";
  std::exit(2);
}

std::string require_value(int &index, int argc, char **argv,
                          const std::string &option) {
  if (index + 1 >= argc) {
    usage_error(option + " requires a value");
  }
  ++index;
  return argv[index];
}

int parse_int_option(const std::string &value, const std::string &option) {
  try {
    size_t parsed = 0;
    int result = std::stoi(value, &parsed, 10);
    if (parsed != value.size()) {
      usage_error(option + " must be an integer");
    }
    return result;
  } catch (const std::exception &) {
    usage_error(option + " must be an integer");
  }
}

int run_check_command(int argc, char **argv) {
  CheckOptions options;
  std::vector<std::string> positional;
  for (int index = 2; index < argc; ++index) {
    std::string arg = argv[index];
    if (arg == "--help" || arg == "-h") {
      print_check_help();
      return 0;
    } else if (arg == "--section") {
      options.section = require_value(index, argc, argv, arg);
    } else if (arg == "--old-section") {
      options.old_section = require_value(index, argc, argv, arg);
    } else if (arg == "--new-section") {
      options.new_section = require_value(index, argc, argv, arg);
    } else if (arg == "--function") {
      options.function = require_value(index, argc, argv, arg);
    } else if (arg == "--equiv-backend") {
      options.equiv_backend = require_value(index, argc, argv, arg);
    } else if (arg == "--smt-equiv") {
      options.smt_equiv = require_value(index, argc, argv, arg);
    } else if (arg == "--smt-map") {
      options.smt_map = require_value(index, argc, argv, arg);
    } else if (arg == "--smt-desc") {
      options.smt_desc = require_value(index, argc, argv, arg);
    } else if (arg == "--smt-old-desc") {
      options.smt_old_desc = require_value(index, argc, argv, arg);
    } else if (arg == "--smt-new-desc") {
      options.smt_new_desc = require_value(index, argc, argv, arg);
    } else if (arg == "--smt-input-type") {
      options.smt_input_type = require_value(index, argc, argv, arg);
    } else if (arg == "--smt-max-pkt-size") {
      options.smt_max_pkt_size =
          parse_int_option(require_value(index, argc, argv, arg), arg);
    } else if (arg == "--objcopy-bin") {
      options.objcopy_bin = require_value(index, argc, argv, arg);
    } else if (arg == "--readelf-bin") {
      options.readelf_bin = require_value(index, argc, argv, arg);
    } else if (arg == "--rule-command") {
      options.rule_commands.push_back(require_value(index, argc, argv, arg));
    } else if (arg == "--timeout") {
      options.timeout = parse_int_option(require_value(index, argc, argv, arg), arg);
    } else if (arg == "--output") {
      options.output = require_value(index, argc, argv, arg);
    } else if (!arg.empty() && arg[0] == '-') {
      usage_error("unknown option " + arg);
    } else {
      positional.push_back(arg);
    }
  }
  if (positional.size() != 2) {
    usage_error("check requires OLD and NEW object paths");
  }
  options.old_path = positional[0];
  options.new_path = positional[1];
  if (!options.section && !(options.old_section && options.new_section)) {
    usage_error(
        "--section is required unless both --old-section and --new-section are provided");
  }
  options.equiv_backend = canonical_equiv_backend(options.equiv_backend);
  if (options.equiv_backend != "identity" && options.equiv_backend != "smt") {
    usage_error(
        "--equiv-backend must be one of identity, smt, builtin, experimental-smt");
  }
  if (options.output != "json" && options.output != "text") {
    usage_error("--output must be one of json, text");
  }
  const std::set<std::string> input_types = {"auto", "constant", "pkt",
                                             "pkt-ptrs", "skb"};
  if (!input_types.count(options.smt_input_type)) {
    usage_error("--smt-input-type must be one of auto, constant, pkt, pkt-ptrs, skb");
  }
  if (options.equiv_backend == "smt") {
    if (options.smt_max_pkt_size < 0) {
      usage_error("--smt-max-pkt-size must be non-negative");
    }
    if (options.smt_old_desc.has_value() != options.smt_new_desc.has_value()) {
      usage_error("--smt-old-desc and --smt-new-desc must be provided together");
    }
    if (options.smt_desc && (options.smt_old_desc || options.smt_new_desc)) {
      usage_error("--smt-desc cannot be combined with --smt-old-desc/--smt-new-desc");
    }
  }
  return check(options);
}

int run_doctor_command(int argc, char **argv) {
  std::string smt_equiv = "smt_ebpf_equiv";
  std::string objcopy_bin = "auto";
  std::string readelf_bin = "auto";
  std::string output = "json";
  int timeout = 30;
  for (int index = 2; index < argc; ++index) {
    std::string arg = argv[index];
    if (arg == "--help" || arg == "-h") {
      std::cout << "usage: ebpf-tv doctor [options]\n";
      return 0;
    } else if (arg == "--smt-equiv") {
      smt_equiv = require_value(index, argc, argv, arg);
    } else if (arg == "--objcopy-bin") {
      objcopy_bin = require_value(index, argc, argv, arg);
    } else if (arg == "--readelf-bin") {
      readelf_bin = require_value(index, argc, argv, arg);
    } else if (arg == "--timeout") {
      timeout = parse_int_option(require_value(index, argc, argv, arg), arg);
    } else if (arg == "--output") {
      output = require_value(index, argc, argv, arg);
    } else {
      usage_error("unknown option " + arg);
    }
  }
  if (output != "json" && output != "text") {
    usage_error("--output must be one of json, text");
  }
  return doctor(smt_equiv, objcopy_bin, readelf_bin, timeout, output);
}

int run_selftest_command(int argc, char **argv) {
  std::optional<std::string> smt_inst_codegen_test;
  std::optional<std::string> smt_equiv;
  int timeout = 120;
  for (int index = 2; index < argc; ++index) {
    std::string arg = argv[index];
    if (arg == "--help" || arg == "-h") {
      std::cout << "usage: ebpf-tv selftest [options]\n";
      return 0;
    } else if (arg == "--smt-inst-codegen-test") {
      smt_inst_codegen_test = require_value(index, argc, argv, arg);
    } else if (arg == "--smt-equiv") {
      smt_equiv = require_value(index, argc, argv, arg);
    } else if (arg == "--timeout") {
      timeout = parse_int_option(require_value(index, argc, argv, arg), arg);
    } else {
      usage_error("unknown option " + arg);
    }
  }
  return selftest(smt_inst_codegen_test, smt_equiv, timeout);
}

int run_capabilities_command(int argc, char **argv) {
  std::string output = "json";
  for (int index = 2; index < argc; ++index) {
    std::string arg = argv[index];
    if (arg == "--help" || arg == "-h") {
      std::cout << "usage: ebpf-tv capabilities [--output json|text]\n";
      return 0;
    } else if (arg == "--output") {
      output = require_value(index, argc, argv, arg);
    } else {
      usage_error("unknown option " + arg);
    }
  }
  if (output != "json" && output != "text") {
    usage_error("--output must be one of json, text");
  }
  return capabilities(output);
}

}  // namespace

int main(int argc, char **argv) {
  if (argc < 2) {
    print_main_help();
    return 2;
  }
  std::string command = argv[1];
  if (command == "--help" || command == "-h") {
    print_main_help();
    return 0;
  }
  try {
    if (command == "check") {
      return run_check_command(argc, argv);
    }
    if (command == "doctor") {
      return run_doctor_command(argc, argv);
    }
    if (command == "selftest") {
      return run_selftest_command(argc, argv);
    }
    if (command == "capabilities") {
      return run_capabilities_command(argc, argv);
    }
  } catch (const std::exception &error) {
    std::cerr << "ebpf-tv: error: " << error.what() << "\n";
    return 1;
  }
  usage_error("unknown command " + command);
}
