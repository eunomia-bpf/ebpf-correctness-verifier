#include "raw_program_loader.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <string>
#include <unordered_map>
#include <vector>

using namespace std;

namespace {

struct bpf_insn {
  uint8_t opcode;
  uint8_t dst_reg : 4;
  uint8_t src_reg : 4;
  short off;
  int imm;
};

static inline void ltrim(string& s) {
  s.erase(s.begin(), find_if(s.begin(), s.end(), [](int ch) {
            return !isspace(ch);
          }));
}

static inline void rtrim(string& s) {
  s.erase(find_if(s.rbegin(), s.rend(), [](int ch) {
            return !isspace(ch);
          }).base(),
          s.end());
}

static inline void trim(string& s) {
  ltrim(s);
  rtrim(s);
}

void parse_attrs(unordered_map<string, int>& attrs, string line) {
  attrs.clear();
  int open_brace_idx = line.find("{");
  int close_brace_idx = line.find("}");
  string attr_str(line.substr(open_brace_idx + 2, close_brace_idx - 2));
  size_t comma_pos = 0;

  while ((comma_pos = attr_str.find(',')) != string::npos) {
    string assignment = attr_str.substr(0, comma_pos);
    size_t assign_pos = 0;
    if ((assign_pos = assignment.find('=')) != string::npos) {
      string name = assignment.substr(0, assign_pos);
      string value_str = assignment.substr(assign_pos + 1, assignment.size() - 1);
      trim(value_str);
      int value = atoi(&value_str[0]);
      trim(name);
      attrs[name] = value;
    }
    attr_str.erase(0, comma_pos + 1);
  }
}

int extract_pgm_input_type(string line) {
  unordered_map<string, int> attrs;
  parse_attrs(attrs, line);
  return attrs["pgm_input_type"];
}

int extract_max_pkt_sz(string line) {
  unordered_map<string, int> attrs;
  parse_attrs(attrs, line);
  return attrs["max_pkt_sz"];
}

map_attr extract_attrs_from_map(string line) {
  unordered_map<string, int> attrs;
  parse_attrs(attrs, line);
  int kernel_map_type = attrs["type"];
  if (kernel_map_type == 0 || attrs["max_entries"] == 0) {
    throw string("map record has zero fields");
  }
  bool key_value_required = kernel_map_type != BPF_MAP_TYPE_RINGBUF;
  if (key_value_required &&
      (attrs["key_size"] == 0 || attrs["value_size"] == 0)) {
    throw string("map record has zero fields");
  }
  int map_type = MAP_TYPE_default;
  if (kernel_map_type == BPF_MAP_TYPE_HASH ||
      kernel_map_type == BPF_MAP_TYPE_PERCPU_HASH ||
      kernel_map_type == BPF_MAP_TYPE_LRU_HASH ||
      kernel_map_type == BPF_MAP_TYPE_LRU_PERCPU_HASH) {
    map_type = MAP_TYPE_hash;
  } else if (kernel_map_type == BPF_MAP_TYPE_ARRAY ||
             kernel_map_type == BPF_MAP_TYPE_PERCPU_ARRAY) {
    map_type = MAP_TYPE_array;
  } else if (kernel_map_type == BPF_MAP_TYPE_PROG_ARRAY) {
    map_type = MAP_TYPE_prog_array;
  } else if (kernel_map_type == BPF_MAP_TYPE_STACK_TRACE) {
    map_type = MAP_TYPE_stack_trace;
  } else if (kernel_map_type == BPF_MAP_TYPE_CGROUP_ARRAY) {
    map_type = MAP_TYPE_cgroup_array;
  } else if (kernel_map_type == BPF_MAP_TYPE_PERF_EVENT_ARRAY) {
    map_type = MAP_TYPE_perf_event_array;
  } else if (kernel_map_type == BPF_MAP_TYPE_RINGBUF) {
    map_type = MAP_TYPE_ringbuf;
  } else {
    throw string("unsupported map type: " + to_string(kernel_map_type));
  }
  return map_attr(attrs["key_size"] * NUM_BYTE_BITS,
                  attrs["value_size"] * NUM_BYTE_BITS, attrs["max_entries"],
                  map_type, kernel_map_type);
}

void read_desc(const char* desc_file) {
  FILE* fp = fopen(desc_file, "r");
  char* line = nullptr;
  size_t len = 0;

  if (fp == nullptr) {
    cerr << "Error: BPF description file could not be opened" << endl;
    exit(1);
  }

  int count = 0;
  while (getline(&line, &len, fp) != -1) {
    string str(line);
    if (count == 0) {
      int n = extract_pgm_input_type(str);
      cout << "program input type set as " << n << endl;
      mem_t::set_pgm_input_type(n);
    } else if (count == 1) {
      int n = extract_max_pkt_sz(str);
      cout << "maximum packet size set as " << n << " bytes" << endl;
      mem_t::set_pkt_sz(n);
      if (mem_t::get_pgm_input_type() == PGM_INPUT_skb) {
        mem_t::set_skb_max_sz(n);
      }
    }
    count++;
  }
  fclose(fp);
}

void read_maps(const char* map_file) {
  FILE* fp = fopen(map_file, "r");
  char* line = nullptr;
  size_t len = 0;

  if (fp == nullptr) {
    cerr << "Error: BPF map file could not be opened" << endl;
    exit(1);
  }

  while (getline(&line, &len, fp) != -1) {
    string str(line);
    map_attr mp = extract_attrs_from_map(str);
    cout << "add map "
         << "k_sz: " << mp.key_sz / NUM_BYTE_BITS << " bytes, "
         << "v_sz: " << mp.val_sz / NUM_BYTE_BITS << " bytes, "
         << "max_num: " << mp.max_entries << ", "
         << "type: " << mp.map_type << endl;
    mem_t::add_map(mp);
  }
  fclose(fp);
}

unsigned int count_symbolic_u32_slots(inst* program, int length) {
  unsigned int n_randoms_u32 = 0;
  for (int i = 0; i < length; i++) {
    if (program[i]._opcode == CALL) {
      n_randoms_u32 += bpf_helper_symbolic_u32_slots(program[i]._imm);
    }
  }
  return n_randoms_u32;
}

void validate_bounded_memory_helpers(inst* program, int length) {
  static constexpr uint64_t task_comm_len = 16;
  static constexpr uint64_t probe_read_modeled_len = 4;
  static constexpr uint64_t copy_from_user_modeled_len = 4;
  static constexpr uint64_t probe_read_str_max_len = 16;
  static constexpr uint64_t get_stack_max_len = 16;
  static constexpr uint64_t get_branch_snapshot_max_len = 16;
  static constexpr uint64_t read_branch_records_entry_len = 24;
  static constexpr uint64_t pidns_info_len = 8;
  static constexpr uint64_t perf_event_value_len = 24;
  static constexpr uint64_t csum_diff_identity_len = 0;
  static constexpr uint64_t csum_diff_modeled_word_len = 4;
  static constexpr uint64_t skb_load_bytes_max_len = 16;
  static constexpr uint64_t skb_load_bytes_relative_max_len = 16;
  static constexpr uint64_t skb_load_bytes_relative_start_mac = 0;
  static constexpr uint64_t skb_store_bytes_max_len = 16;
  static constexpr uint64_t xdp_load_bytes_max_len = 16;
  static constexpr uint64_t xdp_store_bytes_max_len = 16;
  static constexpr uint64_t map_update_max_supported_flag = 2;
  static constexpr uint64_t ringbuf_query_max_supported_flag = 3;
  bool has_const[NUM_REGS] = {};
  uint64_t const_val[NUM_REGS] = {};
  bool has_original_ctx[NUM_REGS] = {};
  has_original_ctx[1] = true;

  auto clear_dst = [&](int reg) {
    if (reg >= 0 && reg < NUM_REGS) {
      has_const[reg] = false;
      const_val[reg] = 0;
      has_original_ctx[reg] = false;
    }
  };

  auto kernel_map_type_supports_key_value_helpers = [](unsigned int map_type) {
    return map_type == BPF_MAP_TYPE_HASH ||
           map_type == BPF_MAP_TYPE_ARRAY ||
           map_type == BPF_MAP_TYPE_PERCPU_HASH ||
           map_type == BPF_MAP_TYPE_PERCPU_ARRAY ||
           map_type == BPF_MAP_TYPE_LRU_HASH ||
           map_type == BPF_MAP_TYPE_LRU_PERCPU_HASH;
  };

  auto perf_event_read_flags_supported = [](uint64_t flags, uint64_t map_id) {
    return flags == BPF_F_CURRENT_CPU || flags < mem_t::map_max_entries(map_id);
  };

  for (int i = 0; i < length; i++) {
    inst& insn = program[i];
    switch (insn._opcode) {
      case MOV64XC:
      case MOV32XC:
        has_const[insn._dst_reg] = true;
        const_val[insn._dst_reg] = static_cast<uint32_t>(insn._imm);
        has_original_ctx[insn._dst_reg] = false;
        break;
      case MOV64XY:
      case MOV32XY:
        has_const[insn._dst_reg] = has_const[insn._src_reg];
        const_val[insn._dst_reg] = const_val[insn._src_reg];
        has_original_ctx[insn._dst_reg] = has_original_ctx[insn._src_reg];
        break;
      case ADD64XC:
      case ADD32XC:
        if (has_const[insn._dst_reg]) {
          const_val[insn._dst_reg] += static_cast<int64_t>(insn._imm);
        }
        has_original_ctx[insn._dst_reg] = false;
        break;
      case LDDW:
        has_const[insn._dst_reg] = true;
        const_val[insn._dst_reg] = static_cast<uint32_t>(insn._imm);
        has_original_ctx[insn._dst_reg] = false;
        break;
      case CALL:
        if (insn._imm == BPF_FUNC_map_lookup_elem ||
            insn._imm == BPF_FUNC_map_delete_elem) {
          if (!has_const[1] || const_val[1] >= mem_t::maps_number() ||
              !kernel_map_type_supports_key_value_helpers(
                  mem_t::map_kernel_type(const_val[1]))) {
            throw string("unsupported " + inst::func_to_str(insn._imm) +
                         " map; expected statically visible key/value map");
          }
        } else if (insn._imm == BPF_FUNC_map_update_elem) {
          if (!has_const[1] || const_val[1] >= mem_t::maps_number() ||
              !kernel_map_type_supports_key_value_helpers(
                  mem_t::map_kernel_type(const_val[1]))) {
            throw string("unsupported bpf_map_update_elem map; expected statically visible key/value map");
          }
          if (!has_const[4] || const_val[4] > map_update_max_supported_flag) {
            throw string("unsupported bpf_map_update_elem flags; expected constant BPF_ANY, BPF_NOEXIST, or BPF_EXIST");
          }
        } else if (insn._imm == BPF_FUNC_get_current_comm) {
          if (!has_const[2] || const_val[2] == 0 || const_val[2] > task_comm_len) {
            throw string("unsupported bpf_get_current_comm size; expected constant 1..16");
          }
        } else if (bpf_helper_is_probe_read(insn._imm)) {
          if (!has_const[2] || const_val[2] != probe_read_modeled_len) {
            throw string("unsupported bpf_probe_read size; expected constant 4");
          }
        } else if (bpf_helper_is_copy_from_user(insn._imm)) {
          if (!has_const[2] || const_val[2] != copy_from_user_modeled_len) {
            throw string("unsupported bpf_copy_from_user size; expected constant 4");
          }
        } else if (bpf_helper_is_probe_read_str(insn._imm)) {
          if (!has_const[2] || const_val[2] == 0 ||
              const_val[2] > probe_read_str_max_len) {
            throw string("unsupported bpf_probe_read_str size; expected constant 1..16");
          }
        } else if (bpf_helper_is_get_stack(insn._imm)) {
          if (!has_original_ctx[1]) {
            throw string("unsupported BPF_FUNC_get_stack ctx; expected original context argument");
          }
          if (!has_const[3] || const_val[3] == 0 ||
              const_val[3] > get_stack_max_len) {
            throw string("unsupported bpf_get_stack size; expected constant 1..16");
          }
          if (!has_const[4] || const_val[4] != 0) {
            throw string("unsupported bpf_get_stack flags; expected constant 0");
          }
        } else if (bpf_helper_is_get_branch_snapshot(insn._imm)) {
          if (!has_const[2] || const_val[2] == 0 ||
              const_val[2] > get_branch_snapshot_max_len) {
            throw string("unsupported bpf_get_branch_snapshot size; expected constant 1..16");
          }
          if (!has_const[3] || const_val[3] != 0) {
            throw string("unsupported bpf_get_branch_snapshot flags; expected constant 0");
          }
        } else if (bpf_helper_is_get_func_ret(insn._imm)) {
          if (!has_original_ctx[1]) {
            throw string("unsupported BPF_FUNC_get_func_ret ctx; expected original context argument");
          }
        } else if (bpf_helper_is_get_func_arg(insn._imm)) {
          if (!has_original_ctx[1]) {
            throw string("unsupported BPF_FUNC_get_func_arg ctx; expected original context argument");
          }
          if (!has_const[2] || const_val[2] != 0) {
            throw string("unsupported bpf_get_func_arg n; expected constant 0");
          }
        } else if (bpf_helper_is_read_branch_records(insn._imm)) {
          if (!has_original_ctx[1]) {
            throw string("unsupported BPF_FUNC_read_branch_records ctx; expected original context argument");
          }
          if (!has_const[3] ||
              const_val[3] != read_branch_records_entry_len) {
            throw string("unsupported bpf_read_branch_records size; expected constant single 24-byte branch entry");
          }
          if (!has_const[4] || const_val[4] != 0) {
            throw string("unsupported bpf_read_branch_records flags; expected constant 0");
          }
        } else if (bpf_helper_is_get_ns_current_pid_tgid(insn._imm)) {
          if (!has_const[1] || const_val[1] != 0) {
            throw string("unsupported bpf_get_ns_current_pid_tgid dev; expected constant 0");
          }
          if (!has_const[2] || const_val[2] != 0) {
            throw string("unsupported bpf_get_ns_current_pid_tgid ino; expected constant 0");
          }
          if (!has_const[4] || const_val[4] != pidns_info_len) {
            throw string("unsupported bpf_get_ns_current_pid_tgid size; expected constant 8-byte bpf_pidns_info");
          }
        } else if (bpf_helper_is_get_stackid(insn._imm)) {
          if (!has_original_ctx[1]) {
            throw string("unsupported BPF_FUNC_get_stackid ctx; expected original context argument");
          }
          if (!has_const[2] || const_val[2] >= mem_t::maps_number() ||
              mem_t::map_kernel_type(const_val[2]) != BPF_MAP_TYPE_STACK_TRACE) {
            throw string("unsupported bpf_get_stackid map; expected statically visible stack trace map");
          }
          if (!has_const[3] || const_val[3] != 0) {
            throw string("unsupported bpf_get_stackid flags; expected constant 0");
          }
        } else if (bpf_helper_is_skb_under_cgroup(insn._imm)) {
          if (!has_original_ctx[1]) {
            throw string("unsupported BPF_FUNC_skb_under_cgroup ctx; expected original context argument");
          }
          if (!has_const[2] || const_val[2] >= mem_t::maps_number() ||
              mem_t::map_kernel_type(const_val[2]) != BPF_MAP_TYPE_CGROUP_ARRAY) {
            throw string("unsupported bpf_skb_under_cgroup map; expected statically visible cgroup-array map");
          }
          if (!has_const[3] || const_val[3] >= mem_t::map_max_entries(const_val[2])) {
            throw string("unsupported bpf_skb_under_cgroup index; expected constant in-bounds index");
          }
        } else if (bpf_helper_is_current_task_under_cgroup(insn._imm)) {
          if (!has_const[1] || const_val[1] >= mem_t::maps_number() ||
              mem_t::map_kernel_type(const_val[1]) != BPF_MAP_TYPE_CGROUP_ARRAY) {
            throw string("unsupported bpf_current_task_under_cgroup map; expected statically visible cgroup-array map");
          }
          if (!has_const[2] || const_val[2] >= mem_t::map_max_entries(const_val[1])) {
            throw string("unsupported bpf_current_task_under_cgroup index; expected constant in-bounds index");
          }
        } else if (insn._imm == BPF_FUNC_tail_call) {
          if (!has_original_ctx[1]) {
            throw string("unsupported BPF_FUNC_tail_call ctx; expected original context argument");
          }
          if (!has_const[2] || const_val[2] >= mem_t::maps_number() ||
              mem_t::map_kernel_type(const_val[2]) != BPF_MAP_TYPE_PROG_ARRAY) {
            throw string("unsupported BPF_FUNC_tail_call map; expected statically visible prog-array map");
          }
          if (!has_const[3] || const_val[3] >= mem_t::map_max_entries(const_val[2])) {
            throw string("unsupported bpf_tail_call index; expected constant in-bounds index");
          }
        } else if (bpf_helper_is_csum_diff(insn._imm)) {
          if (!has_const[2] ||
              (const_val[2] != csum_diff_identity_len &&
               const_val[2] != csum_diff_modeled_word_len) ||
              !has_const[4] ||
              (const_val[4] != csum_diff_identity_len &&
               const_val[4] != csum_diff_modeled_word_len)) {
            throw string("unsupported bpf_csum_diff size; expected constant 0 or 4-byte from/to buffers");
          }
          if ((const_val[2] == csum_diff_modeled_word_len &&
               has_const[1] && const_val[1] == 0) ||
              (const_val[4] == csum_diff_modeled_word_len &&
               has_const[3] && const_val[3] == 0)) {
            throw string("unsupported bpf_csum_diff source pointer; expected modeled memory for 4-byte buffers");
          }
        } else if (bpf_helper_is_skb_load_bytes(insn._imm)) {
          if (!has_original_ctx[1]) {
            throw string("unsupported BPF_FUNC_skb_load_bytes ctx; expected original context argument");
          }
          if (!has_const[2]) {
            throw string("unsupported bpf_skb_load_bytes offset; expected constant offset");
          }
          if (!has_const[4] || const_val[4] == 0 ||
              const_val[4] > skb_load_bytes_max_len) {
            throw string("unsupported bpf_skb_load_bytes len; expected constant 1..16");
          }
          if (mem_t::_layout._skb_max_sz == 0 ||
              const_val[2] > UINT64_MAX - const_val[4] ||
              const_val[2] + const_val[4] > mem_t::_layout._skb_max_sz) {
            throw string("unsupported bpf_skb_load_bytes range; expected in-packet constant range");
          }
        } else if (bpf_helper_is_skb_load_bytes_relative(insn._imm)) {
          if (!has_original_ctx[1]) {
            throw string("unsupported BPF_FUNC_skb_load_bytes_relative ctx; expected original context argument");
          }
          if (!has_const[2]) {
            throw string("unsupported bpf_skb_load_bytes_relative offset; expected constant offset");
          }
          if (!has_const[4] || const_val[4] == 0 ||
              const_val[4] > skb_load_bytes_relative_max_len) {
            throw string("unsupported bpf_skb_load_bytes_relative len; expected constant 1..16");
          }
          if (!has_const[5] ||
              const_val[5] != skb_load_bytes_relative_start_mac) {
            throw string("unsupported bpf_skb_load_bytes_relative start_header; expected BPF_HDR_START_MAC");
          }
          if (mem_t::_layout._skb_max_sz == 0 ||
              const_val[2] > UINT64_MAX - const_val[4] ||
              const_val[2] + const_val[4] > mem_t::_layout._skb_max_sz) {
            throw string("unsupported bpf_skb_load_bytes_relative range; expected in-packet constant range");
          }
        } else if (bpf_helper_is_skb_store_bytes(insn._imm)) {
          if (!has_original_ctx[1]) {
            throw string("unsupported BPF_FUNC_skb_store_bytes ctx; expected original context argument");
          }
          if (!has_const[2]) {
            throw string("unsupported bpf_skb_store_bytes offset; expected constant offset");
          }
          if (!has_const[4] || const_val[4] == 0 ||
              const_val[4] > skb_store_bytes_max_len) {
            throw string("unsupported bpf_skb_store_bytes len; expected constant 1..16");
          }
          if (!has_const[5] || const_val[5] != 0) {
            throw string("unsupported bpf_skb_store_bytes flags; expected constant 0");
          }
          if (mem_t::_layout._skb_max_sz == 0 ||
              const_val[2] > UINT64_MAX - const_val[4] ||
              const_val[2] + const_val[4] > mem_t::_layout._skb_max_sz) {
            throw string("unsupported bpf_skb_store_bytes range; expected in-packet constant range");
          }
        } else if (bpf_helper_is_xdp_load_bytes(insn._imm)) {
          if (!has_original_ctx[1]) {
            throw string("unsupported BPF_FUNC_xdp_load_bytes ctx; expected original context argument");
          }
          if (!has_const[2]) {
            throw string("unsupported bpf_xdp_load_bytes offset; expected constant offset");
          }
          if (!has_const[4] || const_val[4] == 0 ||
              const_val[4] > xdp_load_bytes_max_len) {
            throw string("unsupported bpf_xdp_load_bytes len; expected constant 1..16");
          }
          if (mem_t::_layout._pkt_sz == 0 ||
              const_val[2] > UINT64_MAX - const_val[4] ||
              const_val[2] + const_val[4] > mem_t::_layout._pkt_sz) {
            throw string("unsupported bpf_xdp_load_bytes range; expected in-packet constant range");
          }
        } else if (bpf_helper_is_xdp_store_bytes(insn._imm)) {
          if (!has_original_ctx[1]) {
            throw string("unsupported BPF_FUNC_xdp_store_bytes ctx; expected original context argument");
          }
          if (!has_const[2]) {
            throw string("unsupported bpf_xdp_store_bytes offset; expected constant offset");
          }
          if (!has_const[4] || const_val[4] == 0 ||
              const_val[4] > xdp_store_bytes_max_len) {
            throw string("unsupported bpf_xdp_store_bytes len; expected constant 1..16");
          }
          if (mem_t::_layout._pkt_sz == 0 ||
              const_val[2] > UINT64_MAX - const_val[4] ||
              const_val[2] + const_val[4] > mem_t::_layout._pkt_sz) {
            throw string("unsupported bpf_xdp_store_bytes range; expected in-packet constant range");
          }
        } else if (insn._imm == BPF_FUNC_map_lookup_percpu_elem) {
          if (!has_const[1] || const_val[1] >= mem_t::maps_number() ||
              !bpf_map_type_is_percpu(mem_t::map_kernel_type(const_val[1]))) {
            throw string("unsupported bpf_map_lookup_percpu_elem map; expected statically visible per-CPU map");
          }
          if (!has_const[3] || const_val[3] != 0) {
            throw string("unsupported bpf_map_lookup_percpu_elem cpu; expected constant 0");
          }
        } else if (bpf_helper_is_ringbuf_query(insn._imm)) {
          if (!has_const[1] || const_val[1] >= mem_t::maps_number() ||
              mem_t::map_kernel_type(const_val[1]) != BPF_MAP_TYPE_RINGBUF) {
            throw string("unsupported BPF_FUNC_ringbuf_query map; expected statically visible ringbuf map");
          }
          if (!has_const[2] ||
              const_val[2] > ringbuf_query_max_supported_flag) {
            throw string("unsupported bpf_ringbuf_query flags; expected constant BPF_RB_* query flag");
          }
        } else if (bpf_helper_is_perf_event_read(insn._imm)) {
          if (!has_const[1] || const_val[1] >= mem_t::maps_number() ||
              mem_t::map_kernel_type(const_val[1]) != BPF_MAP_TYPE_PERF_EVENT_ARRAY) {
            throw string("unsupported BPF_FUNC_perf_event_read map; expected statically visible perf-event array map");
          }
          if (!has_const[2] ||
              !perf_event_read_flags_supported(const_val[2], const_val[1])) {
            throw string("unsupported bpf_perf_event_read flags; expected constant in-bounds index or BPF_F_CURRENT_CPU");
          }
        } else if (bpf_helper_is_perf_event_read_value(insn._imm)) {
          if (!has_const[1] || const_val[1] >= mem_t::maps_number() ||
              mem_t::map_kernel_type(const_val[1]) != BPF_MAP_TYPE_PERF_EVENT_ARRAY) {
            throw string("unsupported BPF_FUNC_perf_event_read_value map; expected statically visible perf-event array map");
          }
          if (!has_const[2] ||
              !perf_event_read_flags_supported(const_val[2], const_val[1])) {
            throw string("unsupported bpf_perf_event_read_value flags; expected constant in-bounds index or BPF_F_CURRENT_CPU");
          }
          if (!has_const[4] || const_val[4] != perf_event_value_len) {
            throw string("unsupported bpf_perf_event_read_value size; expected constant 24-byte bpf_perf_event_value");
          }
        } else if (bpf_helper_is_perf_prog_read_value(insn._imm)) {
          if (!has_original_ctx[1]) {
            throw string("unsupported BPF_FUNC_perf_prog_read_value ctx; expected original context argument");
          }
          if (!has_const[3] || const_val[3] != perf_event_value_len) {
            throw string("unsupported bpf_perf_prog_read_value size; expected constant 24-byte bpf_perf_event_value");
          }
        } else if (insn._imm == BPF_FUNC_get_current_ancestor_cgroup_id) {
          if (!has_const[1] || const_val[1] != 0) {
            throw string("unsupported bpf_get_current_ancestor_cgroup_id ancestor_level; expected constant 0");
          }
        } else if (bpf_helper_is_skb_ancestor_cgroup_id(insn._imm) ||
                   bpf_helper_is_sk_ancestor_cgroup_id(insn._imm)) {
          if (!has_original_ctx[1]) {
            throw string("unsupported " + inst::func_to_str(insn._imm) + " ctx; expected original context argument");
          }
          if (!has_const[2] || const_val[2] != 0) {
            throw string("unsupported " + inst::func_to_str(insn._imm) + " ancestor_level; expected constant 0");
          }
        } else if (bpf_helper_returns_ctx_symbolic_u64(insn._imm) ||
                   bpf_helper_returns_ctx_symbolic_u32(insn._imm)) {
          if (!has_original_ctx[1]) {
            throw string("unsupported " + inst::func_to_str(insn._imm) + " ctx; expected original context argument");
          }
        }
        clear_dst(0);
        break;
      default:
        if (inst::is_valid_opcode(insn._opcode) &&
            (insn.get_opcode_type() == OP_OTHERS || insn.get_opcode_type() == OP_LD)) {
          clear_dst(insn._dst_reg);
        }
        break;
    }
  }
}

void disable_packet_random_values_for_ldindh(inst* program, int length) {
  for (int i = 0; i < length; i++) {
    if (program[i]._opcode == LDINDH) {
      mem_t::_layout._enable_pkt_random_val = false;
      return;
    }
  }
}

void setup_program_pair(inst* old_program, int old_len, inst* new_program, int new_len) {
  if (!smt_var::is_win) {
    inst::max_prog_len = old_len;
    init_sample_range(old_program, old_len);
    inst::max_prog_len = new_len;
    init_sample_range(new_program, new_len);
  }
  validate_bounded_memory_helpers(old_program, old_len);
  validate_bounded_memory_helpers(new_program, new_len);
  unsigned int n_randoms_u32 = max(count_symbolic_u32_slots(old_program, old_len),
                                  count_symbolic_u32_slots(new_program, new_len));
  mem_t::_layout._n_randoms_u32 = n_randoms_u32;
  disable_packet_random_values_for_ldindh(old_program, old_len);
  disable_packet_random_values_for_ldindh(new_program, new_len);
  smt_var::init_static_variables();
  inst::init_runtime();
}

void setup_program(inst** program) {
  setup_program_pair(*program, inst::max_prog_len, *program, inst::max_prog_len);
}

}  // namespace

void read_raw_insns(inst** program, const char* insn_file) {
  FILE* fp = fopen(insn_file, "r");
  if (fp == nullptr) {
    cerr << "Error: BPF bytecode file could not be opened" << endl;
    exit(1);
  }

  vector<inst> insn_vec;
  bpf_insn input;
  while (fread(&input, sizeof(bpf_insn), 1, fp)) {
    inst curr_inst(static_cast<int>(input.opcode),
                   static_cast<int32_t>(input.src_reg),
                   static_cast<int32_t>(input.dst_reg),
                   static_cast<int16_t>(input.off),
                   static_cast<int32_t>(input.imm));
    insn_vec.push_back(curr_inst);
  }

  *program = new inst[insn_vec.size()];
  for (int i = 0; i < static_cast<int>(insn_vec.size()); i++) {
    (*program)[i] = insn_vec[i];
  }
  fclose(fp);
  inst::max_prog_len = insn_vec.size();
  cout << "inst:max_prog_len set as " << insn_vec.size() << endl;
}

void init_raw_program_from_file(inst** program, const char* insn_file,
                                const char* map_file, const char* desc_file) {
  read_raw_insns(program, insn_file);
  read_maps(map_file);
  read_desc(desc_file);
  setup_program(program);
}

void init_raw_program_pair_from_files(inst** old_program, inst** new_program,
                                      const char* old_insn_file,
                                      const char* new_insn_file,
                                      const char* map_file,
                                      const char* desc_file,
                                      int* old_len, int* new_len) {
  read_raw_insns(old_program, old_insn_file);
  *old_len = inst::max_prog_len;
  read_raw_insns(new_program, new_insn_file);
  *new_len = inst::max_prog_len;
  read_maps(map_file);
  read_desc(desc_file);
  setup_program_pair(*old_program, *old_len, *new_program, *new_len);
  inst::max_prog_len = *old_len;
}
