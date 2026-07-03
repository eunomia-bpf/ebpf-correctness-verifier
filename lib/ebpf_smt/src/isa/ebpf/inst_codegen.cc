#include "inst_codegen.h"

#include <cstring>

using namespace std;

default_random_engine gen_codegen;
uniform_real_distribution<double> unidist_codegen(0.0, 1.0);

z3::expr latest_write_element(int idx, vector<z3::expr>& is_valid_list, vector<z3::expr>& x);
z3::expr addr_in_addrs(z3::expr a, vector<z3::expr>& is_valid_list, vector<z3::expr>& x);
z3::expr addr_in_addrs_map_mem(z3::expr& a, vector<z3::expr>& is_valid_list, vector<z3::expr>& x);
z3::expr key_not_found_after_idx(z3::expr key, int idx, smt_map_wt& m_wt);
z3::expr key_not_in_map_wt(z3::expr k, smt_map_wt& m_wt, smt_var& sv, bool same_pgms = false, unsigned int block = 0);
uint64_t compute_tail_call_helper(uint64_t ctx_ptr, uint64_t map_id, uint64_t index, prog_state& ps);
uint64_t compute_map_lookup_percpu_helper(int addr_map, uint64_t addr_k, uint64_t cpu,
                                          prog_state& ps, simu_real& sr, bool chk_safety);
uint64_t compute_current_ancestor_cgroup_id_helper(uint64_t ancestor_level,
                                                   prog_state& ps);
uint64_t compute_skb_ancestor_cgroup_id_helper(uint64_t ctx,
                                               uint64_t ancestor_level,
                                               prog_state& ps,
                                               const string& helper_name);
uint64_t compute_ctx_symbolic_u64_helper(uint64_t ctx, prog_state& ps,
                                         const string& helper_name);
uint64_t compute_ctx_symbolic_u32_helper(uint64_t ctx, prog_state& ps,
                                         const string& helper_name);
uint64_t compute_symbolic_u32_helper(prog_state& ps);
uint64_t compute_symbolic_u64_helper(prog_state& ps);
uint64_t compute_get_current_comm_helper(uint64_t buf, uint64_t size, prog_state& ps,
                                         simu_real& sr, bool chk_safety);
uint64_t compute_probe_read_helper(uint64_t dst, uint64_t size, uint64_t unsafe_ptr,
                                   prog_state& ps, simu_real& sr, bool chk_safety);
uint64_t compute_probe_read_str_helper(uint64_t dst, uint64_t size, uint64_t unsafe_ptr,
                                       prog_state& ps, simu_real& sr, bool chk_safety);
uint64_t compute_get_stack_helper(uint64_t ctx, uint64_t dst, uint64_t size,
                                  uint64_t flags, prog_state& ps,
                                  simu_real& sr, bool chk_safety);
uint64_t compute_get_branch_snapshot_helper(uint64_t entries, uint64_t size,
                                            uint64_t flags, prog_state& ps,
                                            simu_real& sr, bool chk_safety);
uint64_t compute_get_func_arg_helper(uint64_t ctx, uint64_t n, uint64_t value,
                                     prog_state& ps, simu_real& sr,
                                     bool chk_safety);
uint64_t compute_get_func_ret_helper(uint64_t ctx, uint64_t value,
                                     prog_state& ps, simu_real& sr,
                                     bool chk_safety);
uint64_t compute_read_branch_records_helper(uint64_t ctx, uint64_t buf,
                                            uint64_t size, uint64_t flags,
                                            prog_state& ps, simu_real& sr,
                                            bool chk_safety);
uint64_t compute_get_ns_current_pid_tgid_helper(uint64_t dev, uint64_t ino,
                                                uint64_t nsdata,
                                                uint64_t size, prog_state& ps,
                                                simu_real& sr,
                                                bool chk_safety);
uint64_t compute_skb_under_cgroup_helper(uint64_t ctx, uint64_t map_id,
                                         uint64_t index, prog_state& ps);
uint64_t compute_current_task_under_cgroup_helper(uint64_t map_id,
                                                  uint64_t index,
                                                  prog_state& ps);
uint64_t compute_get_stackid_helper(uint64_t ctx, uint64_t map_id,
                                    uint64_t flags, prog_state& ps);
uint64_t compute_ringbuf_query_helper(uint64_t map_id, uint64_t flags,
                                      prog_state& ps);
uint64_t compute_perf_event_read_helper(uint64_t map_id, uint64_t flags,
                                        prog_state& ps);
uint64_t compute_perf_event_read_value_helper(uint64_t map_id, uint64_t flags,
                                              uint64_t buf, uint64_t size,
                                              prog_state& ps, simu_real& sr,
                                              bool chk_safety);
uint64_t compute_perf_prog_read_value_helper(uint64_t ctx, uint64_t buf,
                                             uint64_t size, prog_state& ps,
                                             simu_real& sr,
                                             bool chk_safety);
uint64_t compute_csum_diff_helper(uint64_t from, uint64_t from_size,
                                  uint64_t to, uint64_t to_size,
                                  uint64_t seed, prog_state& ps,
                                  simu_real& sr, bool chk_safety);
uint64_t compute_skb_load_bytes_helper(uint64_t ctx, uint64_t offset, uint64_t dst,
                                       uint64_t len, prog_state& ps,
                                       simu_real& sr, bool chk_safety);
uint64_t compute_skb_load_bytes_relative_helper(uint64_t ctx, uint64_t offset,
                                                uint64_t dst, uint64_t len,
                                                uint64_t start_header,
                                                prog_state& ps, simu_real& sr,
                                                bool chk_safety);
uint64_t compute_skb_store_bytes_helper(uint64_t ctx, uint64_t offset, uint64_t src,
                                        uint64_t len, uint64_t flags,
                                        prog_state& ps, simu_real& sr,
                                        bool chk_safety);
uint64_t compute_xdp_load_bytes_helper(uint64_t ctx, uint64_t offset, uint64_t dst,
                                       uint64_t len, prog_state& ps,
                                       simu_real& sr, bool chk_safety);
uint64_t compute_xdp_store_bytes_helper(uint64_t ctx, uint64_t offset, uint64_t src,
                                        uint64_t len, prog_state& ps,
                                        simu_real& sr, bool chk_safety);
int reg_ptr_type_2_mem_table_type(int reg_type);
int mem_table_type_2_reg_ptr_type(int mem_table_type);
z3::expr smt_array_mem_set_same_input(smt_var& sv1, smt_var& sv2, int mem_sz, int mem_table_type, int map_id = -1);
z3::expr predicate_ld_n_bytes(int n, z3::expr addr, smt_var& sv, z3::expr out,
                              unsigned int block, z3::expr cond,
                              bool enable_addr_off, bool is_win);

z3::expr predicate_symbolic_u32_helper(z3::expr out, smt_var&sv);
z3::expr predicate_symbolic_u64_helper(z3::expr out, smt_var& sv);
z3::expr predicate_map_lookup_percpu_helper(z3::expr addr_map, z3::expr addr_k, z3::expr cpu,
                                            z3::expr addr_map_v, smt_var& sv,
                                            unsigned int block, bool enable_addr_off,
                                            bool is_win);
z3::expr predicate_current_ancestor_cgroup_id_helper(z3::expr ancestor_level,
                                                     z3::expr out, smt_var& sv);
z3::expr predicate_skb_ancestor_cgroup_id_helper(z3::expr ctx,
                                                 z3::expr ancestor_level,
                                                 z3::expr out, smt_var& sv);
z3::expr predicate_skb_under_cgroup_helper(z3::expr ctx, z3::expr addr_map,
                                           z3::expr index, z3::expr out,
                                           smt_var& sv);
z3::expr predicate_current_task_under_cgroup_helper(z3::expr addr_map,
                                                    z3::expr index,
                                                    z3::expr out,
                                                    smt_var& sv);
z3::expr predicate_ctx_symbolic_u64_helper(z3::expr ctx, z3::expr out,
                                           smt_var& sv);
z3::expr predicate_ctx_symbolic_u32_helper(z3::expr ctx, z3::expr out,
                                           smt_var& sv);
z3::expr predicate_get_current_comm_helper(z3::expr buf, z3::expr size, z3::expr out,
                                           smt_var& sv, unsigned int block,
                                           bool enable_addr_off);
z3::expr predicate_probe_read_helper(z3::expr dst, z3::expr size, z3::expr unsafe_ptr,
                                     z3::expr out, smt_var& sv, unsigned int block,
                                     bool enable_addr_off, bool is_win);
z3::expr predicate_probe_read_str_helper(z3::expr dst, z3::expr size, z3::expr out,
                                         smt_var& sv, unsigned int block,
                                         bool enable_addr_off);
z3::expr predicate_get_stack_helper(z3::expr ctx, z3::expr dst, z3::expr size,
                                    z3::expr flags, z3::expr out,
                                    smt_var& sv, unsigned int block,
                                    bool enable_addr_off);
z3::expr predicate_get_branch_snapshot_helper(z3::expr entries, z3::expr size,
                                              z3::expr flags, z3::expr out,
                                              smt_var& sv, unsigned int block,
                                              bool enable_addr_off);
z3::expr predicate_get_func_arg_helper(z3::expr ctx, z3::expr n, z3::expr value,
                                       z3::expr out, smt_var& sv,
                                       unsigned int block,
                                       bool enable_addr_off);
z3::expr predicate_get_func_ret_helper(z3::expr ctx, z3::expr value,
                                       z3::expr out, smt_var& sv,
                                       unsigned int block,
                                       bool enable_addr_off);
z3::expr predicate_read_branch_records_helper(z3::expr ctx, z3::expr buf,
                                              z3::expr size, z3::expr flags,
                                              z3::expr out, smt_var& sv,
                                              unsigned int block,
                                              bool enable_addr_off);
z3::expr predicate_get_ns_current_pid_tgid_helper(z3::expr dev, z3::expr ino,
                                                  z3::expr nsdata,
                                                  z3::expr size, z3::expr out,
                                                  smt_var& sv,
                                                  unsigned int block,
                                                  bool enable_addr_off);
z3::expr predicate_get_stackid_helper(z3::expr ctx, z3::expr addr_map,
                                      z3::expr flags, z3::expr out,
                                      smt_var& sv);
z3::expr predicate_ringbuf_query_helper(z3::expr addr_map, z3::expr flags,
                                        z3::expr out, smt_var& sv);
z3::expr predicate_perf_event_read_helper(z3::expr addr_map, z3::expr flags,
                                          z3::expr out, smt_var& sv);
z3::expr predicate_perf_event_read_value_helper(z3::expr addr_map,
                                                z3::expr flags, z3::expr buf,
                                                z3::expr size, z3::expr out,
                                                smt_var& sv,
                                                unsigned int block,
                                                bool enable_addr_off);
z3::expr predicate_perf_prog_read_value_helper(z3::expr ctx, z3::expr buf,
                                               z3::expr size, z3::expr out,
                                               smt_var& sv,
                                               unsigned int block,
                                               bool enable_addr_off);
z3::expr predicate_csum_diff_helper(z3::expr from, z3::expr from_size,
                                    z3::expr to, z3::expr to_size,
                                    z3::expr seed, z3::expr out,
                                    smt_var& sv, unsigned int block,
                                    bool enable_addr_off, bool is_win);
z3::expr predicate_skb_load_bytes_helper(z3::expr ctx, z3::expr offset,
                                         z3::expr dst, z3::expr len,
                                         z3::expr out, smt_var& sv,
                                         unsigned int block, bool enable_addr_off);
z3::expr predicate_skb_load_bytes_relative_helper(z3::expr ctx, z3::expr offset,
                                                  z3::expr dst, z3::expr len,
                                                  z3::expr start_header,
                                                  z3::expr out, smt_var& sv,
                                                  unsigned int block,
                                                  bool enable_addr_off);
z3::expr predicate_skb_store_bytes_helper(z3::expr ctx, z3::expr offset,
                                          z3::expr src, z3::expr len,
                                          z3::expr flags, z3::expr out,
                                          smt_var& sv, unsigned int block,
                                          bool enable_addr_off, bool is_win);
z3::expr predicate_xdp_load_bytes_helper(z3::expr ctx, z3::expr offset,
                                         z3::expr dst, z3::expr len,
                                         z3::expr out, smt_var& sv,
                                         unsigned int block, bool enable_addr_off);
z3::expr predicate_xdp_store_bytes_helper(z3::expr ctx, z3::expr offset,
                                          z3::expr src, z3::expr len,
                                          z3::expr out, smt_var& sv,
                                          unsigned int block,
                                          bool enable_addr_off, bool is_win);

static constexpr unsigned int TASK_COMM_LEN = 16;
static constexpr unsigned int PROBE_READ_MODELED_LEN = 4;
static constexpr unsigned int PROBE_READ_STR_MODELED_MAX_LEN = 16;
static constexpr unsigned int GET_STACK_MODELED_MAX_LEN = 16;
static constexpr unsigned int GET_BRANCH_SNAPSHOT_MODELED_MAX_LEN = 16;
static constexpr unsigned int READ_BRANCH_RECORDS_MODELED_ENTRY_LEN = 24;
static constexpr unsigned int GET_NS_CURRENT_PID_TGID_MODELED_LEN = 8;
static constexpr unsigned int PERF_EVENT_VALUE_MODELED_LEN = 24;
static constexpr unsigned int SKB_LOAD_BYTES_MODELED_MAX_LEN = 16;
static constexpr unsigned int SKB_LOAD_BYTES_RELATIVE_START_MAC = 0;
static constexpr unsigned int SKB_STORE_BYTES_MODELED_MAX_LEN = 16;
static constexpr unsigned int XDP_LOAD_BYTES_MODELED_MAX_LEN = 16;
static constexpr unsigned int XDP_STORE_BYTES_MODELED_MAX_LEN = 16;
static constexpr unsigned int CSUM_DIFF_MODELED_WORD_LEN = 4;
static const char* CSUM_DIFF_UNSUPPORTED_SIZE =
    "unsupported bpf_csum_diff size; expected constant 0 or 4-byte from/to buffers";

static bool csum_diff_size_is_modeled(uint64_t size) {
  return size == 0 || size == CSUM_DIFF_MODELED_WORD_LEN;
}

static uint32_t csum_diff_add_word32(uint32_t sum, uint32_t word) {
  return sum + (word & 0xffffU) + (word >> 16);
}

static z3::expr csum_diff_add_word32_expr(z3::expr sum, z3::expr word) {
  z3::expr zero16 = to_expr((uint64_t)0, 16);
  z3::expr low = z3::concat(zero16, word.extract(15, 0));
  z3::expr high = z3::concat(zero16, word.extract(31, 16));
  return sum + low + high;
}

static z3::expr predicate_ld_n_bytes_if_possible(int n, z3::expr addr,
                                                 smt_var& sv, z3::expr out,
                                                 unsigned int block,
                                                 z3::expr cond,
                                                 bool enable_addr_off,
                                                 bool is_win) {
  vector<int> ids;
  vector<mem_ptr_info> info_list;
  sv.mem_var.get_mem_ptr_info(ids, info_list, addr);
  if (ids.empty()) {
    // Zero-length csum_diff permits NULL source pointers.
    return !cond;
  }
  return predicate_ld_n_bytes(n, addr, sv, out, block, cond, enable_addr_off,
                              is_win);
}

uint64_t compute_helper_function(int func_id, uint64_t r1, uint64_t r2, uint64_t r3,
                                 uint64_t r4, uint64_t r5, simu_real& sr, prog_state& ps) {
  bool chk_safety = true;
  switch (func_id) {
    case BPF_FUNC_map_lookup_elem: ps.reg_safety_chk(0, vector<int> {1, 2}); return compute_map_lookup_helper(r1, r2, ps, sr, chk_safety);
    case BPF_FUNC_map_update_elem: ps.reg_safety_chk(0, vector<int> {1, 2, 3, 4}); return compute_map_update_helper(r1, r2, r3, r4, ps, sr, chk_safety);
    case BPF_FUNC_map_delete_elem: ps.reg_safety_chk(0, vector<int> {1, 2}); return compute_map_delete_helper(r1, r2, ps, sr, chk_safety);
    case BPF_FUNC_map_lookup_percpu_elem: ps.reg_safety_chk(0, vector<int> {1, 2, 3}); return compute_map_lookup_percpu_helper(r1, r2, r3, ps, sr, chk_safety);
    case BPF_FUNC_probe_read:
    case BPF_FUNC_probe_read_user:
    case BPF_FUNC_probe_read_kernel:
    case BPF_FUNC_copy_from_user:
      ps.reg_safety_chk(0, vector<int> {1, 2, 3});
      return compute_probe_read_helper(r1, r2, r3, ps, sr, chk_safety);
    case BPF_FUNC_probe_read_str:
    case BPF_FUNC_probe_read_user_str:
    case BPF_FUNC_probe_read_kernel_str:
      ps.reg_safety_chk(0, vector<int> {1, 2, 3});
      return compute_probe_read_str_helper(r1, r2, r3, ps, sr, chk_safety);
    case BPF_FUNC_get_stack:
      ps.reg_safety_chk(0, vector<int> {1, 2, 3, 4});
      return compute_get_stack_helper(r1, r2, r3, r4, ps, sr, chk_safety);
    case BPF_FUNC_get_branch_snapshot:
      ps.reg_safety_chk(0, vector<int> {1, 2, 3});
      return compute_get_branch_snapshot_helper(r1, r2, r3, ps, sr,
                                                chk_safety);
    case BPF_FUNC_get_func_arg:
      ps.reg_safety_chk(0, vector<int> {1, 2, 3});
      return compute_get_func_arg_helper(r1, r2, r3, ps, sr, chk_safety);
    case BPF_FUNC_get_func_ret:
      ps.reg_safety_chk(0, vector<int> {1, 2});
      return compute_get_func_ret_helper(r1, r2, ps, sr, chk_safety);
    case BPF_FUNC_read_branch_records:
      ps.reg_safety_chk(0, vector<int> {1, 2, 3, 4});
      return compute_read_branch_records_helper(r1, r2, r3, r4, ps, sr,
                                                chk_safety);
    case BPF_FUNC_get_ns_current_pid_tgid:
      ps.reg_safety_chk(0, vector<int> {1, 2, 3, 4});
      return compute_get_ns_current_pid_tgid_helper(r1, r2, r3, r4, ps, sr,
                                                    chk_safety);
    case BPF_FUNC_skb_under_cgroup:
      ps.reg_safety_chk(0, vector<int> {1, 2, 3});
      return compute_skb_under_cgroup_helper(r1, r2, r3, ps);
    case BPF_FUNC_current_task_under_cgroup:
      ps.reg_safety_chk(0, vector<int> {1, 2});
      return compute_current_task_under_cgroup_helper(r1, r2, ps);
    case BPF_FUNC_get_stackid:
      ps.reg_safety_chk(0, vector<int> {1, 2, 3});
      return compute_get_stackid_helper(r1, r2, r3, ps);
    case BPF_FUNC_ringbuf_query:
      ps.reg_safety_chk(0, vector<int> {1, 2});
      return compute_ringbuf_query_helper(r1, r2, ps);
    case BPF_FUNC_perf_event_read:
      ps.reg_safety_chk(0, vector<int> {1, 2});
      return compute_perf_event_read_helper(r1, r2, ps);
    case BPF_FUNC_perf_event_read_value:
      ps.reg_safety_chk(0, vector<int> {1, 2, 3, 4});
      return compute_perf_event_read_value_helper(r1, r2, r3, r4, ps, sr,
                                                  chk_safety);
    case BPF_FUNC_perf_prog_read_value:
      ps.reg_safety_chk(0, vector<int> {1, 2, 3});
      return compute_perf_prog_read_value_helper(r1, r2, r3, ps, sr,
                                                 chk_safety);
    case BPF_FUNC_csum_diff:
      ps.reg_safety_chk(0, vector<int> {1, 2, 3, 4, 5});
      return compute_csum_diff_helper(r1, r2, r3, r4, r5, ps, sr, chk_safety);
    case BPF_FUNC_tail_call: ps.reg_safety_chk(0, vector<int> {1, 2, 3}); return compute_tail_call_helper(r1, r2, r3, ps);
    case BPF_FUNC_get_current_comm: ps.reg_safety_chk(0, vector<int> {1, 2}); return compute_get_current_comm_helper(r1, r2, ps, sr, chk_safety);
    case BPF_FUNC_skb_load_bytes:
      ps.reg_safety_chk(0, vector<int> {1, 2, 3, 4});
      return compute_skb_load_bytes_helper(r1, r2, r3, r4, ps, sr, chk_safety);
    case BPF_FUNC_skb_load_bytes_relative:
      ps.reg_safety_chk(0, vector<int> {1, 2, 3, 4, 5});
      return compute_skb_load_bytes_relative_helper(r1, r2, r3, r4, r5, ps, sr,
                                                    chk_safety);
    case BPF_FUNC_skb_store_bytes:
      ps.reg_safety_chk(0, vector<int> {1, 2, 3, 4, 5});
      return compute_skb_store_bytes_helper(r1, r2, r3, r4, r5, ps, sr, chk_safety);
    case BPF_FUNC_xdp_load_bytes:
      ps.reg_safety_chk(0, vector<int> {1, 2, 3, 4});
      return compute_xdp_load_bytes_helper(r1, r2, r3, r4, ps, sr, chk_safety);
    case BPF_FUNC_xdp_store_bytes:
      ps.reg_safety_chk(0, vector<int> {1, 2, 3, 4});
      return compute_xdp_store_bytes_helper(r1, r2, r3, r4, ps, sr, chk_safety);
    case BPF_FUNC_get_current_ancestor_cgroup_id:
      ps.reg_safety_chk(0, vector<int> {1});
      return compute_current_ancestor_cgroup_id_helper(r1, ps);
    case BPF_FUNC_get_cgroup_classid:
      ps.reg_safety_chk(0, vector<int> {1});
      return compute_ctx_symbolic_u32_helper(r1, ps, "BPF_FUNC_get_cgroup_classid");
    case BPF_FUNC_get_route_realm:
      ps.reg_safety_chk(0, vector<int> {1});
      return compute_ctx_symbolic_u32_helper(r1, ps, "BPF_FUNC_get_route_realm");
    case BPF_FUNC_get_hash_recalc:
      ps.reg_safety_chk(0, vector<int> {1});
      return compute_ctx_symbolic_u32_helper(r1, ps, "BPF_FUNC_get_hash_recalc");
    case BPF_FUNC_get_socket_cookie:
      ps.reg_safety_chk(0, vector<int> {1});
      return compute_ctx_symbolic_u64_helper(r1, ps, "BPF_FUNC_get_socket_cookie");
    case BPF_FUNC_get_socket_uid:
      ps.reg_safety_chk(0, vector<int> {1});
      return compute_ctx_symbolic_u32_helper(r1, ps, "BPF_FUNC_get_socket_uid");
    case BPF_FUNC_get_netns_cookie:
      ps.reg_safety_chk(0, vector<int> {1});
      return compute_ctx_symbolic_u64_helper(r1, ps, "bpf_get_netns_cookie");
    case BPF_FUNC_skb_cgroup_id:
      ps.reg_safety_chk(0, vector<int> {1});
      return compute_ctx_symbolic_u64_helper(r1, ps, "BPF_FUNC_skb_cgroup_id");
    case BPF_FUNC_skb_ancestor_cgroup_id:
      ps.reg_safety_chk(0, vector<int> {1, 2});
      return compute_skb_ancestor_cgroup_id_helper(r1, r2, ps,
                                                   "BPF_FUNC_skb_ancestor_cgroup_id");
    case BPF_FUNC_skb_cgroup_classid:
      ps.reg_safety_chk(0, vector<int> {1});
      return compute_ctx_symbolic_u32_helper(r1, ps, "BPF_FUNC_skb_cgroup_classid");
    case BPF_FUNC_sk_cgroup_id:
      ps.reg_safety_chk(0, vector<int> {1});
      return compute_ctx_symbolic_u64_helper(r1, ps, "BPF_FUNC_sk_cgroup_id");
    case BPF_FUNC_sk_ancestor_cgroup_id:
      ps.reg_safety_chk(0, vector<int> {1, 2});
      return compute_skb_ancestor_cgroup_id_helper(r1, r2, ps,
                                                   "BPF_FUNC_sk_ancestor_cgroup_id");
    case BPF_FUNC_get_func_ip:
      ps.reg_safety_chk(0, vector<int> {1});
      return compute_ctx_symbolic_u64_helper(r1, ps, "BPF_FUNC_get_func_ip");
    case BPF_FUNC_get_attach_cookie:
      ps.reg_safety_chk(0, vector<int> {1});
      return compute_ctx_symbolic_u64_helper(r1, ps, "BPF_FUNC_get_attach_cookie");
    case BPF_FUNC_get_func_arg_cnt:
      ps.reg_safety_chk(0, vector<int> {1});
      return compute_ctx_symbolic_u64_helper(r1, ps, "BPF_FUNC_get_func_arg_cnt");
    case BPF_FUNC_xdp_get_buff_len:
      ps.reg_safety_chk(0, vector<int> {1});
      return compute_ctx_symbolic_u64_helper(r1, ps, "BPF_FUNC_xdp_get_buff_len");
    default:
      if (bpf_helper_returns_symbolic_u32(func_id)) {
        ps.reg_safety_chk(0, vector<int> {});
        return compute_symbolic_u32_helper(ps);
      }
      if (bpf_helper_returns_symbolic_u64(func_id)) {
        ps.reg_safety_chk(0, vector<int> {});
        return compute_symbolic_u64_helper(ps);
      }
      cout << "Error: unknown function id " << func_id << endl; return -1;
  }
}

// designed for little endian
// convert uint8_t array to hex string
// e.g. addr[2] = {0x1, 0xff}, hex string: "ff01"
string ld_n_bytes_from_addr(const uint8_t* a, const size_t n) {
  stringstream ss;
  ss << hex << setfill('0');

  for (int i = n - 1; i >= 0; i--) {
    ss << hex << setw(2) << static_cast<int>(a[i]);
  }

  return ss.str();
}

uint32_t ld_u32_from_addr(const uint8_t* a) {
  return ((uint32_t)a[0]) |
         ((uint32_t)a[1] << 8) |
         ((uint32_t)a[2] << 16) |
         ((uint32_t)a[3] << 24);
}

// return addr_v
uint64_t compute_map_lookup_helper(int addr_map, uint64_t addr_k, prog_state& ps,
                                   simu_real& sr, bool chk_safety) {
  int map_id = addr_map;
  int k_sz = mem_t::map_key_sz(map_id) / NUM_BYTE_BITS;
  uint64_t real_addr_k = get_real_addr_by_simu(addr_k, ps._mem, sr, PTR_TO_STACK);
  // safety check to avoid segmentation fault
  bool is_mem_read = true;
  bool stack_aligned_chk = false;
  ps.memory_access_and_safety_chk(real_addr_k, k_sz, chk_safety, is_mem_read, stack_aligned_chk);
  // get key from memory
  if (mem_t::map_type(map_id) == MAP_TYPE_array) {
    if (k_sz != sizeof(uint32_t)) {
      throw string("BPF_MAP_TYPE_ARRAY requires a 4-byte key in the concrete model");
    }
    uint32_t key = ld_u32_from_addr((uint8_t*)real_addr_k);
    if (key >= mem_t::map_max_entries(map_id)) return NULL_ADDR;
    int v_mem_off = ps._mem.get_mem_off_by_idx_in_map(map_id, key);
    uint64_t real_addr_v = (uint64_t)&ps._mem._mem[v_mem_off];
    return get_simu_addr_by_real(real_addr_v, ps._mem, sr);
  }

  string k = ld_n_bytes_from_addr((uint8_t*)real_addr_k, k_sz);
  map_t& mp = ps._mem._maps[map_id];
  auto it = mp._key_to_index.find(k);
  if (it == mp._key_to_index.end()) return NULL_ADDR;
  int v_idx_in_map = it->second;
  int v_mem_off = ps._mem.get_mem_off_by_idx_in_map(map_id, v_idx_in_map);
  uint64_t real_addr_v = (uint64_t)&ps._mem._mem[v_mem_off];
  return get_simu_addr_by_real(real_addr_v, ps._mem, sr);
}

uint64_t compute_map_update_helper(int addr_map, uint64_t addr_k, uint64_t addr_v, prog_state& ps,
                                   simu_real& sr, bool chk_safety) {
  return compute_map_update_helper(addr_map, addr_k, addr_v, BPF_ANY, ps, sr, chk_safety);
}

uint64_t compute_map_update_helper(int addr_map, uint64_t addr_k, uint64_t addr_v, uint64_t flags,
                                   prog_state& ps, simu_real& sr, bool chk_safety) {
  if (flags > BPF_EXIST) {
    throw string("unsupported bpf_map_update_elem flags: " + to_string(flags));
  }
  int map_id = addr_map;
  int k_sz = mem_t::map_key_sz(map_id) / NUM_BYTE_BITS;
  uint64_t real_addr_k = get_real_addr_by_simu(addr_k, ps._mem, sr, PTR_TO_STACK);
  bool is_mem_read = true;
  bool stack_aligned_chk = false;
  ps.memory_access_and_safety_chk(real_addr_k, k_sz, chk_safety, is_mem_read, stack_aligned_chk);
  // get key and value from memory
  uint64_t real_addr_v = get_real_addr_by_simu(addr_v, ps._mem, sr, PTR_TO_STACK);

  if (mem_t::map_type(map_id) == MAP_TYPE_array) {
    if (k_sz != sizeof(uint32_t)) {
      throw string("BPF_MAP_TYPE_ARRAY requires a 4-byte key in the concrete model");
    }
    uint32_t key = ld_u32_from_addr((uint8_t*)real_addr_k);
    if (key >= mem_t::map_max_entries(map_id)) return MAP_RET_E2BIG;
    if (flags == BPF_NOEXIST) return MAP_RET_EEXIST;
    unsigned int v_sz = mem_t::map_val_sz(map_id) / NUM_BYTE_BITS;
    unsigned int off = ps._mem.get_mem_off_by_idx_in_map(map_id, key);
    memcpy(&ps._mem._mem[off], (uint8_t*)real_addr_v, sizeof(uint8_t)*v_sz);
    return MAP_UPD_RET;
  }

  string k = ld_n_bytes_from_addr((uint8_t*)real_addr_k, k_sz);
  map_t& mp = ps._mem._maps[map_id];
  bool key_exists = mp._key_to_index.find(k) != mp._key_to_index.end();
  if (flags == BPF_NOEXIST && key_exists) return MAP_RET_EEXIST;
  if (flags == BPF_EXIST && !key_exists) return MAP_DEL_RET_IF_KEY_INEXIST;

  ps._mem.update_kv_in_map(map_id, k, (uint8_t*)real_addr_v);
  return MAP_UPD_RET;
}

uint64_t compute_map_lookup_percpu_helper(int addr_map, uint64_t addr_k, uint64_t cpu,
                                          prog_state& ps, simu_real& sr, bool chk_safety) {
  if (!bpf_map_type_is_percpu(mem_t::map_kernel_type(addr_map))) {
    throw string("unsupported bpf_map_lookup_percpu_elem map type");
  }
  if (cpu != 0) {
    throw string("unsupported bpf_map_lookup_percpu_elem cpu: " + to_string(cpu));
  }
  return compute_map_lookup_helper(addr_map, addr_k, ps, sr, chk_safety);
}

uint64_t compute_current_ancestor_cgroup_id_helper(uint64_t ancestor_level,
                                                   prog_state& ps) {
  if (ancestor_level != 0) {
    throw string("unsupported bpf_get_current_ancestor_cgroup_id ancestor_level: " +
                 to_string(ancestor_level));
  }
  return compute_symbolic_u64_helper(ps);
}

uint64_t compute_skb_ancestor_cgroup_id_helper(uint64_t ctx,
                                               uint64_t ancestor_level,
                                               prog_state& ps,
                                               const string& helper_name) {
  if (ctx != ps._input_reg_val) {
    throw string("unsupported " + helper_name + " ctx; expected original context argument");
  }
  if (ancestor_level != 0) {
    throw string("unsupported " + helper_name + " ancestor_level: " +
                 to_string(ancestor_level));
  }
  return compute_symbolic_u64_helper(ps);
}

uint64_t compute_ctx_symbolic_u32_helper(uint64_t ctx, prog_state& ps,
                                         const string& helper_name) {
  if (ctx != ps._input_reg_val) {
    throw string("unsupported " + helper_name + " ctx; expected original context argument");
  }
  return compute_symbolic_u32_helper(ps);
}

uint64_t compute_ctx_symbolic_u64_helper(uint64_t ctx, prog_state& ps,
                                         const string& helper_name) {
  if (ctx != ps._input_reg_val) {
    throw string("unsupported " + helper_name + " ctx; expected original context argument");
  }
  return compute_symbolic_u64_helper(ps);
}

uint64_t compute_map_delete_helper(int addr_map, uint64_t addr_k, prog_state& ps,
                                   simu_real& sr, bool chk_safety) {
  int map_id = addr_map;
  int k_sz = mem_t::map_key_sz(map_id) / NUM_BYTE_BITS;
  uint64_t real_addr_k = get_real_addr_by_simu(addr_k, ps._mem, sr, PTR_TO_STACK);
  bool is_mem_read = true;
  bool stack_aligned_chk = false;
  ps.memory_access_and_safety_chk(real_addr_k, k_sz, chk_safety, is_mem_read, stack_aligned_chk);
  string k = ld_n_bytes_from_addr((uint8_t*)real_addr_k, k_sz);
  if (mem_t::map_type(map_id) == MAP_TYPE_array) {
    return MAP_RET_EINVAL;
  }
  map_t& mp = ps._mem._maps[map_id];
  auto it = mp._key_to_index.find(k);
  if (it == mp._key_to_index.end()) {
    return MAP_DEL_RET_IF_KEY_INEXIST;
  }
  mp.add_available_idx(it->second);
  mp._key_to_index.erase(it);
  return MAP_DEL_RET_IF_KEY_EXIST;
}

uint64_t compute_tail_call_helper(uint64_t ctx_ptr, uint64_t map_id, uint64_t index, prog_state& ps) {
  // 1. ctx_ptr should be input r1, else throw error
  if (ctx_ptr != ps._input_reg_val) {
    string err_msg = "ERROR: tail call parameter 1 wrong ctx_ptr";
  }
  // 2. map_id should be prog_array map id, else throw error
  int map_type = mem_t::map_type(map_id);
  if (map_type != MAP_TYPE_prog_array) {
    string err_msg = "ERROR: tail call parameter 2 map type is not MAP_TYPE_prog_array";
    throw (err_msg);
  }
  // 3. index should be in [0, prog_array map's max entries), else throw error
  unsigned int map_max_entries = mem_t::map_max_entries(map_id);
  if (map_id >= map_max_entries) {
    string err_msg = "ERROR: tail call parameter 3 index is outside [0, " + to_string(map_max_entries) + ")";
    throw (err_msg);
  }

  ps._tail_call_para = index;
  return 0; // 0 means successful
}

uint64_t compute_symbolic_u32_helper(prog_state& ps) {
  return (uint64_t)ps.get_next_random_u32();
}

uint64_t compute_symbolic_u64_helper(prog_state& ps) {
  uint64_t low = ps.get_next_random_u32();
  uint64_t high = ps.get_next_random_u32();
  return (high << 32) | low;
}

uint64_t compute_get_current_comm_helper(uint64_t buf, uint64_t size, prog_state& ps,
                                         simu_real& sr, bool chk_safety) {
  if ((size == 0) || (size > TASK_COMM_LEN)) {
    throw string("unsupported bpf_get_current_comm size: " + to_string(size));
  }
  uint64_t real_addr_buf = get_real_addr_by_simu(buf, ps._mem, sr, PTR_TO_STACK);
  bool is_mem_read = false;
  bool stack_aligned_chk = false;
  ps.memory_access_and_safety_chk(real_addr_buf, size, chk_safety, is_mem_read, stack_aligned_chk);

  uint32_t words[4] = {
      ps.get_next_random_u32(),
      ps.get_next_random_u32(),
      ps.get_next_random_u32(),
      ps.get_next_random_u32(),
  };
  for (uint64_t i = 0; i < size; i++) {
    ((uint8_t*)real_addr_buf)[i] = (uint8_t)((words[i / 4] >> (8 * (i % 4))) & 0xff);
  }
  return 0;
}

uint64_t compute_probe_read_helper(uint64_t dst, uint64_t size, uint64_t unsafe_ptr,
                                   prog_state& ps, simu_real& sr, bool chk_safety) {
  if (size != PROBE_READ_MODELED_LEN) {
    throw string("unsupported bpf_probe_read size: " + to_string(size));
  }

  uint64_t real_addr_dst = get_real_addr_by_simu(dst, ps._mem, sr, ps.get_reg_type(1), size);
  bool stack_aligned_chk = false;
  ps.memory_access_and_safety_chk(real_addr_dst, size, chk_safety, false, stack_aligned_chk);

  uint64_t real_addr_src = get_real_addr_by_simu(unsafe_ptr, ps._mem, sr, ps.get_reg_type(3), size);
  ps.memory_access_and_safety_chk(real_addr_src, size, chk_safety, true, stack_aligned_chk);

  memcpy((uint8_t*)real_addr_dst, (uint8_t*)real_addr_src, size);
  return 0;
}

uint64_t compute_probe_read_str_helper(uint64_t dst, uint64_t size, uint64_t unsafe_ptr,
                                       prog_state& ps, simu_real& sr, bool chk_safety) {
  (void)unsafe_ptr;
  if ((size == 0) || (size > PROBE_READ_STR_MODELED_MAX_LEN)) {
    throw string("unsupported bpf_probe_read_str size: " + to_string(size));
  }

  uint64_t real_addr_dst = get_real_addr_by_simu(dst, ps._mem, sr, ps.get_reg_type(1), size);
  bool stack_aligned_chk = false;
  ps.memory_access_and_safety_chk(real_addr_dst, size, chk_safety, false, stack_aligned_chk);

  uint32_t words[4] = {
      ps.get_next_random_u32(),
      ps.get_next_random_u32(),
      ps.get_next_random_u32(),
      ps.get_next_random_u32(),
  };
  for (uint64_t i = 0; i < size; i++) {
    ((uint8_t*)real_addr_dst)[i] = (uint8_t)((words[i / 4] >> (8 * (i % 4))) & 0xff);
  }
  uint64_t low = ps.get_next_random_u32();
  uint64_t high = ps.get_next_random_u32();
  return (high << 32) | low;
}

uint64_t compute_get_stack_helper(uint64_t ctx, uint64_t dst, uint64_t size,
                                  uint64_t flags, prog_state& ps,
                                  simu_real& sr, bool chk_safety) {
  if (ctx != ps._input_reg_val) {
    throw string("unsupported BPF_FUNC_get_stack ctx; expected original context argument");
  }
  if ((size == 0) || (size > GET_STACK_MODELED_MAX_LEN)) {
    throw string("unsupported bpf_get_stack size: " + to_string(size));
  }
  if (flags != 0) {
    throw string("unsupported bpf_get_stack flags: " + to_string(flags));
  }

  uint64_t real_addr_dst = get_real_addr_by_simu(dst, ps._mem, sr,
                                                 ps.get_reg_type(2), size);
  bool stack_aligned_chk = false;
  ps.memory_access_and_safety_chk(real_addr_dst, size, chk_safety, false,
                                  stack_aligned_chk);

  uint32_t words[4] = {
      ps.get_next_random_u32(),
      ps.get_next_random_u32(),
      ps.get_next_random_u32(),
      ps.get_next_random_u32(),
  };
  for (uint64_t i = 0; i < size; i++) {
    ((uint8_t*)real_addr_dst)[i] =
        (uint8_t)((words[i / 4] >> (8 * (i % 4))) & 0xff);
  }
  uint64_t low = ps.get_next_random_u32();
  uint64_t high = ps.get_next_random_u32();
  return (high << 32) | low;
}

uint64_t compute_get_branch_snapshot_helper(uint64_t entries, uint64_t size,
                                            uint64_t flags, prog_state& ps,
                                            simu_real& sr, bool chk_safety) {
  if ((size == 0) || (size > GET_BRANCH_SNAPSHOT_MODELED_MAX_LEN)) {
    throw string("unsupported bpf_get_branch_snapshot size: " +
                 to_string(size));
  }
  if (flags != 0) {
    throw string("unsupported bpf_get_branch_snapshot flags: " +
                 to_string(flags));
  }

  uint64_t real_addr_entries =
      get_real_addr_by_simu(entries, ps._mem, sr, ps.get_reg_type(1), size);
  bool stack_aligned_chk = false;
  ps.memory_access_and_safety_chk(real_addr_entries, size, chk_safety, false,
                                  stack_aligned_chk);

  uint32_t words[4] = {
      ps.get_next_random_u32(),
      ps.get_next_random_u32(),
      ps.get_next_random_u32(),
      ps.get_next_random_u32(),
  };
  for (uint64_t i = 0; i < size; i++) {
    ((uint8_t*)real_addr_entries)[i] =
        (uint8_t)((words[i / 4] >> (8 * (i % 4))) & 0xff);
  }
  uint64_t low = ps.get_next_random_u32();
  uint64_t high = ps.get_next_random_u32();
  return (high << 32) | low;
}

uint64_t compute_get_func_ret_helper(uint64_t ctx, uint64_t value,
                                     prog_state& ps, simu_real& sr,
                                     bool chk_safety) {
  if (ctx != ps._input_reg_val) {
    throw string("unsupported BPF_FUNC_get_func_ret ctx; expected original context argument");
  }

  uint64_t real_addr_value =
      get_real_addr_by_simu(value, ps._mem, sr, ps.get_reg_type(2), 8);
  bool stack_aligned_chk = false;
  ps.memory_access_and_safety_chk(real_addr_value, 8, chk_safety, false,
                                  stack_aligned_chk);

  uint32_t low = ps.get_next_random_u32();
  uint32_t high = ps.get_next_random_u32();
  for (uint64_t i = 0; i < 4; i++) {
    ((uint8_t*)real_addr_value)[i] = (uint8_t)((low >> (8 * i)) & 0xff);
    ((uint8_t*)real_addr_value)[i + 4] =
        (uint8_t)((high >> (8 * i)) & 0xff);
  }
  return 0;
}

uint64_t compute_get_func_arg_helper(uint64_t ctx, uint64_t n, uint64_t value,
                                     prog_state& ps, simu_real& sr,
                                     bool chk_safety) {
  if (ctx != ps._input_reg_val) {
    throw string("unsupported BPF_FUNC_get_func_arg ctx; expected original context argument");
  }
  if (n != 0) {
    throw string("unsupported bpf_get_func_arg n: " + to_string(n));
  }

  uint64_t real_addr_value =
      get_real_addr_by_simu(value, ps._mem, sr, ps.get_reg_type(3), 8);
  bool stack_aligned_chk = false;
  ps.memory_access_and_safety_chk(real_addr_value, 8, chk_safety, false,
                                  stack_aligned_chk);

  uint32_t low = ps.get_next_random_u32();
  uint32_t high = ps.get_next_random_u32();
  for (uint64_t i = 0; i < 4; i++) {
    ((uint8_t*)real_addr_value)[i] = (uint8_t)((low >> (8 * i)) & 0xff);
    ((uint8_t*)real_addr_value)[i + 4] =
        (uint8_t)((high >> (8 * i)) & 0xff);
  }
  return 0;
}

uint64_t compute_read_branch_records_helper(uint64_t ctx, uint64_t buf,
                                            uint64_t size, uint64_t flags,
                                            prog_state& ps, simu_real& sr,
                                            bool chk_safety) {
  if (ctx != ps._input_reg_val) {
    throw string("unsupported BPF_FUNC_read_branch_records ctx; expected original context argument");
  }
  if (size != READ_BRANCH_RECORDS_MODELED_ENTRY_LEN) {
    throw string("unsupported bpf_read_branch_records size: " +
                 to_string(size));
  }
  if (flags != 0) {
    throw string("unsupported bpf_read_branch_records flags: " +
                 to_string(flags));
  }

  uint64_t real_addr_buf =
      get_real_addr_by_simu(buf, ps._mem, sr, ps.get_reg_type(2), size);
  bool stack_aligned_chk = false;
  ps.memory_access_and_safety_chk(real_addr_buf, size, chk_safety, false,
                                  stack_aligned_chk);

  uint32_t words[6] = {
      ps.get_next_random_u32(),
      ps.get_next_random_u32(),
      ps.get_next_random_u32(),
      ps.get_next_random_u32(),
      ps.get_next_random_u32(),
      ps.get_next_random_u32(),
  };
  for (uint64_t i = 0; i < size; i++) {
    ((uint8_t*)real_addr_buf)[i] =
        (uint8_t)((words[i / 4] >> (8 * (i % 4))) & 0xff);
  }
  uint64_t low = ps.get_next_random_u32();
  uint64_t high = ps.get_next_random_u32();
  return (high << 32) | low;
}

uint64_t compute_get_ns_current_pid_tgid_helper(uint64_t dev, uint64_t ino,
                                                uint64_t nsdata,
                                                uint64_t size, prog_state& ps,
                                                simu_real& sr,
                                                bool chk_safety) {
  if (dev != 0) {
    throw string("unsupported bpf_get_ns_current_pid_tgid dev: " +
                 to_string(dev));
  }
  if (ino != 0) {
    throw string("unsupported bpf_get_ns_current_pid_tgid ino: " +
                 to_string(ino));
  }
  if (size != GET_NS_CURRENT_PID_TGID_MODELED_LEN) {
    throw string("unsupported bpf_get_ns_current_pid_tgid size: " +
                 to_string(size));
  }

  uint64_t real_addr_nsdata =
      get_real_addr_by_simu(nsdata, ps._mem, sr, ps.get_reg_type(3), size);
  bool stack_aligned_chk = false;
  ps.memory_access_and_safety_chk(real_addr_nsdata, size, chk_safety, false,
                                  stack_aligned_chk);

  uint32_t pid = ps.get_next_random_u32();
  uint32_t tgid = ps.get_next_random_u32();
  for (uint64_t i = 0; i < 4; i++) {
    ((uint8_t*)real_addr_nsdata)[i] = (uint8_t)((pid >> (8 * i)) & 0xff);
    ((uint8_t*)real_addr_nsdata)[i + 4] =
        (uint8_t)((tgid >> (8 * i)) & 0xff);
  }
  return 0;
}

uint64_t compute_cgroup_membership_helper(uint64_t map_id, uint64_t index,
                                          prog_state& ps,
                                          const string& helper_name) {
  if (map_id >= mem_t::maps_number() ||
      mem_t::map_kernel_type((int)map_id) != BPF_MAP_TYPE_CGROUP_ARRAY) {
    throw string("unsupported " + helper_name + " map; expected cgroup-array map");
  }
  if (index >= mem_t::map_max_entries((int)map_id)) {
    throw string("unsupported " + helper_name + " index: " + to_string(index));
  }
  return compute_symbolic_u64_helper(ps);
}

uint64_t compute_skb_under_cgroup_helper(uint64_t ctx, uint64_t map_id,
                                         uint64_t index, prog_state& ps) {
  if (ctx != ps._input_reg_val) {
    throw string("unsupported BPF_FUNC_skb_under_cgroup ctx; expected original context argument");
  }
  return compute_cgroup_membership_helper(map_id, index, ps,
                                          "bpf_skb_under_cgroup");
}

uint64_t compute_current_task_under_cgroup_helper(uint64_t map_id,
                                                  uint64_t index,
                                                  prog_state& ps) {
  return compute_cgroup_membership_helper(map_id, index, ps,
                                          "bpf_current_task_under_cgroup");
}

uint64_t compute_get_stackid_helper(uint64_t ctx, uint64_t map_id,
                                    uint64_t flags, prog_state& ps) {
  if (ctx != ps._input_reg_val) {
    throw string("unsupported BPF_FUNC_get_stackid ctx; expected original context argument");
  }
  if (map_id >= mem_t::maps_number() ||
      mem_t::map_kernel_type((int)map_id) != BPF_MAP_TYPE_STACK_TRACE) {
    throw string("unsupported bpf_get_stackid map; expected stack trace map");
  }
  if (flags != 0) {
    throw string("unsupported bpf_get_stackid flags: " + to_string(flags));
  }
  return compute_symbolic_u64_helper(ps);
}

uint64_t compute_ringbuf_query_helper(uint64_t map_id, uint64_t flags,
                                      prog_state& ps) {
  if (map_id >= mem_t::maps_number() ||
      mem_t::map_kernel_type((int)map_id) != BPF_MAP_TYPE_RINGBUF) {
    throw string("unsupported BPF_FUNC_ringbuf_query map; expected ringbuf map");
  }
  if (flags > BPF_RB_PROD_POS) {
    throw string("unsupported bpf_ringbuf_query flags: " + to_string(flags));
  }
  return compute_symbolic_u64_helper(ps);
}

uint64_t compute_perf_event_read_helper(uint64_t map_id, uint64_t flags,
                                        prog_state& ps) {
  if (map_id >= mem_t::maps_number() ||
      mem_t::map_kernel_type((int)map_id) != BPF_MAP_TYPE_PERF_EVENT_ARRAY) {
    throw string("unsupported BPF_FUNC_perf_event_read map; expected perf-event array map");
  }
  if (flags != BPF_F_CURRENT_CPU && flags >= mem_t::map_max_entries((int)map_id)) {
    throw string("unsupported bpf_perf_event_read flags: " + to_string(flags));
  }
  return compute_symbolic_u64_helper(ps);
}

static uint64_t compute_perf_event_value_write_helper(
    uint64_t buf, uint64_t size, int reg_type, prog_state& ps, simu_real& sr,
    bool chk_safety, const string& helper_name) {
  if (size != PERF_EVENT_VALUE_MODELED_LEN) {
    throw string("unsupported " + helper_name + " size: " + to_string(size));
  }

  uint64_t real_addr_buf =
      get_real_addr_by_simu(buf, ps._mem, sr, reg_type, size);
  bool stack_aligned_chk = false;
  ps.memory_access_and_safety_chk(real_addr_buf, size, chk_safety, false,
                                  stack_aligned_chk);

  uint32_t words[6] = {
      ps.get_next_random_u32(),
      ps.get_next_random_u32(),
      ps.get_next_random_u32(),
      ps.get_next_random_u32(),
      ps.get_next_random_u32(),
      ps.get_next_random_u32(),
  };
  for (uint64_t i = 0; i < size; i++) {
    ((uint8_t*)real_addr_buf)[i] =
        (uint8_t)((words[i / 4] >> (8 * (i % 4))) & 0xff);
  }
  return 0;
}

uint64_t compute_perf_event_read_value_helper(uint64_t map_id, uint64_t flags,
                                              uint64_t buf, uint64_t size,
                                              prog_state& ps, simu_real& sr,
                                              bool chk_safety) {
  if (map_id >= mem_t::maps_number() ||
      mem_t::map_kernel_type((int)map_id) != BPF_MAP_TYPE_PERF_EVENT_ARRAY) {
    throw string("unsupported BPF_FUNC_perf_event_read_value map; expected perf-event array map");
  }
  if (flags != BPF_F_CURRENT_CPU && flags >= mem_t::map_max_entries((int)map_id)) {
    throw string("unsupported bpf_perf_event_read_value flags: " + to_string(flags));
  }
  return compute_perf_event_value_write_helper(
      buf, size, ps.get_reg_type(3), ps, sr, chk_safety,
      "bpf_perf_event_read_value");
}

uint64_t compute_perf_prog_read_value_helper(uint64_t ctx, uint64_t buf,
                                             uint64_t size, prog_state& ps,
                                             simu_real& sr,
                                             bool chk_safety) {
  if (ctx != ps._input_reg_val) {
    throw string("unsupported BPF_FUNC_perf_prog_read_value ctx; expected original context argument");
  }
  return compute_perf_event_value_write_helper(
      buf, size, ps.get_reg_type(2), ps, sr, chk_safety,
      "bpf_perf_prog_read_value");
}

uint64_t compute_csum_diff_helper(uint64_t from, uint64_t from_size,
                                  uint64_t to, uint64_t to_size,
                                  uint64_t seed, prog_state& ps,
                                  simu_real& sr, bool chk_safety) {
  if (!csum_diff_size_is_modeled(from_size) ||
      !csum_diff_size_is_modeled(to_size)) {
    throw string(CSUM_DIFF_UNSUPPORTED_SIZE);
  }

  bool stack_aligned_chk = false;
  uint32_t sum = (uint32_t)seed;
  if (from_size == CSUM_DIFF_MODELED_WORD_LEN) {
    uint64_t real_addr_from = get_real_addr_by_simu(from, ps._mem, sr,
                                                    ps.get_reg_type(1),
                                                    from_size);
    ps.memory_access_and_safety_chk(real_addr_from, from_size, chk_safety,
                                    true, stack_aligned_chk);
    sum = csum_diff_add_word32(sum, ~ld_u32_from_addr((uint8_t*)real_addr_from));
  }
  if (to_size == CSUM_DIFF_MODELED_WORD_LEN) {
    uint64_t real_addr_to = get_real_addr_by_simu(to, ps._mem, sr,
                                                  ps.get_reg_type(3),
                                                  to_size);
    ps.memory_access_and_safety_chk(real_addr_to, to_size, chk_safety,
                                    true, stack_aligned_chk);
    sum = csum_diff_add_word32(sum, ld_u32_from_addr((uint8_t*)real_addr_to));
  }
  return (uint64_t)sum;
}

uint64_t compute_skb_load_bytes_helper(uint64_t ctx, uint64_t offset, uint64_t dst,
                                       uint64_t len, prog_state& ps,
                                       simu_real& sr, bool chk_safety) {
  if (ctx != ps._input_reg_val) {
    throw string("unsupported BPF_FUNC_skb_load_bytes ctx; expected original context argument");
  }
  if ((len == 0) || (len > SKB_LOAD_BYTES_MODELED_MAX_LEN)) {
    throw string("unsupported bpf_skb_load_bytes len: " + to_string(len));
  }
  if ((mem_t::_layout._skb_max_sz == 0) ||
      (offset > UINT64_MAX - len) ||
      (offset + len > mem_t::_layout._skb_max_sz)) {
    throw string("unsupported bpf_skb_load_bytes range");
  }

  uint64_t real_addr_dst = get_real_addr_by_simu(dst, ps._mem, sr, ps.get_reg_type(3), len);
  bool stack_aligned_chk = false;
  ps.memory_access_and_safety_chk(real_addr_dst, len, chk_safety, false, stack_aligned_chk);

  uint64_t real_addr_src = (uint64_t)&ps._mem._skb[offset];
  memcpy((uint8_t*)real_addr_dst, (uint8_t*)real_addr_src, len);
  return 0;
}

uint64_t compute_skb_load_bytes_relative_helper(uint64_t ctx, uint64_t offset,
                                                uint64_t dst, uint64_t len,
                                                uint64_t start_header,
                                                prog_state& ps, simu_real& sr,
                                                bool chk_safety) {
  if (start_header != SKB_LOAD_BYTES_RELATIVE_START_MAC) {
    throw string("unsupported bpf_skb_load_bytes_relative start_header; expected BPF_HDR_START_MAC");
  }
  return compute_skb_load_bytes_helper(ctx, offset, dst, len, ps, sr, chk_safety);
}

uint64_t compute_skb_store_bytes_helper(uint64_t ctx, uint64_t offset, uint64_t src,
                                        uint64_t len, uint64_t flags,
                                        prog_state& ps, simu_real& sr,
                                        bool chk_safety) {
  if (ctx != ps._input_reg_val) {
    throw string("unsupported BPF_FUNC_skb_store_bytes ctx; expected original context argument");
  }
  if ((len == 0) || (len > SKB_STORE_BYTES_MODELED_MAX_LEN)) {
    throw string("unsupported bpf_skb_store_bytes len: " + to_string(len));
  }
  if (flags != 0) {
    throw string("unsupported bpf_skb_store_bytes flags; expected 0");
  }
  if ((mem_t::_layout._skb_max_sz == 0) ||
      (offset > UINT64_MAX - len) ||
      (offset + len > mem_t::_layout._skb_max_sz)) {
    throw string("unsupported bpf_skb_store_bytes range");
  }

  uint64_t real_addr_src = get_real_addr_by_simu(src, ps._mem, sr, ps.get_reg_type(3), len);
  bool stack_aligned_chk = false;
  ps.memory_access_and_safety_chk(real_addr_src, len, chk_safety, true, stack_aligned_chk);

  uint64_t real_addr_dst = (uint64_t)&ps._mem._skb[offset];
  memcpy((uint8_t*)real_addr_dst, (uint8_t*)real_addr_src, len);
  return 0;
}

uint64_t compute_xdp_load_bytes_helper(uint64_t ctx, uint64_t offset, uint64_t dst,
                                       uint64_t len, prog_state& ps,
                                       simu_real& sr, bool chk_safety) {
  if (ctx != ps._input_reg_val) {
    throw string("unsupported BPF_FUNC_xdp_load_bytes ctx; expected original context argument");
  }
  if ((len == 0) || (len > XDP_LOAD_BYTES_MODELED_MAX_LEN)) {
    throw string("unsupported bpf_xdp_load_bytes len: " + to_string(len));
  }
  if ((mem_t::_layout._pkt_sz == 0) ||
      (offset > UINT64_MAX - len) ||
      (offset + len > mem_t::_layout._pkt_sz)) {
    throw string("unsupported bpf_xdp_load_bytes range");
  }

  uint64_t real_addr_dst = get_real_addr_by_simu(dst, ps._mem, sr, ps.get_reg_type(3), len);
  bool stack_aligned_chk = false;
  ps.memory_access_and_safety_chk(real_addr_dst, len, chk_safety, false, stack_aligned_chk);

  uint64_t real_addr_src = (uint64_t)&ps._mem._pkt[offset];
  memcpy((uint8_t*)real_addr_dst, (uint8_t*)real_addr_src, len);
  return 0;
}

uint64_t compute_xdp_store_bytes_helper(uint64_t ctx, uint64_t offset, uint64_t src,
                                        uint64_t len, prog_state& ps,
                                        simu_real& sr, bool chk_safety) {
  if (ctx != ps._input_reg_val) {
    throw string("unsupported BPF_FUNC_xdp_store_bytes ctx; expected original context argument");
  }
  if ((len == 0) || (len > XDP_STORE_BYTES_MODELED_MAX_LEN)) {
    throw string("unsupported bpf_xdp_store_bytes len: " + to_string(len));
  }
  if ((mem_t::_layout._pkt_sz == 0) ||
      (offset > UINT64_MAX - len) ||
      (offset + len > mem_t::_layout._pkt_sz)) {
    throw string("unsupported bpf_xdp_store_bytes range");
  }

  uint64_t real_addr_src = get_real_addr_by_simu(src, ps._mem, sr, ps.get_reg_type(3), len);
  bool stack_aligned_chk = false;
  ps.memory_access_and_safety_chk(real_addr_src, len, chk_safety, true, stack_aligned_chk);

  uint64_t real_addr_dst = (uint64_t)&ps._mem._pkt[offset];
  memcpy((uint8_t*)real_addr_dst, (uint8_t*)real_addr_src, len);
  return 0;
}

z3::expr predicate_ldmapid(z3::expr map_id, z3::expr out, smt_var& sv, unsigned int block) {
  z3::expr path_cond = sv.mem_var.get_block_path_cond(block);
  sv.add_expr_map_id(out, map_id, path_cond);
  return (map_id == out);
}

z3::expr predicate_ld32(z3::expr addr, z3::expr off, smt_var& sv, z3::expr out, unsigned int block,
                        bool enable_addr_off, bool is_win) {
  int pgm_input_type = mem_t::get_pgm_input_type();
  if (pgm_input_type == PGM_INPUT_pkt_ptrs) {
    int pkt_ptrs_mem_table = sv.mem_var.get_mem_table_id(MEM_TABLE_pkt_ptrs);
    vector<int> ids;
    vector<mem_ptr_info> info_list;
    sv.mem_var.get_mem_ptr_info(ids, info_list, addr);
    for (int i = 0; i < ids.size(); i++) {
      if (ids[i] != pkt_ptrs_mem_table) continue;
      z3::expr addr_off = info_list[i].off + off;
      if (! enable_addr_off) {
        addr_off = addr + off - sv.get_pkt_start_addr();
      }
      // the first 4 bytes are the address of pkt start, the last are the address of pkt end
      z3::expr pc_addr_off = (addr_off == ZERO_ADDR_OFF_EXPR) || (addr_off == to_expr((int64_t)4));
      z3::expr pc = info_list[i].path_cond && sv.mem_var.get_block_path_cond(block);
      int pkt_mem_table = sv.mem_var.get_mem_table_id(MEM_TABLE_pkt);
      sv.mem_var.add_ptr(out, pkt_mem_table, addr_off, pc && pc_addr_off);
    }
  } else if (pgm_input_type == PGM_INPUT_skb) {
    int pkt_mem_table = sv.mem_var.get_mem_table_id(MEM_TABLE_pkt);
    vector<int> ids;
    vector<mem_ptr_info> info_list;
    sv.mem_var.get_mem_ptr_info(ids, info_list, addr);
    for (int i = 0; i < ids.size(); i++) {
      if (ids[i] != pkt_mem_table) continue;
      z3::expr addr_off = info_list[i].off + off;
      if (! enable_addr_off) {
        addr_off = addr + off - sv.mem_var._skb_start;
      }
      z3::expr pc_addr_off_s = (addr_off == to_expr(SKB_data_s_off, 64));
      z3::expr pc = info_list[i].path_cond && sv.mem_var.get_block_path_cond(block);
      int skb_mem_table = sv.mem_var.get_mem_table_id(MEM_TABLE_skb);
      z3::expr skb_off = NULL_ADDR_EXPR;
      sv.mem_var.add_ptr(out, skb_mem_table, skb_off, pc && pc_addr_off_s);
      // todo: add skb_data_end as a pointer
      // z3::expr pc_addr_off_e = (addr_off == to_expr(SKB_data_e_off, 64));
      // skb_off = sv.mem_var._skb_end - sv.mem_var._skb_start;
      // sv.mem_var.add_ptr(out, skb_mem_table, skb_off, pc && pc_addr_off_e);
    }
  }
  return ((out.extract(63, 32) == to_expr(0, 32)) &&
          predicate_ld_byte(addr, off, sv, out.extract(7, 0), block, Z3_true, enable_addr_off, is_win) &&
          predicate_ld_byte(addr, off + 1, sv, out.extract(15, 8), block, Z3_true, enable_addr_off, is_win) &&
          predicate_ld_byte(addr, off + 2, sv, out.extract(23, 16), block, Z3_true, enable_addr_off, is_win) &&
          predicate_ld_byte(addr, off + 3, sv, out.extract(31, 24), block, Z3_true, enable_addr_off, is_win));
}

z3::expr predicate_st_byte(z3::expr in, z3::expr addr, z3::expr off, smt_var& sv,
                           unsigned int block, z3::expr cond, bool bpf_st,
                           bool enable_addr_off) {
  z3::expr path_cond = sv.mem_var.get_block_path_cond(block) && cond;
  z3::expr f = Z3_true;
  vector<int> ids;
  vector<mem_ptr_info> info_list;
  sv.mem_var.get_mem_ptr_info(ids, info_list, addr);
  // cout << "enter predicate_st_byte" << endl;
  // cout << "addr: " << addr << endl;
  // cout << "pc: " << path_cond.simplify() << endl;
  // for (int i = 0; i < ids.size(); i++) cout << ids[i] << " " << info_list[i].off << " " << info_list[i].path_cond << endl;
  if (ids.size() == 0) {string s = "error!!!"; throw (s); return Z3_true;} // todo: addr is not a pointer
  for (int i = 0; i < ids.size(); i++) {
    z3::expr is_valid = sv.update_is_valid();
    z3::expr cond = path_cond && info_list[i].path_cond;
    f = f && (is_valid == cond);
    // safety check of BPF_ST storing in the input memory is not allowed
    if (bpf_st) {
      bool is_input_mem_table = false;
      int input_mem_table = MEM_TABLE_pkt;
      if (mem_t::get_pgm_input_type() == PGM_INPUT_pkt_ptrs) {
        is_input_mem_table = (ids[i] == sv.mem_var.get_mem_table_id(MEM_TABLE_pkt_ptrs));
      } else {
        is_input_mem_table = (ids[i] == sv.mem_var.get_mem_table_id(MEM_TABLE_pkt));
      }
      if (is_input_mem_table && smt_var::enable_multi_mem_tables) {
        // todo: safety check of a single mem table has not been implemented, so skip here
        string err_msg = "BPF_ST stores into PTR_TO_CTX reg is not allowed";
        throw (err_msg);
      }
    }
    bool is_addr_off_table = false;
    if (enable_addr_off) {
      is_addr_off_table = (ids[i] == sv.mem_var.get_mem_table_id(MEM_TABLE_stack)) ||
                          (ids[i] == sv.mem_var.get_mem_table_id(MEM_TABLE_pkt)) ||
                          (ids[i] == sv.mem_var.get_mem_table_id(MEM_TABLE_pkt_ptrs)) ||
                          (ids[i] == sv.mem_var.get_mem_table_id(MEM_TABLE_skb));
      if (smt_var::is_win) is_addr_off_table = true;
    }
    if (is_addr_off_table) { // addr in the entry is offset
      z3::expr addr_off = off + info_list[i].off;
      // cout << "is_addr_off_table  addr_off: " << addr_off.simplify() << endl;
      sv.mem_var.add_in_mem_table_wt(ids[i], block, is_valid, addr_off, in.extract(7, 0));
    } else {
      sv.mem_var.add_in_mem_table_wt(ids[i], block, is_valid, addr + off, in.extract(7, 0));
    }
  }
  return f;
}

// this func is only called by map helper functions
z3::expr predicate_st_n_bytes(int n, z3::expr in, z3::expr addr, smt_var& sv,
                              unsigned int block, z3::expr cond, bool enable_addr_off) {
  z3::expr f = string_to_expr("true");
  for (int i = 0; i < n; i++) {
    f = f && predicate_st_byte(in.extract(8 * i + 7, 8 * i), addr, to_expr(i, 64),
                               sv, block, cond, false, enable_addr_off);
  }
  return f;
}

inline z3::expr addr_in_range(z3::expr addr, z3::expr start, z3::expr end) {
  return (uge(addr, start) && uge(end, addr));
}

z3::expr urt_element_constrain_map_mem(z3::expr a, z3::expr v, smt_wt& urt) {
  z3::expr f = string_to_expr("true");
  // add constrains on the new symbolic value "v" according to the following cases:
  // case 1: "a" can be found in wt(addr1), the case is processed in
  // function "predicate_ld_byte", that is urt.add(new_addr, out)

  // case 2: "a" cannot be found in wt, but urt(addr1).
  // if there is no address equal to a in wt and addr1 in urt is equal to
  // a, it implies v is equal to the value of addr1
  for (int i = urt.addr.size() - 1; i >= 0; i--) {
    f = f && z3::implies((a != NULL_ADDR_EXPR) &&
                         (a == urt.addr[i]) &&
                         urt.is_valid[i],
                         v == urt.val[i]);
  }
  // case 3: "a" cannot be found in wt or urt.
  // there is no constrains on the new symbolic value "v"
  return f;
}

z3::expr urt_element_constrain(z3::expr a, z3::expr v, smt_wt& urt) {
  z3::expr f = Z3_true;
  for (int i = 0; i < urt.addr.size(); i++) {
    f = f && z3::implies((a == urt.addr[i]) &&
                         urt.is_valid[i],
                         v == urt.val[i]);
  }
  return f;
}

z3::expr predicate_ld_byte_for_one_mem_table(int table_id, mem_ptr_info& ptr_info,
    z3::expr addr, z3::expr off, smt_var& sv, z3::expr out, unsigned int block, z3::expr cond = Z3_true,
    bool enable_addr_off = true, bool is_win = false) {
  cond = ptr_info.path_cond && sv.mem_var.get_block_path_cond(block) && cond;
  smt_wt& wt = sv.mem_var._mem_tables[table_id]._wt;
  z3::expr a = addr + off;
  bool is_addr_off_table = false;
  if (enable_addr_off) {
    is_addr_off_table = (table_id == sv.mem_var.get_mem_table_id(MEM_TABLE_stack)) ||
                        (table_id == sv.mem_var.get_mem_table_id(MEM_TABLE_pkt)) ||
                        (table_id == sv.mem_var.get_mem_table_id(MEM_TABLE_pkt_ptrs)) ||
                        (table_id == sv.mem_var.get_mem_table_id(MEM_TABLE_skb));
    if (smt_var::is_win) is_addr_off_table = true;
  }

  if (is_addr_off_table) {
    a = ptr_info.off + off;
  }
  z3::expr f_found_in_wt_after_i = string_to_expr("false");
  z3::expr f = string_to_expr("true");
  // cout << "wt.addr.size(): " << wt.addr.size() << endl;
  for (int i = wt.addr.size() - 1; i >= 0; i--) {
    int is_pc_match = sv.pgm_dag.is_b_on_root2a_path(block, wt.block[i]);
    // cout << "is_pc_match: " << is_pc_match << endl;
    if (is_pc_match == INT_false) continue;
    z3::expr f_same = (a != NULL_ADDR_EXPR) && (a == wt.addr[i]) && wt.is_valid[i];
    if (is_addr_off_table) f_same = (a == wt.addr[i]) && wt.is_valid[i];

    f = f && z3::implies((!f_found_in_wt_after_i) && f_same,
                         out == wt.val[i]);
    f_found_in_wt_after_i = f_found_in_wt_after_i || f_same;
  }
  // stack does not have urt
  if (smt_var::smt_var::enable_multi_mem_tables) {
    if ((table_id == sv.mem_var.get_mem_table_id(MEM_TABLE_stack)) && (! is_win)) {
      return f;
    }
  }
  // add constrains on the element(a, out)
  smt_wt& urt = sv.mem_var._mem_tables[table_id]._urt;
  z3::expr not_found_in_wt = sv.update_is_valid();
  f = f && (not_found_in_wt == (!f_found_in_wt_after_i));
  if (is_addr_off_table) f = f && z3::implies(not_found_in_wt, urt_element_constrain(a, out, urt));
  else f = f && z3::implies(not_found_in_wt, urt_element_constrain_map_mem(a, out, urt));
  // add element in urt
  // An example that will cause a problem in equvialence check if just add (a, out) in urt
  // and add an entry in map URT using the same approach
  // example: pgm1: update k v m, lookup k m; pgm2: lookup k m
  // expected: pgm1 != pgm2, but if add (a, out) in urt, pgm1 == pgm2
  // Reason why pgm1 == pgm2: for the lookup in pgm1, because of the update, "k" can be found
  // in map WT, then the constrain on "addr_v" is that addr_v == addr_v' found in map WT,
  // and mem[addr_v'] == v because of the update. Thus, for pgm1, the update v is the same
  // as uninitialized lookup v.
  z3::expr is_valid = sv.update_is_valid();
  f = f && (is_valid == (not_found_in_wt && cond));
  urt.add(block, is_valid, a, out);
  // TODO: find another way to process safety check
  // // safety check
  // // address "a" within the memory range that does not allow ur
  // // if "a" cannot be found in memory WT, the result is false
  // f = f && z3::implies(addr_in_range(a, m_layout._stack.start, m_layout._stack.end) &&
  //                      addr_not_in_wt(a, m._mem_table._wt.addr),
  //                      string_to_expr("false"));
  // // if addr = 0, the result is false
  // f = f && z3::implies(addr == NULL_ADDR_EXPR, string_to_expr("false"));
  return f;
}

z3::expr predicate_ld_byte(z3::expr addr, z3::expr off, smt_var& sv, z3::expr out, unsigned int block, z3::expr cond,
                           bool enable_addr_off, bool is_win) {
  // cout << "predicate_ld_byte: " << endl;
  // cout << "addr: " << addr << endl;
  z3::expr f = Z3_true;
  vector<int> ids;
  vector<mem_ptr_info> info_list;
  sv.mem_var.get_mem_ptr_info(ids, info_list, addr);
  // cout << "enter predicate_ld_byte" << endl;
  // cout << "addr: " << addr << endl;
  // for (int i = 0; i < ids.size(); i++) cout << ids[i] << " " << info_list[i].off << " " << info_list[i].path_cond << endl;
  // cout << "ids.size(): " << ids.size() << endl;
  if (ids.size() == 0) {string s = "error!!!"; throw (s); return Z3_true;} // todo: addr is not a pointer
  for (int i = 0; i < ids.size(); i++) {
    f = f && predicate_ld_byte_for_one_mem_table(ids[i], info_list[i], addr, off, sv, out, block, cond, enable_addr_off, is_win);
  }
  return f;
}

z3::expr predicate_ld_n_bytes(int n, z3::expr addr, smt_var& sv, z3::expr out, unsigned int block, z3::expr cond,
                              bool enable_addr_off, bool is_win) {
  z3::expr f = predicate_ld_byte(addr, to_expr(0, 64), sv, out.extract(7, 0), block, cond, enable_addr_off, is_win);
  for (int i = 1; i < n; i++) {
    f = f && predicate_ld_byte(addr, to_expr(i, 64), sv, out.extract(8 * i + 7, 8 * i), block, cond, enable_addr_off, is_win);
  }
  return f;
}

z3::expr predicate_xadd64(z3::expr in, z3::expr addr, z3::expr off, smt_var& sv, unsigned int block, bool enable_addr_off, bool is_win) {
  z3::expr v64_1 = sv.new_var(64);
  z3::expr f = predicate_ld64(addr, off, sv, v64_1, block, enable_addr_off, is_win);
  z3::expr v64_2 = sv.new_var(64);
  f = f && (v64_2 == (v64_1 + in));
  bool bpf_st = false; // xadd64 opcode is not BPF_ST
  f = f && predicate_st64(v64_2, addr, off, sv, block, bpf_st, enable_addr_off);
  return f;
}

z3::expr predicate_xadd32(z3::expr in, z3::expr addr, z3::expr off, smt_var& sv, unsigned int block, bool enable_addr_off, bool is_win) {
  z3::expr v64_1 = sv.new_var(64);
  z3::expr f = predicate_ld32(addr, off, sv, v64_1, block, enable_addr_off, is_win);
  z3::expr v64_2 = sv.new_var(64);
  f = f && (v64_2 == (v64_1 + in));
  bool bpf_st = false; // xadd32 opcode is not BPF_ST
  f = f && predicate_st32(v64_2, addr, off, sv, block, bpf_st, enable_addr_off);
  return f;
}

// out == *(u8*)skb[off], out: bv8
z3::expr predicate_ldskb_byte_cond(z3::expr off, smt_var& sv, z3::expr out,
                                   z3::expr cond, unsigned int block = 0) {
  z3::expr f = Z3_true;
  int pkt_sz = mem_t::_layout._pkt_sz;
  if (pkt_sz == 0) return f; // mean no constraints
  z3::expr active_cond = sv.mem_var.get_block_path_cond(block) && cond;
  z3::expr recorded_off = z3::ite(active_cond, off, to_expr((uint64_t)0));
  f = f && z3::implies(active_cond, ugt(to_expr((uint64_t)pkt_sz), off));
  // todo: check the off range
  int table_id = sv.mem_var.get_mem_table_id(MEM_TABLE_pkt);
  // skb stable has no wt, so only need to search off in the urt
  smt_wt& urt = sv.mem_var._mem_tables[table_id]._urt;
  f = f && z3::implies(active_cond, urt_element_constrain(off, out, urt));
  z3::expr is_valid = sv.update_is_valid();
  f = f && (is_valid == active_cond);
  urt.add(block, is_valid, recorded_off, out);
  return f;
}

z3::expr predicate_ldskb_byte(z3::expr off, smt_var& sv, z3::expr out, unsigned int block = 0) {
  return predicate_ldskb_byte_cond(off, sv, out, Z3_true, block);
}

// out == packet payload[off], out: bv8
z3::expr predicate_ldpkt_data_byte_cond(z3::expr off, smt_var& sv, z3::expr out,
                                        z3::expr cond, unsigned int block = 0) {
  z3::expr f = Z3_true;
  int pkt_sz = mem_t::_layout._pkt_sz;
  if (pkt_sz == 0) return Z3_false;
  z3::expr active_cond = sv.mem_var.get_block_path_cond(block) && cond;
  z3::expr recorded_off = z3::ite(active_cond, off, to_expr((uint64_t)0));
  f = f && z3::implies(active_cond, ugt(to_expr((uint64_t)pkt_sz), off));
  int table_id = sv.mem_var.get_mem_table_id(MEM_TABLE_pkt);
  smt_wt& wt = sv.mem_var._mem_tables[table_id]._wt;
  z3::expr found_in_wt = Z3_false;
  for (int i = wt.addr.size() - 1; i >= 0; i--) {
    int is_pc_match = sv.pgm_dag.is_b_on_root2a_path(block, wt.block[i]);
    if (is_pc_match == INT_false) continue;
    z3::expr f_same = active_cond && (off == wt.addr[i]) && wt.is_valid[i];
    f = f && z3::implies((!found_in_wt) && f_same, out == wt.val[i]);
    found_in_wt = found_in_wt || f_same;
  }
  smt_wt& urt = sv.mem_var._mem_tables[table_id]._urt;
  z3::expr read_from_input = active_cond && (!found_in_wt);
  f = f && z3::implies(read_from_input, urt_element_constrain(off, out, urt));
  z3::expr is_valid = sv.update_is_valid();
  f = f && (is_valid == read_from_input);
  urt.add(block, is_valid, recorded_off, out);
  return f;
}

// packet payload[off] = in, in: bv8
z3::expr predicate_stpkt_data_byte_cond(z3::expr in, z3::expr off, smt_var& sv,
                                        z3::expr cond, unsigned int block = 0) {
  z3::expr f = Z3_true;
  int pkt_sz = mem_t::_layout._pkt_sz;
  if (pkt_sz == 0) return Z3_false;
  z3::expr active_cond = sv.mem_var.get_block_path_cond(block) && cond;
  z3::expr recorded_off = z3::ite(active_cond, off, to_expr((uint64_t)0));
  f = f && z3::implies(active_cond, ugt(to_expr((uint64_t)pkt_sz), off));
  int table_id = sv.mem_var.get_mem_table_id(MEM_TABLE_pkt);
  z3::expr is_valid = sv.update_is_valid();
  f = f && (is_valid == active_cond);
  sv.mem_var.add_in_mem_table_wt(table_id, block, is_valid, recorded_off,
                                 in.extract(7, 0));
  return f;
}

// out == skb payload[off], out: bv8
z3::expr predicate_ldskb_data_byte_cond(z3::expr off, smt_var& sv, z3::expr out,
                                        z3::expr cond, unsigned int block = 0) {
  z3::expr f = Z3_true;
  int skb_sz = mem_t::_layout._skb_max_sz;
  if (skb_sz == 0) return Z3_false;
  z3::expr active_cond = sv.mem_var.get_block_path_cond(block) && cond;
  z3::expr recorded_off = z3::ite(active_cond, off, to_expr((uint64_t)0));
  f = f && z3::implies(active_cond, ugt(to_expr((uint64_t)skb_sz), off));
  int table_id = sv.mem_var.get_mem_table_id(MEM_TABLE_skb);
  smt_wt& wt = sv.mem_var._mem_tables[table_id]._wt;
  z3::expr found_in_wt = Z3_false;
  for (int i = wt.addr.size() - 1; i >= 0; i--) {
    int is_pc_match = sv.pgm_dag.is_b_on_root2a_path(block, wt.block[i]);
    if (is_pc_match == INT_false) continue;
    z3::expr f_same = active_cond && (off == wt.addr[i]) && wt.is_valid[i];
    f = f && z3::implies((!found_in_wt) && f_same, out == wt.val[i]);
    found_in_wt = found_in_wt || f_same;
  }
  smt_wt& urt = sv.mem_var._mem_tables[table_id]._urt;
  z3::expr read_from_input = active_cond && (!found_in_wt);
  f = f && z3::implies(read_from_input, urt_element_constrain(off, out, urt));
  z3::expr is_valid = sv.update_is_valid();
  f = f && (is_valid == read_from_input);
  urt.add(block, is_valid, recorded_off, out);
  return f;
}

// skb payload[off] = in, in: bv8
z3::expr predicate_stskb_data_byte_cond(z3::expr in, z3::expr off, smt_var& sv,
                                        z3::expr cond, unsigned int block = 0) {
  z3::expr f = Z3_true;
  int skb_sz = mem_t::_layout._skb_max_sz;
  if (skb_sz == 0) return Z3_false;
  z3::expr active_cond = sv.mem_var.get_block_path_cond(block) && cond;
  z3::expr recorded_off = z3::ite(active_cond, off, to_expr((uint64_t)0));
  f = f && z3::implies(active_cond, ugt(to_expr((uint64_t)skb_sz), off));
  int table_id = sv.mem_var.get_mem_table_id(MEM_TABLE_skb);
  z3::expr is_valid = sv.update_is_valid();
  f = f && (is_valid == active_cond);
  sv.mem_var.add_in_mem_table_wt(table_id, block, is_valid, recorded_off,
                                 in.extract(7, 0));
  return f;
}

// out == *(u8*)skb[off], out: bv64
z3::expr predicate_ldskbh(z3::expr off, smt_var& sv, z3::expr out, unsigned int block) {
  return ((out.extract(63, 16) == to_expr(0, 48)) &&
          predicate_ldskb_byte(off, sv, out.extract(7, 0), block) &&
          predicate_ldskb_byte(off + 1, sv, out.extract(15, 8), block));
}

// return the FOL formula that x[idx] is the latest write in x
// that is, for any i > idx, x[idx] != x[i]
z3::expr latest_write_element(int idx, vector<z3::expr>& is_valid_list, vector<z3::expr>& x) {
  z3::expr f = string_to_expr("true");
  for (int i = x.size() - 1; i > idx; i--) {
    f = f && ((x[idx] != x[i]) || (! is_valid_list[i]));
  }
  return f;
}

// return the FOL formula that a (a!=null) can be found in x
// that is, for each x[i], a != x[i]
z3::expr addr_in_addrs_map_mem(z3::expr& a, vector<z3::expr>& is_valid_list, vector<z3::expr>& x) {
  z3::expr f = string_to_expr("false");
  for (int i = 0; i < x.size(); i++) {
    f = f || ((a != NULL_ADDR_EXPR) && (a == x[i]) && is_valid_list[i]);
  }
  return f;
}

z3::expr addr_in_addrs(z3::expr a, vector<z3::expr>& is_valid_list, vector<z3::expr>& x) {
  z3::expr f = string_to_expr("false");
  for (int i = 0; i < x.size(); i++) {
    f = f || ((a == x[i]) && is_valid_list[i]);
  }
  return f;
}

z3::expr addr_in_mem_range(z3::expr addr, z3::expr mem_s, z3::expr mem_e) {
  // 1. mem_s <= addr; 2. addr <= mem_e
  return ule(mem_s, addr) && ule(addr, mem_e);
}

// pkt address only in mem_p1 wt => pkt address in mem_p1 urt && same value in wt and urt
z3::expr array_mem_addr_in_one_wt(smt_var& sv1, smt_var& sv2, int mem_sz, int mem_table_type, int map_id) {
  z3::expr f = Z3_true;
  if (mem_sz == 0) return f;
  int id1 = sv1.mem_var.get_mem_table_id(mem_table_type, map_id);
  int id2 = sv2.mem_var.get_mem_table_id(mem_table_type, map_id);
  assert(id1 != -1);
  assert(id2 != -1);
  smt_wt& wt1 = sv1.mem_var._mem_tables[id1]._wt;
  smt_wt& wt2 = sv2.mem_var._mem_tables[id2]._wt;
  smt_wt& urt1 = sv1.mem_var._mem_tables[id1]._urt;

  // get mem_s and mem_e according to mem_table_type and map_id
  // sv1 and sv2 have the same mem_s and mem_e
  z3::expr mem_s = sv1.get_mem_start(mem_table_type, map_id);
  z3::expr mem_e = sv1.get_mem_end(mem_table_type, map_id);

  for (int i = wt1.size() - 1; i >= 0; i--) {
    z3::expr iv_out = wt1.is_valid[i];
    z3::expr a_out = wt1.addr[i];
    z3::expr v_out = wt1.val[i];
    z3::expr f_a_out = iv_out && latest_write_element(i, wt1.is_valid, wt1.addr);
    z3::expr f_a_not_in_wt2 = !addr_in_addrs(a_out, wt2.is_valid, wt2.addr);
    z3::expr f_a_in_urt1 = addr_in_addrs(a_out, urt1.is_valid, urt1.addr);
    z3::expr a_out_in_mem = Z3_true;
    if (! smt_var::enable_multi_mem_tables) {
      a_out_in_mem = addr_in_mem_range(a_out, mem_s, mem_e);
    }

    f = f && z3::implies(a_out_in_mem && f_a_out && f_a_not_in_wt2, f_a_in_urt1);


    for (int j = 0; j < urt1.size(); j++) {
      z3::expr iv_in = urt1.is_valid[j];
      z3::expr a_in = urt1.addr[j];
      z3::expr v_in = urt1.val[j];

      f = f && z3::implies(a_out_in_mem && iv_in && f_a_out &&
                           f_a_not_in_wt2 && (a_out == a_in),
                           v_out == v_in);
    }
  }
  return f;
}

// offs = offs_1[reg_ptr_type] + offs_2[reg_ptr_type]
void get_offs_in_both_output_offs(unordered_set<int>&offs, int reg_ptr_type,
                                  unordered_map<int, unordered_set<int>>& offs_1,
                                  unordered_map<int, unordered_set<int>>& offs_2) {
  offs.clear();
  auto find1 = offs_1.find(reg_ptr_type);
  if (find1 != offs_1.end()) {
    for (auto off : find1->second) {
      offs.insert(off);
    }
  }
  auto find2 = offs_2.find(reg_ptr_type);
  if (find2 != offs_2.end()) {
    for (auto off : find2->second) {
      offs.insert(off);
    }
  }
}

// offs = offs_1[reg_ptr_type] - offs_2[reg_ptr_type]
void get_offs_in_one_output_offs(unordered_set<int>&offs, int reg_ptr_type,
                                 unordered_map<int, unordered_set<int>>& offs_1,
                                 unordered_map<int, unordered_set<int>>& offs_2) {
  offs.clear();
  auto find1 = offs_1.find(reg_ptr_type);
  auto find2 = offs_2.find(reg_ptr_type);
  if (find1 == offs_1.end()) return;
  if (find2 == offs_1.end()) {
    for (auto off : find1->second) {
      offs.insert(off);
    }
    return;
  }
  for (auto off : find1->second) {
    if (find2->second.find(off) == find2->second.end()) {
      offs.insert(off);
    }
  }
}

z3::expr ld_byte_from_wt_by_off(z3::expr off, smt_wt& wt, z3::expr out) {
  z3::expr a = off;
  z3::expr f = Z3_true;
  z3::expr f_found_after_i = Z3_false;
  for (int i = wt.addr.size() - 1; i >= 0; i--) {
    z3::expr f_found_i = wt.is_valid[i] && (a == wt.addr[i]);
    f = f && z3::implies((!f_found_after_i) && f_found_i, // latest write
                         out == wt.val[i]);
    f_found_after_i = f_found_after_i || f_found_i;
  }
  return f;
}

z3::expr ld_byte_from_urt_by_off(z3::expr off, smt_wt& urt, z3::expr out) {
  z3::expr a = off;
  z3::expr f = Z3_true;
  for (int i = 0; i < urt.addr.size(); i++) {
    z3::expr f_found_i = urt.is_valid[i] && (a == urt.addr[i]);
    f = f && z3::implies(f_found_i, out == urt.val[i]);
  }
  return f;
}

z3::expr smt_array_mem_eq_chk_win_one_mem(unordered_set<int>& offs, smt_var& sv, int table_id, int reg_ptr_type) {
  z3::expr f = Z3_true;
  smt_wt& wt = sv.mem_var._mem_tables[table_id]._wt;
  smt_wt& urt = sv.mem_var._mem_tables[table_id]._urt;
  // each off should be found in input(urt)
  for (auto off : offs) {
    z3::expr f_off_in_urt = addr_in_addrs(to_expr(off), urt.is_valid, urt.addr);
    f = f && f_off_in_urt;
  }
  // each off should be the same as input(urt)
  for (auto off : offs) {
    z3::expr off_expr = to_expr(off);
    z3::expr v_out = sv.smt_out.off_val_expr(reg_ptr_type, off);
    z3::expr v_in = smt_input::off_val_expr(reg_ptr_type, off);
    z3::expr f1 = ld_byte_from_wt_by_off(off_expr, wt, v_out);
    z3::expr f2 = ld_byte_from_urt_by_off(off_expr, urt, v_in);
    f = f && z3::implies(f1 && f2, v_out == v_in);
  }
  return f;
}

z3::expr smt_array_mem_eq_chk_win(smt_var& sv1, smt_var& sv2, int mem_sz, int mem_table_type, int map_id) {
  if (mem_sz == 0) return Z3_true;
  int reg_ptr_type = mem_table_type_2_reg_ptr_type(mem_table_type);
  assert(reg_ptr_type != -1);
  unordered_set<int> offs_12, offs_1, offs_2;
  get_offs_in_both_output_offs(offs_12, reg_ptr_type, sv1.smt_out.output_var.mem, sv2.smt_out.output_var.mem);
  get_offs_in_one_output_offs(offs_1, reg_ptr_type, sv1.smt_out.output_var.mem, sv2.smt_out.output_var.mem);
  get_offs_in_one_output_offs(offs_2, reg_ptr_type, sv2.smt_out.output_var.mem, sv1.smt_out.output_var.mem);

  int id1 = sv1.mem_var.get_mem_table_id(mem_table_type, map_id);
  int id2 = sv2.mem_var.get_mem_table_id(mem_table_type, map_id);

  assert(id1 != -1);
  assert(id2 != -1);
  z3::expr f = Z3_true;
  smt_wt& wt1 = sv1.mem_var._mem_tables[id1]._wt;
  smt_wt& wt2 = sv2.mem_var._mem_tables[id2]._wt;

  // case 1: offsets written in both programs
  for (auto off : offs_12) {
    z3::expr off_expr = to_expr(off);
    z3::expr v1 = sv1.smt_out.off_val_expr(reg_ptr_type, off);
    z3::expr v2 = sv2.smt_out.off_val_expr(reg_ptr_type, off);
    z3::expr f1 = ld_byte_from_wt_by_off(off_expr, wt1, v1);
    z3::expr f2 = ld_byte_from_wt_by_off(off_expr, wt2, v2);
    f = f && z3::implies(f1 && f2, v1 == v2);
  }
  // case 2: offsets in program 1 not program 2
  f = f && smt_array_mem_eq_chk_win_one_mem(offs_1, sv1, id1, reg_ptr_type);
  // case 3: offsets in program 2 not program 1
  f = f && smt_array_mem_eq_chk_win_one_mem(offs_2, sv2, id2, reg_ptr_type);
  return f;
}

// [mem_s, mem_e], addr-based memory start and end addresses
// 1. address in both mem_p1 wt and mem_p2 wt => same value (latest write)
// 2. address in one of wts => value (latest write) == input
z3::expr smt_array_mem_eq_chk(smt_var& sv1, smt_var& sv2, int mem_sz,
                              int mem_table_type, bool is_win, int map_id = -1) {
  if ((is_win) && (map_id == -1)) {
    // since win eq's memory table is off-based, don't need mem_s, mem_e
    z3::expr f = smt_array_mem_eq_chk_win(sv1, sv2, mem_sz, mem_table_type, map_id);
    return f;
  }
  if (mem_sz == 0) return Z3_true;
  int id1 = sv1.mem_var.get_mem_table_id(mem_table_type, map_id);
  int id2 = sv2.mem_var.get_mem_table_id(mem_table_type, map_id);
  assert(id1 != -1);
  assert(id2 != -1);
  z3::expr f = Z3_true;
  smt_wt& wt1 = sv1.mem_var._mem_tables[id1]._wt;
  smt_wt& wt2 = sv2.mem_var._mem_tables[id2]._wt;
  // get mem_s and mem_e according to mem_table_type and map_id
  // sv1 and sv2 have the same mem_s and mem_e
  z3::expr mem_s = sv1.get_mem_start(mem_table_type, map_id);
  z3::expr mem_e = sv1.get_mem_end(mem_table_type, map_id);
  // case 1: pkt address in both wts, latest write should be the same
  if ((wt1.size() > 0) && (wt2.size() > 0)) {
    for (int i = wt1.size() - 1; i >= 0; i--) {
      z3::expr iv1 = wt1.is_valid[i];
      z3::expr a1 = wt1.addr[i];
      z3::expr v1 = wt1.val[i];
      z3::expr f_a1 = latest_write_element(i, wt1.is_valid, wt1.addr);
      z3::expr a1_in_mem = Z3_true;
      if (! smt_var::enable_multi_mem_tables) {
        a1_in_mem = addr_in_mem_range(a1, mem_s, mem_e);
      }

      for (int j = wt2.size() - 1; j >= 0; j--) {
        z3::expr iv2 = wt2.is_valid[j];
        z3::expr a2 = wt2.addr[j];
        z3::expr v2 = wt2.val[j];
        z3::expr f_a2 = latest_write_element(j, wt2.is_valid, wt2.addr);
        z3::expr a2_in_mem = Z3_true;

        f = f && z3::implies(a1_in_mem && iv1 && iv2 && f_a1 && f_a2 && (a1 == a2), v1 == v2);
      }
    }
  }
  // case 2: pkt address in one of wts
  // f = f && pkt_addr_in_one_wt(sv1, sv2) && pkt_addr_in_one_wt(sv2, sv1);
  z3::expr f1 = array_mem_addr_in_one_wt(sv1, sv2, mem_sz, mem_table_type, map_id);
  z3::expr f2 = array_mem_addr_in_one_wt(sv2, sv1, mem_sz, mem_table_type, map_id);
  z3::expr pkt_eq = sv1.update_is_valid();
  z3::expr pkt_eq1 = sv1.update_is_valid();
  z3::expr pkt_eq2 = sv1.update_is_valid();
  // cout << "smt_pkt_eq_chk, pkt_eq:" << pkt_eq << " " << pkt_eq1 << " " << pkt_eq2 << endl;
  return z3::implies((pkt_eq == f) && (pkt_eq1 == f1) && (pkt_eq2 == f2), pkt_eq && pkt_eq1 && pkt_eq2);
}

z3::expr key_not_found_after_idx(z3::expr key, int idx, smt_map_wt& m_wt) {
  z3::expr f_found = string_to_expr("false");
  int k_sz = key.get_sort().bv_size();
  for (int i = m_wt.size() - 1; i > idx; i--) {
    f_found = f_found || ((m_wt.is_valid[i] == Z3_true) &&
                          (key == m_wt.key[i]));
  }
  return (!f_found);
}

z3::expr key_not_in_map_wt(z3::expr k, smt_map_wt& m_wt, smt_var& sv, bool same_pgms, unsigned int block) {
  z3::expr f = string_to_expr("false");
  for (int i = 0; i < m_wt.key.size(); i++) {
    if (same_pgms) {
      int is_pc_match = sv.pgm_dag.is_b_on_root2a_path(block, m_wt.block[i]);
      // cout << "is_pc_match: " << is_pc_match << endl;
      if (is_pc_match == INT_false) continue;
    }

    f = f || ((m_wt.is_valid[i] == Z3_true) && (k == m_wt.key[i]));
  }
  return (!f);
}

z3::expr ld_byte_from_wt(z3::expr addr, smt_wt& wt, z3::expr out) {
  z3::expr a = addr;
  z3::expr f = string_to_expr("true");
  z3::expr f_found_after_i = string_to_expr("false");
  for (int i = wt.addr.size() - 1; i >= 0; i--) {
    z3::expr f_found_i = wt.is_valid[i] && (a == wt.addr[i]) && (a != NULL_ADDR_EXPR);
    f = f && z3::implies((!f_found_after_i) && f_found_i, // latest write
                         out == wt.val[i]);
    f_found_after_i = f_found_after_i || f_found_i;
  }
  return f;
}

z3::expr ld_n_bytes_from_wt(int n, z3::expr addr, smt_wt& wt, z3::expr out) {
  z3::expr f = string_to_expr("true");
  for (int i = 0; i < n; i++) {
    f = f && ld_byte_from_wt(addr + i, wt, out.extract(8 * i + 7, 8 * i));
  }
  return f;
}

z3::expr ld_byte_from_urt(z3::expr addr, smt_wt& urt, z3::expr out) {
  z3::expr a = addr;
  z3::expr f = string_to_expr("true");
  for (int i = 0; i < urt.addr.size(); i++) {
    f = f && z3::implies((a == urt.addr[i]) && (a != NULL_ADDR_EXPR), out == urt.val[i]);
  }
  return f;
}

z3::expr ld_n_bytes_from_urt(int n, z3::expr addr, smt_wt& urt, z3::expr out) {
  z3::expr f = string_to_expr("true");
  for (int i = 0; i < n; i++) {
    f = f && ld_byte_from_urt(addr + i, urt, out.extract(8 * i + 7, 8 * i));
  }
  return f;
}

void get_k_addr_v_and_constraints_list(vector<z3::expr>& k_list, vector<z3::expr>& f_k_list,
                                       vector<z3::expr>& addr_list, int map_id, smt_var& sv) {
  k_list.clear();
  addr_list.clear();
  f_k_list.clear();
  map_wt& map = sv.mem_var._map_tables[map_id];
  for (int i = 0; i < map._wt.size(); i++) {
    k_list.push_back(map._wt.key[i]);
    addr_list.push_back(map._wt.addr_v[i]);
  }
  for (int i = 0; i < map._urt.size(); i++) {
    k_list.push_back(map._urt.key[i]);
    addr_list.push_back(map._urt.addr_v[i]);
  }

  // generate constraints for each key in map wt
  // constraints: 1. key is the latest key in wt; 2. key entry is valid
  for (int i = 0; i < map._wt.size(); i++) {
    z3::expr f_k = key_not_found_after_idx(map._wt.key[i], i, map._wt) && map._wt.is_valid[i];
    f_k_list.push_back(f_k);
  }
  // generate constraints for each key in map urt
  // constraints: 1. key is not in the map wt; 2. key entry is valid
  for (int i = 0; i < map._urt.size(); i++) {
    z3::expr f_k = key_not_in_map_wt(map._urt.key[i], map._wt, sv) && map._urt.is_valid[i];
    f_k_list.push_back(f_k);
  }
}

// for map equivalence check
z3::expr ld_byte_from_map_mem_table(z3::expr addr, mem_table& mem_tbl, z3::expr out) {
  z3::expr f_wt = ld_byte_from_wt(addr, mem_tbl._wt, out);
  z3::expr f_not_in_wt = ! addr_in_addrs_map_mem(addr, mem_tbl._wt.is_valid, mem_tbl._wt.addr);
  z3::expr f_urt = ld_byte_from_urt(addr, mem_tbl._urt, out);
  return f_wt && z3::implies(f_not_in_wt, f_urt);
}

z3::expr ld_n_bytes_from_map_mem_table(int n, z3::expr addr, mem_table& mem_tbl, z3::expr out) {
  z3::expr f = Z3_true;
  for (int i = 0; i < n; i++) {
    f = f && ld_byte_from_map_mem_table(addr + i, mem_tbl, out.extract(8 * i + 7, 8 * i));
  }
  return f;
}

void get_v_out_and_constraints_list(vector<z3::expr>& v_out_list, vector<z3::expr>& f_v_out_list,
                                    int map_id, smt_var& sv) {
  v_out_list.clear();
  f_v_out_list.clear();
  int v_sz = mem_t::map_val_sz(map_id);
  map_wt& map = sv.mem_var._map_tables[map_id];
  int mem_id = sv.mem_var.get_mem_table_id(MEM_TABLE_map, map_id);
  mem_table& mem = sv.mem_var._mem_tables[mem_id];
  // load final output map value from both map mem wt and urt table.
  for (int i = 0; i < map._wt.size(); i++) {
    z3::expr addr = map._wt.addr_v[i];
    z3::expr v = sv.update_val(v_sz);
    v_out_list.push_back(v);
    z3::expr f_v_out = ld_n_bytes_from_map_mem_table(v_sz / NUM_BYTE_BITS, addr, mem, v);
    f_v_out_list.push_back(f_v_out);
  }
  for (int i = 0; i < map._urt.size(); i++) {
    z3::expr addr = map._urt.addr_v[i];
    z3::expr v = sv.update_val(v_sz);
    v_out_list.push_back(v);
    z3::expr f_v_out = ld_n_bytes_from_map_mem_table(v_sz / NUM_BYTE_BITS, addr, mem, v);
    f_v_out_list.push_back(f_v_out);
  }
}

void get_v_in_and_constraints_list(vector<z3::expr>& v_in_list, vector<z3::expr>& f_v_in_list,
                                   int map_id, smt_var& sv) {
  v_in_list.clear();
  f_v_in_list.clear();
  map_wt& map = sv.mem_var._map_tables[map_id];
  int v_sz = mem_t::map_val_sz(map_id);
  int table_id = sv.mem_var.get_mem_table_id(MEM_TABLE_map, map_id);
  smt_wt& mem_urt = sv.mem_var._mem_tables[table_id]._urt;
  for (int i = 0; i < map._urt.size(); i++) {
    z3::expr v_in = sv.update_val(v_sz);
    v_in_list.push_back(v_in);
    z3::expr f_v_in = ld_n_bytes_from_urt(v_sz / NUM_BYTE_BITS, map._urt.addr_v[i], mem_urt, v_in);
    f_v_in_list.push_back(f_v_in);
  }
}

// key in map1, not map2; the corresponding v_in == v_out
z3::expr smt_one_map_eq_chk_k_in_one_map(vector<z3::expr>& k1_list, vector<z3::expr>& f_k1_list,
    vector<z3::expr>& addr_v1_list, vector<z3::expr>& v1_list, vector<z3::expr>& f_v1_list,
    int map_id, smt_var& sv1, smt_var& sv2) {
  z3::expr f = Z3_true;
  vector<z3::expr> v1_in_list, f_v1_in_list;
  // get v_in and v's constraints from map urt and mem urt
  get_v_in_and_constraints_list(v1_in_list, f_v1_in_list, map_id, sv1);
  map_wt& map1 = sv1.mem_var._map_tables[map_id];
  map_wt& map2 = sv2.mem_var._map_tables[map_id];
  for (int i = 0; i < k1_list.size(); i++) {
    z3::expr addr_v1 = addr_v1_list[i];
    z3::expr f_k1_not_in_map2 = key_not_in_map_wt(k1_list[i], map2._wt, sv2) && // k1 not in map2 wt
                                key_not_in_map_wt(k1_list[i], map2._urt, sv2);   // k1 not in map2 urt
    z3::expr f_k1_in_map1_urt = !key_not_in_map_wt(k1_list[i], map1._urt, sv1);
    f = f && z3::implies(f_k1_not_in_map2 && f_k1_list[i], f_k1_in_map1_urt);

    for (int j = 0; j < map1._urt.size(); j++) {
      z3::expr k1_in = map1._urt.key[j];
      z3::expr addr_v1_in = map1._urt.addr_v[j];
      z3::expr iv_k1_in = map1._urt.is_valid[j];
      z3::expr f_found_same_key = iv_k1_in && (k1_list[i] == k1_in) && f_k1_list[i] && f_k1_not_in_map2;
      z3::expr f_k_both_inexist = (addr_v1 == NULL_ADDR_EXPR) && (addr_v1_in == NULL_ADDR_EXPR);
      z3::expr v_eq = sv1.update_is_valid();
      // cout << "one_map: " << v_eq << " " << v1_list[i] << " " << v1_in_list[j] << endl;
      z3::expr f_k_both_exist = z3::implies(f_v1_list[i] && f_v1_in_list[j] &&
                                            (v_eq == (v1_list[i] == v1_in_list[j])),
                                            (addr_v1 != NULL_ADDR_EXPR) &&
                                            (addr_v1_in != NULL_ADDR_EXPR) && v_eq);
      f = f && z3::implies(f_found_same_key, f_k_both_inexist || f_k_both_exist);
    }
  }
  return f;
}

z3::expr smt_one_map_eq_chk_k_in_both_map(vector<z3::expr>& k1_list, vector<z3::expr>& rhs_key_list,
    vector<z3::expr>& f_k1_list, vector<z3::expr>& rhs_key_valid_list,
    vector<z3::expr>& addr_v1_list, vector<z3::expr>& addr_v2_list,
    vector<z3::expr>& v1_list, vector<z3::expr>& v2_list,
    vector<z3::expr>& f_v1_list, vector<z3::expr>& f_v2_list,
    smt_var& sv) {
  z3::expr f = Z3_true;
  for (int i = 0; i < k1_list.size(); i++) {
    z3::expr addr_v1 = addr_v1_list[i];
    for (int j = 0; j < rhs_key_list.size(); j++) {
      z3::expr addr_v2 = addr_v2_list[j];
      z3::expr f_found_same_key = (k1_list[i] == rhs_key_list[j]) && f_k1_list[i] && rhs_key_valid_list[j];
      z3::expr f_k_both_inexist = (addr_v1 == NULL_ADDR_EXPR) && (addr_v2 == NULL_ADDR_EXPR);
      z3::expr v_eq = sv.update_is_valid();
      // cout << "both_map: " << v_eq << " " << v1_list[i] << " " << v2_list[j] << endl;
      z3::expr f_k_both_exist = z3::implies(f_v1_list[i] && f_v2_list[j] &&
                                            (v_eq == (v1_list[i] == v2_list[j])),
                                            (addr_v1 != NULL_ADDR_EXPR) &&
                                            (addr_v2 != NULL_ADDR_EXPR) && v_eq);
      f = f && z3::implies(f_found_same_key, f_k_both_inexist || f_k_both_exist);
    }
  }
  return f;
}

z3::expr smt_one_map_eq_chk(int map_id, smt_var& sv1, smt_var& sv2) {
  // cout << "smt_one_map_eq_chk: " << map_id << endl;
  // generate and store all keys in map1/map2 wt/urt and keys' corresponding addr_v and constraints
  vector<z3::expr> k1_list, rhs_key_list, addr_v1_list, addr_v2_list, f_k1_list, rhs_key_valid_list;
  get_k_addr_v_and_constraints_list(k1_list, f_k1_list, addr_v1_list, map_id, sv1);
  get_k_addr_v_and_constraints_list(rhs_key_list, rhs_key_valid_list, addr_v2_list, map_id, sv2);
  // all values of keys in map1/map2 wt/urt
  vector<z3::expr> v1_out_list, v2_out_list, f_v1_out_list, f_v2_out_list;
  get_v_out_and_constraints_list(v1_out_list, f_v1_out_list, map_id, sv1);
  get_v_out_and_constraints_list(v2_out_list, f_v2_out_list, map_id, sv2);
  z3::expr f = Z3_true;
  // cout << "list1 print" << endl;
  // for (int i = 0; i < k1_list.size(); i++) {
  //   cout << k1_list[i] << " " << addr_v1_list[i] << " " << f_k1_list[i] << endl;
  // }
  // cout << "list2 print" << endl;
  // for (int i = 0; i < rhs_key_list.size(); i++) {
  //   cout << rhs_key_list[i] << " " << addr_v2_list[i] << " " << rhs_key_valid_list[i] << endl;
  // }
  z3::expr map_eq1 = sv1.update_is_valid();
  z3::expr map_eq2 = sv1.update_is_valid();
  z3::expr map_eq3 = sv1.update_is_valid();
  // cout << "smt_one_map_eq_chk: " << map_eq1 << " " << map_eq2 << " " << map_eq3 << endl;
  z3::expr f1 = smt_one_map_eq_chk_k_in_both_map(k1_list, rhs_key_list, f_k1_list, rhs_key_valid_list,
                addr_v1_list, addr_v2_list, v1_out_list, v2_out_list, f_v1_out_list, f_v2_out_list, sv1);
  z3::expr f2 = smt_one_map_eq_chk_k_in_one_map(k1_list, f_k1_list, addr_v1_list,
                v1_out_list, f_v1_out_list, map_id, sv1, sv2); // k in map1 not in map2
  z3::expr f3 = smt_one_map_eq_chk_k_in_one_map(rhs_key_list, rhs_key_valid_list, addr_v2_list,
                v2_out_list, f_v2_out_list, map_id, sv2, sv1); // k in map2 not in map1
  f = z3::implies(map_eq1 == f1, map_eq1) &&
      z3::implies(map_eq2 == f2, map_eq2) &&
      z3::implies(map_eq3 == f3, map_eq3);
  return f;
}

// add the constrains on the input equivalence setting
// the same k/v in map_p1 URT == map_p2 URT
// each key "k" in map_p1 URT, if "k" is in map_p2 URT => 1 or 2
// 1. "k" is not in the input map, i.e., the corresponding addr_v both NULL
// 2. "k" is in the input map, load v_p1 and v_p2 from mem URT, the corresponding v_p1 == v_p2
z3::expr smt_one_map_set_same_input(int map_id, smt_var& sv1, smt_var& sv2) {
  z3::expr f = string_to_expr("true");
  int k_sz = mem_t::map_key_sz(map_id);
  int v_sz = mem_t::map_val_sz(map_id);
  smt_map_wt& map1_urt = sv1.mem_var._map_tables[map_id]._urt;
  smt_map_wt& map2_urt = sv2.mem_var._map_tables[map_id]._urt;
  int mem_table_id1 = sv1.mem_var.get_mem_table_id(MEM_TABLE_map, map_id);
  int mem_table_id2 = sv2.mem_var.get_mem_table_id(MEM_TABLE_map, map_id);

  // compute and store memory load constrains on v for map2 URT
  // to avoid repetitive computation
  vector<z3::expr> v2, f_v2;
  for (int i = 0; i < map2_urt.size(); i++) {
    z3::expr addr_v = map2_urt.addr_v[i];
    z3::expr v = sv2.update_val(v_sz);
    smt_wt& mem_urt = sv2.mem_var._mem_tables[mem_table_id2]._urt;
    z3::expr f_v = ld_n_bytes_from_urt(v_sz / NUM_BYTE_BITS, addr_v, mem_urt, v);
    v2.push_back(v);
    f_v2.push_back(f_v);
  }

  for (int i = 0; i < map1_urt.size(); i++) {
    z3::expr k1 = map1_urt.key[i];

    z3::expr addr_v1 = map1_urt.addr_v[i];
    z3::expr v1 = sv1.update_val(v_sz);
    smt_wt& mem1_urt = sv1.mem_var._mem_tables[mem_table_id1]._urt;

    z3::expr f_v1 = ld_n_bytes_from_urt(v_sz / NUM_BYTE_BITS, addr_v1, mem1_urt, v1);
    for (int j = 0; j < map2_urt.size(); j++) {
      z3::expr rhs_key = map2_urt.key[j];
      z3::expr addr_v2 = map2_urt.addr_v[j];

      z3::expr f_k_both_inexist = (addr_v1 == NULL_ADDR_EXPR) && (addr_v2 == NULL_ADDR_EXPR);
      z3::expr f_k_both_exist = (addr_v1 != NULL_ADDR_EXPR) && (addr_v2 != NULL_ADDR_EXPR);
      // set the constrains on addr_v1, addr_v2, v1, v2
      f = f && z3::implies((map1_urt.is_valid[i] == Z3_true) &&
                           (map2_urt.is_valid[j] == Z3_true) &&
                           (k1 == rhs_key),
                           f_k_both_inexist ||
                           (f_k_both_exist && f_v1 && f_v2[j] && (v1 == v2[j])));
    }
  }
  return f;
}

z3::expr smt_map_set_same_input(smt_var& sv1, smt_var& sv2) {
  z3::expr f = string_to_expr("true");
  for (int map_id = 0; map_id < mem_t::maps_number(); map_id++) {
    if (! smt_var::is_win) {
      f = f && smt_one_map_set_same_input(map_id, sv1, sv2);
    } else {
      // map table can only be modified by function call,
      // assume there is no function call in window program eq check
      int max_num = mem_t::map_max_entries(map_id) * mem_t::map_val_sz(map_id) / NUM_BYTE_BITS;
      f = f && smt_array_mem_set_same_input(sv1, sv2, max_num, MEM_TABLE_map, map_id);
    }
  }
  return f;
}

z3::expr smt_map_eq_chk(smt_var& sv1, smt_var& sv2) {
  z3::expr f = string_to_expr("true");
  for (int map_id = 0; map_id < mem_t::maps_number(); map_id++) {
    if (! smt_var::is_win) {
      f = f && smt_one_map_eq_chk(map_id, sv1, sv2);
    } else {
      // map table can only be modified by function call,
      // assume there is no function call in window program eq check
      int max_num = mem_t::map_max_entries(map_id) * mem_t::map_val_sz(map_id) / NUM_BYTE_BITS;
      f = f && smt_array_mem_eq_chk(sv1, sv2, max_num, MEM_TABLE_map, smt_var::is_win, map_id);
    }
  }
  return f;
}

z3::expr smt_pkt_eq_chk(smt_var& sv1, smt_var& sv2, bool is_win) {
  return smt_array_mem_eq_chk(sv1, sv2, mem_t::_layout._pkt_sz, MEM_TABLE_pkt, is_win);
}

z3::expr smt_pgm_mem_eq_chk(smt_var& sv1, smt_var& sv2, bool is_win) {
  z3::expr f = Z3_true;
  f = smt_map_eq_chk(sv1, sv2);
  f = f && smt_pkt_eq_chk(sv1, sv2, is_win);
  f = f && smt_array_mem_eq_chk(sv1, sv2, mem_t::_layout._skb_max_sz, MEM_TABLE_skb, is_win);
  int pgm_input_type = mem_t::get_pgm_input_type();
  if (pgm_input_type == PGM_INPUT_pkt_ptrs) {
    f = f && smt_array_mem_eq_chk(sv1, sv2, 8, MEM_TABLE_pkt_ptrs, is_win);
  }
  if (is_win) {
    f = f && smt_array_mem_eq_chk(sv1, sv2, STACK_SIZE, MEM_TABLE_stack, is_win);
  }
  return f;
}

z3::expr smt_pgm_eq_chk(smt_var& sv1, smt_var& sv2, bool is_win) {
  z3::expr f = smt_pgm_mem_eq_chk(sv1, sv2, is_win);

  smt_output& out1 = sv1.smt_out, out2 = sv2.smt_out;
  // registers equivalence check
  z3::expr same_regs = Z3_true;
  if (! is_win) {
    same_regs = (out1.ret_val == out2.ret_val);
  } else {
    unordered_set<int>& regs_1 = out1.output_var.regs;
    unordered_set<int>& regs_2 = out2.output_var.regs;
    for (int i = 0; i < NUM_REGS; i++) {
      bool is_find1 = (regs_1.find(i) != regs_1.end());
      bool is_find2 = (regs_2.find(i) != regs_2.end());
      if (is_find1 && is_find2) {
        same_regs = same_regs && (out1.reg_expr(i) == out2.reg_expr(i));
      } else if (is_find1 && (! is_find2)) {
        same_regs = same_regs && (out1.reg_expr(i) == smt_input::reg_expr(i));
      } else if ((! is_find1) && is_find2) {
        same_regs = same_regs && (out2.reg_expr(i) == smt_input::reg_expr(i));
      }
    }
  }
  if ( (! out1.pgm_has_tail_call) && (! out2.pgm_has_tail_call) ) {
    f = f && same_regs;
  } else {
    z3::expr same_exit_type = (out1.pgm_exit_type == out2.pgm_exit_type);
    z3::expr same_tail_call_paras = (out1.tail_call_args[0] == out2.tail_call_args[0]) &&
                                    (out1.tail_call_args[1] == out2.tail_call_args[1]) &&
                                    (out1.tail_call_args[2] == out2.tail_call_args[2]);
    f = f && same_exit_type &&
        z3::implies(out1.pgm_exit_type == PGM_EXIT_TYPE_default, same_regs) &&
        z3::implies(out1.pgm_exit_type == PGM_EXIT_TYPE_tail_call, same_tail_call_paras);
  }
  return f;
}

int reg_ptr_type_2_mem_table_type(int reg_type) {
  if (reg_type == PTR_TO_STACK) return MEM_TABLE_stack;
  if (reg_type == PTR_TO_MAP_VALUE) return MEM_TABLE_map;

  int pgm_input_type = mem_t::get_pgm_input_type();

  if (reg_type == PTR_TO_CTX) {
    if (pgm_input_type == PGM_INPUT_pkt_ptrs) {
      return MEM_TABLE_pkt_ptrs;
    } else {
      return MEM_TABLE_pkt;
    }
  }

  if (reg_type == PTR_TO_PKT) {
    if (pgm_input_type == PGM_INPUT_pkt_ptrs) {
      return MEM_TABLE_pkt;
    }
  }

  return -1; // -1 means not found
}

int mem_table_type_2_reg_ptr_type(int mem_table_type) {
  if (mem_table_type == MEM_TABLE_stack) return PTR_TO_STACK;
  if (mem_table_type == MEM_TABLE_map) return PTR_TO_MAP_VALUE;

  int pgm_input_type = mem_t::get_pgm_input_type();

  if (mem_table_type == MEM_TABLE_pkt) {
    if (pgm_input_type == PGM_INPUT_pkt_ptrs) {
      return PTR_TO_PKT;
    } else {
      return PTR_TO_CTX;
    }
  }

  if (mem_table_type == MEM_TABLE_pkt_ptrs) {
    if (pgm_input_type == PGM_INPUT_pkt_ptrs) {
      return PTR_TO_CTX;
    }
  }

  return -1; // -1 means not found
}

bool is_ptr(int type) {
  vector<int> ptr_array = {PTR_TO_STACK, PTR_TO_CTX, PTR_TO_PKT, PTR_TO_MAP_VALUE};
  for (int i = 0; i < ptr_array.size(); i++) {
    if (type == ptr_array[i]) {
      return true;
    }
  }
  return false;
}

// Generate the precondition formula and set up the pointer registers,
// sv is the sv of program's root basic block
z3::expr smt_pgm_set_pre(smt_var& sv, smt_input& input) {
  // cout << "smt_pgm_set_pre" << endl;
  int pgm_input_type = mem_t::get_pgm_input_type();
  z3::expr f = Z3_true;
  // set up pointer registers only for registers read by program
  for (auto reg : input.prog_read.regs) {
    // get all possible register states from iss.reg_state
    z3::expr reg_expr = sv.get_init_reg_var(reg);
    // cout << "reg " << reg << ":" << reg_expr << endl;;
    f = f && (reg_expr == smt_input::reg_expr(reg));
    for (int i = 0; i < input.reg_state[reg].size(); i++) {
      register_state reg_state = input.reg_state[reg][i];
      if (! is_ptr(reg_state.type)) continue;
      z3::expr pc = input.reg_path_cond(reg, i);
      int table_type = reg_ptr_type_2_mem_table_type(reg_state.type);
      assert(table_type != -1);
      int table_id = sv.mem_var.get_mem_table_id(table_type, reg_state.map_id);
      assert(table_id != -1);
      z3::expr off_expr = to_expr(reg_state.off);
      sv.mem_var.add_ptr(reg_expr, table_id, off_expr, pc);
      if (reg_state.type == PTR_TO_STACK) {
        f = f && z3::implies(pc, smt_input::reg_expr(reg) == (sv.get_stack_start_addr() + off_expr));
      } else if (reg_state.type == PTR_TO_CTX) {
        if (pgm_input_type == PGM_INPUT_pkt_ptrs) {
          f = f && z3::implies(pc, smt_input::reg_expr(reg) == (sv.get_pkt_start_ptr_addr() + off_expr));
        } else {
          f = f && z3::implies(pc, smt_input::reg_expr(reg) == (sv.get_pkt_start_addr() + off_expr));
        }
      } else if (reg_state.type == PTR_TO_PKT) {
        f = f && z3::implies(pc, smt_input::reg_expr(reg) == (sv.get_pkt_start_addr() + off_expr));
      } else if (reg_state.type == PTR_TO_MAP_VALUE) {
        f = f && z3::implies(pc, smt_input::reg_expr(reg) == (sv.get_map_start_addr(reg_state.map_id) + off_expr));
      }
      // cout << reg_expr << " " << table_id << " " << off_expr << endl;
    }
  }
  f = f && input.input_constraint();
  f = f && sv.mem_layout_constrain();
  return f;
}

// add the constraints on the input equivalence setting
// the same content in the same memory address in mem_p1 URT == mem_p2 URT
// todo: need to add the legal offset range check?
z3::expr smt_array_mem_set_same_input(smt_var& sv1, smt_var& sv2, int mem_sz, int mem_table_type, int map_id) {
  if (mem_sz == 0) return Z3_true;
  int id1 = sv1.mem_var.get_mem_table_id(mem_table_type, map_id);
  int id2 = sv2.mem_var.get_mem_table_id(mem_table_type, map_id);
  assert(id1 != -1);
  assert(id2 != -1);
  z3::expr f = Z3_true;
  smt_wt& mem1_urt = sv1.mem_var._mem_tables[id1]._urt;
  smt_wt& mem2_urt = sv2.mem_var._mem_tables[id2]._urt;

  z3::expr mem_s = sv1.get_mem_start(mem_table_type, map_id);
  z3::expr mem_e = sv1.get_mem_end(mem_table_type, map_id);

  bool cond = (mem1_urt.size() > 0) && (mem2_urt.size() > 0);
  if (!cond) return f;

  for (int i = 0; i < mem1_urt.size(); i++) {
    z3::expr iv1 = mem1_urt.is_valid[i];
    z3::expr a1 = mem1_urt.addr[i];
    z3::expr v1 = mem1_urt.val[i];
    z3::expr a1_in_mem = Z3_true;
    if (! smt_var::enable_multi_mem_tables) {
      a1_in_mem = addr_in_mem_range(a1, mem_s, mem_e);
    }

    for (int j = 0; j < mem2_urt.size(); j++) {
      z3::expr iv2 = mem2_urt.is_valid[j];
      z3::expr a2 = mem2_urt.addr[j];
      z3::expr v2 = mem2_urt.val[j];

      f = f && z3::implies(a1_in_mem && iv1 && iv2 && (a1 == a2), v1 == v2);
    }
  }
  return f;
}

z3::expr smt_pkt_set_same_input(smt_var& sv1, smt_var& sv2) {
  return smt_array_mem_set_same_input(sv1, sv2, mem_t::_layout._pkt_sz, MEM_TABLE_pkt);
}

z3::expr smt_pgm_set_same_input(smt_var& sv1, smt_var& sv2, bool is_win) {
  z3::expr f = smt_map_set_same_input(sv1, sv2);
  f = f && smt_pkt_set_same_input(sv1, sv2);  // pkt
  f = f && smt_array_mem_set_same_input(sv1, sv2, mem_t::_layout._skb_max_sz, MEM_TABLE_skb); // skb
  int pgm_input_type = mem_t::get_pgm_input_type();
  if (pgm_input_type == PGM_INPUT_pkt_ptrs) {
    f = f && smt_array_mem_set_same_input(sv1, sv2, 8, MEM_TABLE_pkt_ptrs);
  }
  if (is_win) {
    f = f && smt_array_mem_set_same_input(sv1, sv2, STACK_SIZE, MEM_TABLE_stack);
  }
  return f;
}

// set constrains on addr_map_v
z3::expr predicate_map_lookup_k_in_map_wt(z3::expr k, z3::expr addr_map_v, smt_map_wt& m_wt,
    smt_var& sv, unsigned int block) {
  z3::expr f = string_to_expr("true");
  z3::expr key_found_after_i = string_to_expr("false");
  for (int i = m_wt.key.size() - 1; i >= 0; i--) {
    int is_pc_match = sv.pgm_dag.is_b_on_root2a_path(block, m_wt.block[i]);
    // cout << "is_pc_match: " << is_pc_match << endl;
    if (is_pc_match == INT_false) continue;
    // the same key in the same map
    z3::expr key_found_i = (m_wt.is_valid[i] == Z3_true) && // valid entry
                           (k == m_wt.key[i]);
    f = f && z3::implies((!key_found_after_i) && key_found_i, // latest write of key-value pair in the map
                         addr_map_v == m_wt.addr_v[i]);
    key_found_after_i = key_found_after_i || key_found_i;
  }
  return f;
}

// constrain: (k not in map WT) && (map == map_i) && (k == k_i) => addr_v == addr_vi
z3::expr predicate_map_lookup_k_in_map_urt(z3::expr k, z3::expr addr_map_v, map_wt& map_table,
    smt_var& sv, unsigned int block) {
  z3::expr f = string_to_expr("true");
  z3::expr f1 = key_not_in_map_wt(k, map_table._wt, sv, true, block);
  for (int i = map_table._urt.key.size() - 1; i >= 0; i--) {
    int is_pc_match = sv.pgm_dag.is_b_on_root2a_path(block, map_table._urt.block[i]);
    // cout << "is_pc_match: " << is_pc_match << endl;
    if (is_pc_match == INT_false) continue;

    z3::expr f2 = (map_table._urt.is_valid[i] == Z3_true) &&
                  (k == map_table._urt.key[i]);
    f = f && z3::implies(f1 && f2, addr_map_v == map_table._urt.addr_v[i]);
  }
  return f;
}

// this func is only called by map lookup helper functions
z3::expr predicate_st_byte_in_mem_urt(int table_id, z3::expr addr, smt_var& sv,
                                      unsigned int block, z3::expr is_valid) {
  smt_wt& urt = sv.mem_var._mem_tables[table_id]._urt;
  z3::expr v = sv.update_val();
  z3::expr f = urt_element_constrain_map_mem(addr, v, urt);
  urt.add(block, is_valid, addr, v);
  return f;
}

// this func is only called by map lookup helper functions
z3::expr predicate_st_n_bytes_in_mem_urt(int n, int table_id, z3::expr addr, smt_var& sv,
    unsigned int block, z3::expr cond) {
  z3::expr f = string_to_expr("true");
  z3::expr is_valid = sv.update_is_valid();
  f = f && (is_valid == cond);
  for (int i = 0; i < n; i++) {
    f = f && predicate_st_byte_in_mem_urt(table_id, addr + i, sv, block, is_valid);
  }
  return f;
}

z3::expr zero_extend_to_addr(z3::expr value) {
  unsigned int sz = value.get_sort().bv_size();
  if (sz == NUM_ADDR_BITS) return value;
  if (sz > NUM_ADDR_BITS) {
    throw string("array map key is wider than address size");
  }
  return z3::concat(to_expr((int32_t)0, NUM_ADDR_BITS - sz), value);
}

z3::expr array_map_key_in_bounds(int map_id, z3::expr key) {
  unsigned int key_sz = key.get_sort().bv_size();
  return ult(key, to_expr((uint64_t)mem_t::map_max_entries(map_id), key_sz));
}

z3::expr array_map_value_addr(int map_id, z3::expr key, smt_var& sv) {
  unsigned int val_sz_bytes = mem_t::map_val_sz(map_id) / NUM_BYTE_BITS;
  return sv.get_map_start_addr(map_id) +
         (zero_extend_to_addr(key) * to_expr((uint64_t)val_sz_bytes));
}

// "addr_map_v" is the return value
z3::expr predicate_map_lookup_helper(z3::expr addr_map, z3::expr addr_k, z3::expr addr_map_v,
                                     smt_var& sv, unsigned int block, bool enable_addr_off, bool is_win) {
  z3::expr f_ret = string_to_expr("true");
  smt_mem& mem = sv.mem_var;
  // get map id according to addr_map
  vector<int> map_ids;
  vector<z3::expr> map_id_path_conds;
  // sv.get_map_id(map_ids, map_id_path_conds);
  sv.get_map_id(map_ids, map_id_path_conds, addr_map);
  // cout << "enter predicate_map_lookup_helper" << endl;
  // cout << "addr_map: " << addr_map << endl;
  // for (int i = 0; i < map_ids.size(); i++) cout << map_ids[i] << " " << map_id_path_conds[i] << endl;
  if (map_ids.size() == 0) {string s = "error!!!"; throw (s); return f_ret;} // todo: addr_map is not a pointer
  for (int i = 0; i < map_ids.size(); i++) {
    // cout << map_ids[i] << " " << map_id_path_conds[i] << endl;
    int map_id = map_ids[i];
    int k_sz = mem_t::map_key_sz(map_id);
    z3::expr k = sv.update_key(k_sz);

    /* add constrains on k */
    z3::expr f = predicate_ld_n_bytes(k_sz / NUM_BYTE_BITS, addr_k, sv, k, block,
                                      map_id_path_conds[i], enable_addr_off, is_win);

    if (mem_t::map_type(map_id) == MAP_TYPE_array) {
      if (k_sz != 32) {
        throw string("BPF_MAP_TYPE_ARRAY requires a 4-byte key in the SMT model");
      }

      z3::expr in_bounds = array_map_key_in_bounds(map_id, k);
      z3::expr val_addr = array_map_value_addr(map_id, k, sv);
      f = f && z3::implies(in_bounds, addr_map_v == val_addr);
      f = f && z3::implies(!in_bounds, addr_map_v == NULL_ADDR_EXPR);

      z3::expr cond = sv.mem_var.get_block_path_cond(block) && map_id_path_conds[i];
      z3::expr is_valid = sv.update_is_valid();
      f_ret = f_ret && z3::implies(!(cond && in_bounds), is_valid == Z3_false);
      f_ret = f_ret && z3::implies(cond && in_bounds, is_valid == Z3_true);
      f_ret = f_ret && z3::implies(map_id_path_conds[i], f);

      mem.add_ptr_by_map_id(addr_map_v, map_id, cond && in_bounds);
      mem._map_tables[map_id]._urt.add(block, is_valid, k, addr_map_v);
      int table_id = sv.mem_var.get_mem_table_id(MEM_TABLE_map, map_id);
      int v_sz = mem_t::map_val_sz(map_id);
      f_ret = f_ret && predicate_st_n_bytes_in_mem_urt(
          v_sz / NUM_BYTE_BITS, table_id, addr_map_v, sv, block, cond && in_bounds);
      continue;
    }

    /* add constrains on addr_map_v for the following cases
       if key is in the target map, addr_map_v is the same as the corresponding
       value address in the map; else addr_map_v is either NULL or a new address
       to simulate the uncertainty of input map.
    */
    // case 1: check k in the map WT
    f = f && predicate_map_lookup_k_in_map_wt(k, addr_map_v, mem._map_tables[map_id]._wt, sv, block);
    // case 2: k not in the map WT, check k in the map URT
    f = f && predicate_map_lookup_k_in_map_urt(k, addr_map_v, mem._map_tables[map_id], sv, block);
    // case 3: k is neither in the map WT nor the map URT
    z3::expr f1 = key_not_in_map_wt(k, mem._map_tables[map_id]._wt, sv, true, block);
    z3::expr f2 = key_not_in_map_wt(k, mem._map_tables[map_id]._urt, sv, true, block);
    f = f && z3::implies(f1 && f2,
                         (addr_map_v == NULL_ADDR_EXPR) ||
                         (addr_map_v == mem.get_and_update_addr_v_next(map_id)));

    z3::expr is_valid = sv.update_is_valid(); // z3 boolean const
    /* add the constrains on "is_valid" */
    // if k is in map WT, set is_valid is false to
    // indicate this entry to be added in the map URT is invalid.
    z3::expr cond = sv.mem_var.get_block_path_cond(block) && map_id_path_conds[i];
    f_ret = f_ret && z3::implies((!cond) || (!f1), is_valid == Z3_false);
    f_ret = f_ret && z3::implies(cond && f1, is_valid == Z3_true);
    f_ret = f_ret && z3::implies(map_id_path_conds[i], f);
    // cout << "add ptr in predicate_map_lookup_helper: " << addr_map_v << endl;
    mem.add_ptr_by_map_id(addr_map_v, map_id, cond); // todo: what if addr_map_v == NULL
    mem._map_tables[map_id]._urt.add(block, is_valid, k, addr_map_v);
    int table_id = sv.mem_var.get_mem_table_id(MEM_TABLE_map, map_id);
    int v_sz = mem_t::map_val_sz(map_id);
    f_ret = f_ret && predicate_st_n_bytes_in_mem_urt(v_sz / NUM_BYTE_BITS, table_id, addr_map_v, sv, block, cond);
  }
  return f_ret;
}

z3::expr predicate_map_lookup_percpu_helper(z3::expr addr_map, z3::expr addr_k, z3::expr cpu,
                                            z3::expr addr_map_v, smt_var& sv,
                                            unsigned int block, bool enable_addr_off,
                                            bool is_win) {
  vector<int> map_ids;
  vector<z3::expr> map_id_path_conds;
  sv.get_map_id(map_ids, map_id_path_conds, addr_map);
  if (map_ids.size() == 0) {
    throw string("error!!!");
  }
  for (int map_id : map_ids) {
    if (!bpf_map_type_is_percpu(mem_t::map_kernel_type(map_id))) {
      throw string("unsupported bpf_map_lookup_percpu_elem map type");
    }
  }
  return (cpu == to_expr((int64_t)0)) &&
         predicate_map_lookup_helper(addr_map, addr_k, addr_map_v, sv, block,
                                     enable_addr_off, is_win);
}

// "out" is the return value
z3::expr predicate_map_update_helper_for_one_map(int map_id, z3::expr map_id_path_cond,
    z3::expr addr_k, z3::expr addr_v, z3::expr flags, z3::expr out, smt_var& sv, unsigned int block, bool enable_addr_off, bool is_win) {
  // cout << "predicate_map_update_helper_for_one_map: " << map_id << " " << map_id_path_cond << endl;
  z3::expr f_ret = string_to_expr("true");
  smt_mem& mem = sv.mem_var;
  int k_sz = mem_t::map_key_sz(map_id);
  int v_sz = mem_t::map_val_sz(map_id);
  z3::expr k = sv.update_key(k_sz);
  z3::expr v = sv.update_val(v_sz);
  z3::expr addr_map_v = sv.update_addr_v();
  /* add constrains on "out", "k", "v" */
  z3::expr key_val_f =
      predicate_ld_n_bytes(k_sz / NUM_BYTE_BITS, addr_k, sv, k, block,
                           map_id_path_cond, enable_addr_off, is_win) &&
      predicate_ld_n_bytes(v_sz / NUM_BYTE_BITS, addr_v, sv, v, block,
                           map_id_path_cond, enable_addr_off, is_win);
  z3::expr flag_any = (flags == to_expr((uint64_t)BPF_ANY));
  z3::expr flag_noexist = (flags == to_expr((uint64_t)BPF_NOEXIST));
  z3::expr flag_exist = (flags == to_expr((uint64_t)BPF_EXIST));
  z3::expr allowed_flags = flag_any || flag_noexist || flag_exist;
  if (mem_t::map_type(map_id) == MAP_TYPE_array) {
    if (k_sz != 32) {
      throw string("BPF_MAP_TYPE_ARRAY requires a 4-byte key in the SMT model");
    }

    z3::expr in_bounds = array_map_key_in_bounds(map_id, k);
    z3::expr val_addr = array_map_value_addr(map_id, k, sv);
    z3::expr f = key_val_f && allowed_flags;
    f = f && z3::implies(in_bounds && (flag_any || flag_exist),
                         (out == MAP_UPD_RET_EXPR) && (addr_map_v == val_addr));
    f = f && z3::implies(in_bounds && flag_noexist, out == MAP_RET_EEXIST_EXPR);
    f = f && z3::implies(!in_bounds, out == MAP_RET_E2BIG_EXPR);

    z3::expr is_valid = sv.update_is_valid();
    z3::expr cond = sv.mem_var.get_block_path_cond(block) && map_id_path_cond;
    z3::expr active_update = cond && in_bounds && (flag_any || flag_exist);
    f_ret = f_ret && (is_valid == active_update);
    f_ret = f_ret && z3::implies(map_id_path_cond, f);
    mem._map_tables[map_id]._wt.add(block, is_valid, k, addr_map_v);
    mem.add_ptr_by_map_id(addr_map_v, map_id, active_update);
    f_ret = f_ret && predicate_st_n_bytes(v_sz / NUM_BYTE_BITS, v, addr_map_v, sv, block,
                                          active_update, enable_addr_off);
    return f_ret;
  }

  z3::expr f = key_val_f && allowed_flags;
  z3::expr next_addr_map_v = mem.get_and_update_addr_v_next(map_id);
  /* add constrains on "addr_map_v".
     if the key is in the target map WT. if the corresponding value address is NULL,
     the value address is the same as the corresponding value address.
     else, assign a new address to the value address.
  */
  // case 1, key is in the map WT
  z3::expr f_key_found_after_i = string_to_expr("false");
  for (int i = mem._map_tables[map_id]._wt.key.size() - 1; i >= 0; i--) { // latest entry
    smt_map_wt& m_wt = mem._map_tables[map_id]._wt;
    int is_pc_match = sv.pgm_dag.is_b_on_root2a_path(block, m_wt.block[i]);
    // cout << "is_pc_match: " << is_pc_match << endl;
    if (is_pc_match == INT_false) continue;

    z3::expr key_found_i = (m_wt.is_valid[i] == Z3_true) && // valid entry
                           (k == m_wt.key[i]); //&& // the same key
    z3::expr f1 = z3::implies(m_wt.addr_v[i] != NULL_ADDR_EXPR, addr_map_v == m_wt.addr_v[i]);
    f1 = f1 && z3::implies(m_wt.addr_v[i] == NULL_ADDR_EXPR, addr_map_v == next_addr_map_v);
    f = f && z3::implies((!f_key_found_after_i) && key_found_i, f1);

    f_key_found_after_i = f_key_found_after_i || key_found_i;
  }
  // case 2: if key is not in the map WT but the map URT
  z3::expr f_not_found_in_wt = (!f_key_found_after_i);
  z3::expr f_found_in_urt = string_to_expr("false");
  smt_map_wt& m_urt = mem._map_tables[map_id]._urt;
  for (int i = 0; i < m_urt.size(); i++) {
    int is_pc_match = sv.pgm_dag.is_b_on_root2a_path(block, m_urt.block[i]);
    // cout << "is_pc_match: " << is_pc_match << endl;
    if (is_pc_match == INT_false) continue;

    z3::expr key_found_i = (m_urt.is_valid[i] == Z3_true) && // valid entry
                           (k == m_urt.key[i]);// && // the same key
    z3::expr f1 = z3::implies(m_urt.addr_v[i] != NULL_ADDR_EXPR, addr_map_v == m_urt.addr_v[i]);
    f1 = f1 && z3::implies(m_urt.addr_v[i] == NULL_ADDR_EXPR, addr_map_v == next_addr_map_v);
    f = f && z3::implies(f_not_found_in_wt && key_found_i, f1);

    f_found_in_urt = f_found_in_urt || key_found_i;
  }
  // case 3: if the key is not in the target map state already observed by this program.
  z3::expr f_not_found_in_urt = !f_found_in_urt;
  f = f && z3::implies(f_not_found_in_wt && f_not_found_in_urt,
                       addr_map_v == next_addr_map_v);

  z3::expr cond = sv.mem_var.get_block_path_cond(block) && map_id_path_cond;
  z3::expr input_key_exists = sv.update_is_valid();
  z3::expr input_presence_valid = sv.update_is_valid();
  z3::expr input_presence_needed =
      cond && f_not_found_in_wt && f_not_found_in_urt && (flag_noexist || flag_exist);
  z3::expr input_addr_map_v = z3::ite(input_key_exists, next_addr_map_v, NULL_ADDR_EXPR);
  f_ret = f_ret && (input_presence_valid == input_presence_needed);
  mem._map_tables[map_id]._urt.add(block, input_presence_valid, k, input_addr_map_v);
  mem.add_ptr_by_map_id(input_addr_map_v, map_id, input_presence_needed && input_key_exists);

  z3::expr key_exists = f_key_found_after_i ||
                        (f_not_found_in_wt && f_found_in_urt) ||
                        (f_not_found_in_wt && f_not_found_in_urt && input_key_exists);
  z3::expr flag_allows_update = flag_any ||
                                (flag_noexist && !key_exists) ||
                                (flag_exist && key_exists);
  f = f && z3::implies(flag_allows_update, out == MAP_UPD_RET_EXPR);
  f = f && z3::implies(flag_noexist && key_exists, out == MAP_RET_EEXIST_EXPR);
  f = f && z3::implies(flag_exist && !key_exists, out == MAP_DEL_RET_IF_KEY_INEXIST_EXPR);

  /* add the constrains on "is_valid" */
  z3::expr is_valid = sv.update_is_valid();
  z3::expr active_update = cond && flag_allows_update;
  f_ret = f_ret && (is_valid == active_update);
  f_ret = f_ret && z3::implies(map_id_path_cond, f);
  // add the update entry in map WT
  mem._map_tables[map_id]._wt.add(block, is_valid, k, addr_map_v);
  // add the update entry in memory WT
  mem.add_ptr_by_map_id(addr_map_v, map_id, active_update); // todo: what if addr_map_v == NULL
  f_ret = f_ret && predicate_st_n_bytes(v_sz / NUM_BYTE_BITS, v, addr_map_v, sv, block,
                                        active_update, enable_addr_off);

  return f_ret;
}

// "out" is the return value
z3::expr predicate_map_update_helper(z3::expr addr_map, z3::expr addr_k, z3::expr addr_v,
                                     z3::expr out, smt_var& sv, unsigned int block,
                                     bool enable_addr_off, bool is_win) {
  return predicate_map_update_helper(addr_map, addr_k, addr_v,
                                     to_expr((uint64_t)BPF_ANY), out, sv, block,
                                     enable_addr_off, is_win);
}

// "out" is the return value
z3::expr predicate_map_update_helper(z3::expr addr_map, z3::expr addr_k, z3::expr addr_v,
                                     z3::expr flags, z3::expr out, smt_var& sv,
                                     unsigned int block, bool enable_addr_off,
                                     bool is_win) {
  z3::expr f_ret = Z3_true;
  // get map id according to addr_map
  vector<int> map_ids;
  vector<z3::expr> map_id_path_conds;
  // sv.get_map_id(map_ids, map_id_path_conds);
  sv.get_map_id(map_ids, map_id_path_conds, addr_map);
  // cout << "enter predicate_map_update_helper" << endl;
  // cout << "addr_map: " << addr_map << endl;
  // for (int i = 0; i < map_ids.size(); i++) cout << map_ids[i] << " " << map_id_path_conds[i] << endl;
  if (map_ids.size() == 0) {string s = "error!!!"; throw (s); return f_ret;} // todo: addr_map is not a pointer
  for (int i = 0; i < map_ids.size(); i++) {
    f_ret = f_ret && predicate_map_update_helper_for_one_map(map_ids[i], map_id_path_conds[i],
            addr_k, addr_v, flags, out, sv, block, enable_addr_off, is_win);
  }
  return f_ret;
}

// "out" is the return value
// if key not in the map, out = 0xfffffffe, else out = 0
z3::expr predicate_map_delete_helper_for_one_map(int map_id, z3::expr map_id_path_cond,
    z3::expr addr_k, z3::expr out, smt_var& sv, unsigned int block, bool enable_addr_off, bool is_win) {
  z3::expr f_ret = Z3_true;
  smt_mem& mem = sv.mem_var;
  int k_sz = mem_t::map_key_sz(map_id);
  z3::expr k = sv.update_key(k_sz);
  /* add the constrains on "k" */
  z3::expr f = predicate_ld_n_bytes(k_sz / NUM_BYTE_BITS, addr_k, sv, k, block, map_id_path_cond, enable_addr_off, is_win);

  if (mem_t::map_type(map_id) == MAP_TYPE_array) {
    f = f && (out == MAP_RET_EINVAL_EXPR);
    f_ret = f_ret && z3::implies(map_id_path_cond, f);
    return f_ret;
  }

  /* add the constrains on "addr_map_v" according to "k" */
  z3::expr addr_map_v = sv.update_addr_v();
  // if k is in the map WT, set constrains on addr_map_v
  f = f && predicate_map_lookup_k_in_map_wt(k, addr_map_v, mem._map_tables[map_id]._wt, sv, block);
  // if k is not in the map WT but in map URT, set constrains on addr_map_v
  f = f && predicate_map_lookup_k_in_map_urt(k, addr_map_v, mem._map_tables[map_id], sv, block);

  z3::expr f1 = key_not_in_map_wt(k, mem._map_tables[map_id]._wt, sv, true, block);
  z3::expr f2 = key_not_in_map_wt(k, mem._map_tables[map_id]._urt, sv, true, block);
  z3::expr f3 = f1 && f2;
  // if k is neither in the map WT nor the map URT
  f = f && z3::implies(f3, (addr_map_v == NULL_ADDR_EXPR) ||
                       (addr_map_v == mem.get_and_update_addr_v_next(map_id)));

  /* add the constrains on "out" according to "addr_map_v" */
  f = f && z3::implies(addr_map_v == NULL_ADDR_EXPR,
                       out == MAP_DEL_RET_IF_KEY_INEXIST_EXPR);
  f = f && z3::implies(addr_map_v != NULL_ADDR_EXPR,
                       out == MAP_DEL_RET_IF_KEY_EXIST_EXPR);
  f_ret = f_ret && z3::implies(map_id_path_cond, f);

  z3::expr is_valid = sv.update_is_valid();
  z3::expr cond = sv.mem_var.get_block_path_cond(block) && map_id_path_cond;
  // add an entry in map WT to delete this key
  f_ret = f_ret && z3::implies(!cond, is_valid == Z3_false);
  f_ret = f_ret && z3::implies(cond, is_valid == Z3_true);
  mem._map_tables[map_id]._wt.add(block, is_valid, k, NULL_ADDR_EXPR);
  // add an entry in map URT to show lookup
  // only it is the target map, and k cannot be found in map WT is valid
  is_valid = sv.update_is_valid();
  f_ret = f_ret && z3::implies(!(cond && f1), is_valid == Z3_false);
  f_ret = f_ret && z3::implies(cond && f1, is_valid == Z3_true);

  mem.add_ptr_by_map_id(addr_map_v, map_id, cond); // todo: what if addr_map_v == NULL
  mem._map_tables[map_id]._urt.add(block, is_valid, k, addr_map_v);

  return f_ret;
}

z3::expr predicate_map_delete_helper(z3::expr addr_map, z3::expr addr_k, z3::expr out,
                                     smt_var& sv, unsigned int block, bool enable_addr_off, bool is_win) {
  z3::expr f_ret = Z3_true;
  // get map id according to addr_map
  vector<int> map_ids;
  vector<z3::expr> map_id_path_conds;
  // sv.get_map_id(map_ids, map_id_path_conds);
  sv.get_map_id(map_ids, map_id_path_conds, addr_map);
  // cout << "enter predicate_map_delete_helper" << endl;
  // cout << "addr_map: " << addr_map << endl;
  // for (int i = 0; i < map_ids.size(); i++) cout << map_ids[i] << " " << map_id_path_conds[i] << endl;
  if (map_ids.size() == 0) {string s = "error!!!"; throw (s); return f_ret;} // todo: addr_map is not a pointer
  for (int i = 0; i < map_ids.size(); i++) {
    f_ret = f_ret && predicate_map_delete_helper_for_one_map(map_ids[i], map_id_path_conds[i],
            addr_k, out, sv, block, enable_addr_off, is_win);
  }
  return f_ret;
}

z3::expr predicate_helper_function(int func_id, z3::expr r1, z3::expr r2, z3::expr r3,
                                   z3::expr r4, z3::expr r5, z3::expr r0,
                                   smt_var& sv, unsigned int block, bool enable_addr_off, bool is_win) {
  if (func_id == BPF_FUNC_map_lookup_elem) {
    return predicate_map_lookup_helper(r1, r2, r0, sv, block, enable_addr_off, is_win);
  } else if (func_id == BPF_FUNC_map_lookup_percpu_elem) {
    return predicate_map_lookup_percpu_helper(r1, r2, r3, r0, sv, block, enable_addr_off, is_win);
  } else if (func_id == BPF_FUNC_map_update_elem) {
    return predicate_map_update_helper(r1, r2, r3, r4, r0, sv, block, enable_addr_off, is_win);
  } else if (func_id == BPF_FUNC_map_delete_elem) {
    return predicate_map_delete_helper(r1, r2, r0, sv, block, enable_addr_off, is_win);
  } else if (bpf_helper_is_probe_read(func_id)) {
    return predicate_probe_read_helper(r1, r2, r3, r0, sv, block, enable_addr_off, is_win);
  } else if (bpf_helper_is_copy_from_user(func_id)) {
    return predicate_probe_read_helper(r1, r2, r3, r0, sv, block, enable_addr_off, is_win);
  } else if (bpf_helper_is_probe_read_str(func_id)) {
    return predicate_probe_read_str_helper(r1, r2, r0, sv, block, enable_addr_off);
  } else if (bpf_helper_is_get_stack(func_id)) {
    return predicate_get_stack_helper(r1, r2, r3, r4, r0, sv, block,
                                      enable_addr_off);
  } else if (bpf_helper_is_get_branch_snapshot(func_id)) {
    return predicate_get_branch_snapshot_helper(r1, r2, r3, r0, sv, block,
                                                enable_addr_off);
  } else if (bpf_helper_is_get_func_arg(func_id)) {
    return predicate_get_func_arg_helper(r1, r2, r3, r0, sv, block,
                                         enable_addr_off);
  } else if (bpf_helper_is_get_func_ret(func_id)) {
    return predicate_get_func_ret_helper(r1, r2, r0, sv, block,
                                         enable_addr_off);
  } else if (bpf_helper_is_read_branch_records(func_id)) {
    return predicate_read_branch_records_helper(r1, r2, r3, r4, r0, sv, block,
                                                enable_addr_off);
  } else if (bpf_helper_is_get_ns_current_pid_tgid(func_id)) {
    return predicate_get_ns_current_pid_tgid_helper(r1, r2, r3, r4, r0, sv,
                                                    block, enable_addr_off);
  } else if (bpf_helper_is_skb_under_cgroup(func_id)) {
    return predicate_skb_under_cgroup_helper(r1, r2, r3, r0, sv);
  } else if (bpf_helper_is_current_task_under_cgroup(func_id)) {
    return predicate_current_task_under_cgroup_helper(r1, r2, r0, sv);
  } else if (bpf_helper_is_get_stackid(func_id)) {
    return predicate_get_stackid_helper(r1, r2, r3, r0, sv);
  } else if (bpf_helper_is_ringbuf_query(func_id)) {
    return predicate_ringbuf_query_helper(r1, r2, r0, sv);
  } else if (bpf_helper_is_perf_event_read(func_id)) {
    return predicate_perf_event_read_helper(r1, r2, r0, sv);
  } else if (bpf_helper_is_perf_event_read_value(func_id)) {
    return predicate_perf_event_read_value_helper(r1, r2, r3, r4, r0, sv,
                                                  block, enable_addr_off);
  } else if (bpf_helper_is_perf_prog_read_value(func_id)) {
    return predicate_perf_prog_read_value_helper(r1, r2, r3, r0, sv, block,
                                                 enable_addr_off);
  } else if (bpf_helper_is_csum_diff(func_id)) {
    return predicate_csum_diff_helper(r1, r2, r3, r4, r5, r0, sv, block,
                                      enable_addr_off, is_win);
  } else if (func_id == BPF_FUNC_get_current_comm) {
    return predicate_get_current_comm_helper(r1, r2, r0, sv, block, enable_addr_off);
  } else if (func_id == BPF_FUNC_skb_load_bytes) {
    return predicate_skb_load_bytes_helper(r1, r2, r3, r4, r0, sv, block, enable_addr_off);
  } else if (func_id == BPF_FUNC_skb_load_bytes_relative) {
    return predicate_skb_load_bytes_relative_helper(r1, r2, r3, r4, r5, r0, sv,
                                                    block, enable_addr_off);
  } else if (func_id == BPF_FUNC_skb_store_bytes) {
    return predicate_skb_store_bytes_helper(r1, r2, r3, r4, r5, r0, sv, block,
                                            enable_addr_off, is_win);
  } else if (func_id == BPF_FUNC_xdp_load_bytes) {
    return predicate_xdp_load_bytes_helper(r1, r2, r3, r4, r0, sv, block,
                                           enable_addr_off);
  } else if (func_id == BPF_FUNC_xdp_store_bytes) {
    return predicate_xdp_store_bytes_helper(r1, r2, r3, r4, r0, sv, block,
                                            enable_addr_off, is_win);
  } else if (func_id == BPF_FUNC_get_current_ancestor_cgroup_id) {
    return predicate_current_ancestor_cgroup_id_helper(r1, r0, sv);
  } else if (func_id == BPF_FUNC_skb_ancestor_cgroup_id ||
             func_id == BPF_FUNC_sk_ancestor_cgroup_id) {
    return predicate_skb_ancestor_cgroup_id_helper(r1, r2, r0, sv);
  } else if (bpf_helper_returns_ctx_symbolic_u32(func_id)) {
    return predicate_ctx_symbolic_u32_helper(r1, r0, sv);
  } else if (bpf_helper_returns_ctx_symbolic_u64(func_id)) {
    return predicate_ctx_symbolic_u64_helper(r1, r0, sv);
  } else if (bpf_helper_returns_symbolic_u32(func_id)) {
    return predicate_symbolic_u32_helper(r0, sv);
  } else if (bpf_helper_returns_symbolic_u64(func_id)) {
    return predicate_symbolic_u64_helper(r0, sv);
  } else {
    throw string("unsupported helper id: " + to_string(func_id));
  }
}

// out is a 32-bit scalar helper return zero-extended into R0.
z3::expr predicate_symbolic_u32_helper(z3::expr out, smt_var& sv) {
  z3::expr f = (out == z3::concat(to_expr((int32_t)0, 32), sv.get_next_random_u32()));
  return f;
}

z3::expr predicate_symbolic_u64_helper(z3::expr out, smt_var& sv) {
  z3::expr low = sv.get_next_random_u32();
  z3::expr high = sv.get_next_random_u32();
  return out == z3::concat(high, low);
}

z3::expr predicate_current_ancestor_cgroup_id_helper(z3::expr ancestor_level,
                                                     z3::expr out, smt_var& sv) {
  return (ancestor_level == to_expr((int64_t)0)) &&
         predicate_symbolic_u64_helper(out, sv);
}

z3::expr predicate_skb_ancestor_cgroup_id_helper(z3::expr ctx,
                                                 z3::expr ancestor_level,
                                                 z3::expr out, smt_var& sv) {
  return (ctx == smt_input::reg_expr(1)) &&
         (ancestor_level == to_expr((int64_t)0)) &&
         predicate_symbolic_u64_helper(out, sv);
}

z3::expr predicate_cgroup_membership_helper(z3::expr addr_map, z3::expr index,
                                            z3::expr out, smt_var& sv,
                                            const string& helper_name) {
  vector<int> map_ids;
  vector<z3::expr> map_id_path_conds;
  sv.get_map_id(map_ids, map_id_path_conds, addr_map);
  if (map_ids.size() == 0) {
    throw string("unsupported " + helper_name + " map; expected cgroup-array map");
  }

  z3::expr cgroup_array_map = Z3_false;
  z3::expr allowed_index = Z3_false;
  for (int i = 0; i < map_ids.size(); i++) {
    if (mem_t::map_kernel_type(map_ids[i]) != BPF_MAP_TYPE_CGROUP_ARRAY) {
      continue;
    }
    z3::expr cond = map_id_path_conds[i];
    cgroup_array_map = cgroup_array_map || cond;
    z3::expr index_for_map = Z3_false;
    for (unsigned int idx = 0; idx < mem_t::map_max_entries(map_ids[i]); idx++) {
      index_for_map = index_for_map || (index == to_expr((uint64_t)idx));
    }
    allowed_index = allowed_index || (cond && index_for_map);
  }

  return cgroup_array_map && allowed_index && predicate_symbolic_u64_helper(out, sv);
}

z3::expr predicate_skb_under_cgroup_helper(z3::expr ctx, z3::expr addr_map,
                                           z3::expr index, z3::expr out,
                                           smt_var& sv) {
  return (ctx == smt_input::reg_expr(1)) &&
         predicate_cgroup_membership_helper(addr_map, index, out, sv,
                                            "bpf_skb_under_cgroup");
}

z3::expr predicate_current_task_under_cgroup_helper(z3::expr addr_map,
                                                    z3::expr index,
                                                    z3::expr out,
                                                    smt_var& sv) {
  return predicate_cgroup_membership_helper(addr_map, index, out, sv,
                                            "bpf_current_task_under_cgroup");
}

z3::expr predicate_ctx_symbolic_u64_helper(z3::expr ctx, z3::expr out,
                                           smt_var& sv) {
  return (ctx == smt_input::reg_expr(1)) && predicate_symbolic_u64_helper(out, sv);
}

z3::expr predicate_ctx_symbolic_u32_helper(z3::expr ctx, z3::expr out,
                                           smt_var& sv) {
  return (ctx == smt_input::reg_expr(1)) && predicate_symbolic_u32_helper(out, sv);
}

z3::expr predicate_get_current_comm_helper(z3::expr buf, z3::expr size, z3::expr out,
                                           smt_var& sv, unsigned int block,
                                           bool enable_addr_off) {
  z3::expr words[4] = {
      sv.get_next_random_u32(),
      sv.get_next_random_u32(),
      sv.get_next_random_u32(),
      sv.get_next_random_u32(),
  };
  z3::expr allowed_size = Z3_false;
  for (unsigned int modeled_size = 1; modeled_size <= TASK_COMM_LEN; modeled_size++) {
    allowed_size = allowed_size || (size == to_expr((uint64_t)modeled_size));
  }
  z3::expr f = (out == to_expr((int64_t)0)) && allowed_size;
  for (unsigned int i = 0; i < TASK_COMM_LEN; i++) {
    z3::expr byte = words[i / 4].extract(8 * (i % 4) + 7, 8 * (i % 4));
    z3::expr byte_is_written = Z3_false;
    for (unsigned int modeled_size = i + 1; modeled_size <= TASK_COMM_LEN;
         modeled_size++) {
      byte_is_written =
          byte_is_written || (size == to_expr((uint64_t)modeled_size));
    }
    f = f && predicate_st_byte(byte, buf, to_expr((uint64_t)i), sv, block,
                               byte_is_written, false, enable_addr_off);
  }
  return f;
}

z3::expr predicate_probe_read_helper(z3::expr dst, z3::expr size, z3::expr unsafe_ptr,
                                     z3::expr out, smt_var& sv, unsigned int block,
                                     bool enable_addr_off, bool is_win) {
  z3::expr allowed_size = Z3_false;
  z3::expr size_is_modeled = (size == to_expr((uint64_t)PROBE_READ_MODELED_LEN));
  allowed_size = allowed_size || size_is_modeled;
  z3::expr bytes = sv.new_var(PROBE_READ_MODELED_LEN * NUM_BYTE_BITS);
  return (out == to_expr((int64_t)0)) &&
         allowed_size &&
         predicate_ld_n_bytes(PROBE_READ_MODELED_LEN, unsafe_ptr, sv, bytes, block,
                              size_is_modeled, enable_addr_off, is_win) &&
         predicate_st_n_bytes(PROBE_READ_MODELED_LEN, bytes, dst, sv, block,
                              size_is_modeled, enable_addr_off);
}

z3::expr predicate_probe_read_str_helper(z3::expr dst, z3::expr size, z3::expr out,
                                         smt_var& sv, unsigned int block,
                                         bool enable_addr_off) {
  z3::expr words[4] = {
      sv.get_next_random_u32(),
      sv.get_next_random_u32(),
      sv.get_next_random_u32(),
      sv.get_next_random_u32(),
  };
  z3::expr low = sv.get_next_random_u32();
  z3::expr high = sv.get_next_random_u32();
  z3::expr allowed_size = Z3_false;
  for (unsigned int modeled_size = 1; modeled_size <= PROBE_READ_STR_MODELED_MAX_LEN;
       modeled_size++) {
    allowed_size = allowed_size || (size == to_expr((uint64_t)modeled_size));
  }

  z3::expr f = (out == z3::concat(high, low)) && allowed_size;
  for (unsigned int i = 0; i < PROBE_READ_STR_MODELED_MAX_LEN; i++) {
    z3::expr byte = words[i / 4].extract(8 * (i % 4) + 7, 8 * (i % 4));
    z3::expr byte_is_written = Z3_false;
    for (unsigned int modeled_size = i + 1;
         modeled_size <= PROBE_READ_STR_MODELED_MAX_LEN; modeled_size++) {
      byte_is_written =
          byte_is_written || (size == to_expr((uint64_t)modeled_size));
    }
    f = f && predicate_st_byte(byte, dst, to_expr((uint64_t)i), sv, block,
                               byte_is_written, false, enable_addr_off);
  }
  return f;
}

z3::expr predicate_get_stack_helper(z3::expr ctx, z3::expr dst, z3::expr size,
                                    z3::expr flags, z3::expr out,
                                    smt_var& sv, unsigned int block,
                                    bool enable_addr_off) {
  z3::expr allowed_size = Z3_false;
  for (unsigned int modeled_size = 1; modeled_size <= GET_STACK_MODELED_MAX_LEN;
       modeled_size++) {
    allowed_size = allowed_size || (size == to_expr((uint64_t)modeled_size));
  }
  return (ctx == smt_input::reg_expr(1)) &&
         (flags == to_expr((uint64_t)0)) &&
         allowed_size &&
         predicate_probe_read_str_helper(dst, size, out, sv, block,
                                         enable_addr_off);
}

z3::expr predicate_get_branch_snapshot_helper(z3::expr entries, z3::expr size,
                                              z3::expr flags, z3::expr out,
                                              smt_var& sv, unsigned int block,
                                              bool enable_addr_off) {
  z3::expr allowed_size = Z3_false;
  for (unsigned int modeled_size = 1;
       modeled_size <= GET_BRANCH_SNAPSHOT_MODELED_MAX_LEN; modeled_size++) {
    allowed_size = allowed_size || (size == to_expr((uint64_t)modeled_size));
  }
  return (flags == to_expr((uint64_t)0)) &&
         allowed_size &&
         predicate_probe_read_str_helper(entries, size, out, sv, block,
                                         enable_addr_off);
}

z3::expr predicate_get_func_ret_helper(z3::expr ctx, z3::expr value,
                                       z3::expr out, smt_var& sv,
                                       unsigned int block,
                                       bool enable_addr_off) {
  z3::expr low = sv.get_next_random_u32();
  z3::expr high = sv.get_next_random_u32();
  return (ctx == smt_input::reg_expr(1)) &&
         (out == to_expr((int64_t)0)) &&
         predicate_st_n_bytes(8, z3::concat(high, low), value, sv, block,
                              Z3_true, enable_addr_off);
}

z3::expr predicate_get_func_arg_helper(z3::expr ctx, z3::expr n, z3::expr value,
                                       z3::expr out, smt_var& sv,
                                       unsigned int block,
                                       bool enable_addr_off) {
  z3::expr low = sv.get_next_random_u32();
  z3::expr high = sv.get_next_random_u32();
  return (ctx == smt_input::reg_expr(1)) &&
         (n == to_expr((uint64_t)0)) &&
         (out == to_expr((int64_t)0)) &&
         predicate_st_n_bytes(8, z3::concat(high, low), value, sv, block,
                              Z3_true, enable_addr_off);
}

z3::expr predicate_read_branch_records_helper(z3::expr ctx, z3::expr buf,
                                              z3::expr size, z3::expr flags,
                                              z3::expr out, smt_var& sv,
                                              unsigned int block,
                                              bool enable_addr_off) {
  z3::expr words[6] = {
      sv.get_next_random_u32(),
      sv.get_next_random_u32(),
      sv.get_next_random_u32(),
      sv.get_next_random_u32(),
      sv.get_next_random_u32(),
      sv.get_next_random_u32(),
  };
  z3::expr low = sv.get_next_random_u32();
  z3::expr high = sv.get_next_random_u32();
  z3::expr f = (ctx == smt_input::reg_expr(1)) &&
               (flags == to_expr((uint64_t)0)) &&
               (size == to_expr((uint64_t)READ_BRANCH_RECORDS_MODELED_ENTRY_LEN)) &&
               (out == z3::concat(high, low));
  for (unsigned int i = 0; i < READ_BRANCH_RECORDS_MODELED_ENTRY_LEN; i++) {
    z3::expr byte = words[i / 4].extract(8 * (i % 4) + 7, 8 * (i % 4));
    f = f && predicate_st_byte(byte, buf, to_expr((uint64_t)i), sv, block,
                               Z3_true, false, enable_addr_off);
  }
  return f;
}

z3::expr predicate_get_ns_current_pid_tgid_helper(z3::expr dev, z3::expr ino,
                                                  z3::expr nsdata,
                                                  z3::expr size, z3::expr out,
                                                  smt_var& sv,
                                                  unsigned int block,
                                                  bool enable_addr_off) {
  z3::expr pid = sv.get_next_random_u32();
  z3::expr tgid = sv.get_next_random_u32();
  return (dev == to_expr((uint64_t)0)) &&
         (ino == to_expr((uint64_t)0)) &&
         (size == to_expr((uint64_t)GET_NS_CURRENT_PID_TGID_MODELED_LEN)) &&
         (out == to_expr((int64_t)0)) &&
         predicate_st_n_bytes(GET_NS_CURRENT_PID_TGID_MODELED_LEN,
                              z3::concat(tgid, pid), nsdata, sv, block,
                              Z3_true, enable_addr_off);
}

z3::expr predicate_get_stackid_helper(z3::expr ctx, z3::expr addr_map,
                                      z3::expr flags, z3::expr out,
                                      smt_var& sv) {
  vector<int> map_ids;
  vector<z3::expr> map_id_path_conds;
  sv.get_map_id(map_ids, map_id_path_conds, addr_map);
  if (map_ids.size() == 0) {
    throw string("unsupported bpf_get_stackid map; expected stack trace map");
  }

  z3::expr stack_trace_map = Z3_false;
  for (int i = 0; i < map_ids.size(); i++) {
    if (mem_t::map_kernel_type(map_ids[i]) == BPF_MAP_TYPE_STACK_TRACE) {
      stack_trace_map = stack_trace_map || map_id_path_conds[i];
    }
  }

  return (ctx == smt_input::reg_expr(1)) &&
         stack_trace_map &&
         (flags == to_expr((uint64_t)0)) &&
         predicate_symbolic_u64_helper(out, sv);
}

z3::expr predicate_ringbuf_query_helper(z3::expr addr_map, z3::expr flags,
                                        z3::expr out, smt_var& sv) {
  vector<int> map_ids;
  vector<z3::expr> map_id_path_conds;
  sv.get_map_id(map_ids, map_id_path_conds, addr_map);
  if (map_ids.size() == 0) {
    throw string("unsupported BPF_FUNC_ringbuf_query map; expected ringbuf map");
  }

  z3::expr ringbuf_map = Z3_false;
  for (int i = 0; i < map_ids.size(); i++) {
    if (mem_t::map_kernel_type(map_ids[i]) == BPF_MAP_TYPE_RINGBUF) {
      ringbuf_map = ringbuf_map || map_id_path_conds[i];
    }
  }

  z3::expr allowed_flags =
      (flags == to_expr((int64_t)BPF_RB_AVAIL_DATA)) ||
      (flags == to_expr((int64_t)BPF_RB_RING_SIZE)) ||
      (flags == to_expr((int64_t)BPF_RB_CONS_POS)) ||
      (flags == to_expr((int64_t)BPF_RB_PROD_POS));
  return ringbuf_map && allowed_flags && predicate_symbolic_u64_helper(out, sv);
}

z3::expr predicate_perf_event_read_helper(z3::expr addr_map, z3::expr flags,
                                          z3::expr out, smt_var& sv) {
  vector<int> map_ids;
  vector<z3::expr> map_id_path_conds;
  sv.get_map_id(map_ids, map_id_path_conds, addr_map);
  if (map_ids.size() == 0) {
    throw string("unsupported BPF_FUNC_perf_event_read map; expected perf-event array map");
  }

  z3::expr perf_event_map = Z3_false;
  z3::expr allowed_flags = Z3_false;
  for (int i = 0; i < map_ids.size(); i++) {
    if (mem_t::map_kernel_type(map_ids[i]) != BPF_MAP_TYPE_PERF_EVENT_ARRAY) {
      continue;
    }
    z3::expr cond = map_id_path_conds[i];
    perf_event_map = perf_event_map || cond;
    z3::expr flags_for_map = (flags == to_expr((uint64_t)BPF_F_CURRENT_CPU));
    for (unsigned int idx = 0; idx < mem_t::map_max_entries(map_ids[i]); idx++) {
      flags_for_map = flags_for_map || (flags == to_expr((uint64_t)idx));
    }
    allowed_flags = allowed_flags || (cond && flags_for_map);
  }

  return perf_event_map && allowed_flags && predicate_symbolic_u64_helper(out, sv);
}

static z3::expr predicate_perf_event_value_write_helper(
    z3::expr buf, z3::expr size, z3::expr out, smt_var& sv,
    unsigned int block, bool enable_addr_off) {
  z3::expr words[6] = {
      sv.get_next_random_u32(),
      sv.get_next_random_u32(),
      sv.get_next_random_u32(),
      sv.get_next_random_u32(),
      sv.get_next_random_u32(),
      sv.get_next_random_u32(),
  };
  z3::expr f = (size == to_expr((uint64_t)PERF_EVENT_VALUE_MODELED_LEN)) &&
               (out == to_expr((int64_t)0));
  for (unsigned int i = 0; i < PERF_EVENT_VALUE_MODELED_LEN; i++) {
    z3::expr byte = words[i / 4].extract(8 * (i % 4) + 7, 8 * (i % 4));
    f = f && predicate_st_byte(byte, buf, to_expr((uint64_t)i), sv, block,
                               Z3_true, false, enable_addr_off);
  }
  return f;
}

z3::expr predicate_perf_event_read_value_helper(z3::expr addr_map,
                                                z3::expr flags, z3::expr buf,
                                                z3::expr size, z3::expr out,
                                                smt_var& sv,
                                                unsigned int block,
                                                bool enable_addr_off) {
  vector<int> map_ids;
  vector<z3::expr> map_id_path_conds;
  sv.get_map_id(map_ids, map_id_path_conds, addr_map);
  if (map_ids.size() == 0) {
    throw string("unsupported BPF_FUNC_perf_event_read_value map; expected perf-event array map");
  }

  z3::expr perf_event_map = Z3_false;
  z3::expr allowed_flags = Z3_false;
  for (int i = 0; i < map_ids.size(); i++) {
    if (mem_t::map_kernel_type(map_ids[i]) != BPF_MAP_TYPE_PERF_EVENT_ARRAY) {
      continue;
    }
    z3::expr cond = map_id_path_conds[i];
    perf_event_map = perf_event_map || cond;
    z3::expr flags_for_map = (flags == to_expr((uint64_t)BPF_F_CURRENT_CPU));
    for (unsigned int idx = 0; idx < mem_t::map_max_entries(map_ids[i]); idx++) {
      flags_for_map = flags_for_map || (flags == to_expr((uint64_t)idx));
    }
    allowed_flags = allowed_flags || (cond && flags_for_map);
  }

  return perf_event_map && allowed_flags &&
         predicate_perf_event_value_write_helper(buf, size, out, sv, block,
                                                 enable_addr_off);
}

z3::expr predicate_perf_prog_read_value_helper(z3::expr ctx, z3::expr buf,
                                               z3::expr size, z3::expr out,
                                               smt_var& sv,
                                               unsigned int block,
                                               bool enable_addr_off) {
  return (ctx == smt_input::reg_expr(1)) &&
         predicate_perf_event_value_write_helper(buf, size, out, sv, block,
                                                 enable_addr_off);
}

z3::expr predicate_csum_diff_helper(z3::expr from, z3::expr from_size,
                                    z3::expr to, z3::expr to_size,
                                    z3::expr seed, z3::expr out,
                                    smt_var& sv, unsigned int block,
                                    bool enable_addr_off, bool is_win) {
  z3::expr from_is_zero = from_size == to_expr((uint64_t)0);
  z3::expr from_is_word =
      from_size == to_expr((uint64_t)CSUM_DIFF_MODELED_WORD_LEN);
  z3::expr to_is_zero = to_size == to_expr((uint64_t)0);
  z3::expr to_is_word =
      to_size == to_expr((uint64_t)CSUM_DIFF_MODELED_WORD_LEN);

  z3::expr f = (from_is_zero || from_is_word) &&
               (to_is_zero || to_is_word);
  z3::expr sum = seed.extract(31, 0);
  z3::expr from_word = sv.new_var(CSUM_DIFF_MODELED_WORD_LEN * NUM_BYTE_BITS);
  f = f && predicate_ld_n_bytes_if_possible(CSUM_DIFF_MODELED_WORD_LEN, from,
                                            sv, from_word, block,
                                            from_is_word, enable_addr_off,
                                            is_win);
  z3::expr with_from = csum_diff_add_word32_expr(
      sum, from_word ^ to_expr((uint64_t)0xffffffff, 32));
  sum = z3::ite(from_is_word, with_from, sum);

  z3::expr to_word = sv.new_var(CSUM_DIFF_MODELED_WORD_LEN * NUM_BYTE_BITS);
  f = f && predicate_ld_n_bytes_if_possible(CSUM_DIFF_MODELED_WORD_LEN, to,
                                            sv, to_word, block, to_is_word,
                                            enable_addr_off, is_win);
  z3::expr with_to = csum_diff_add_word32_expr(sum, to_word);
  sum = z3::ite(to_is_word, with_to, sum);

  return f && (out == SET_HIGHER32_ZERO(sum));
}

z3::expr predicate_skb_load_bytes_helper(z3::expr ctx, z3::expr offset,
                                         z3::expr dst, z3::expr len,
                                         z3::expr out, smt_var& sv,
                                         unsigned int block,
                                         bool enable_addr_off) {
  if (mem_t::_layout._skb_max_sz == 0) {
    return Z3_false;
  }

  z3::expr allowed_len = Z3_false;
  for (unsigned int modeled_len = 1; modeled_len <= SKB_LOAD_BYTES_MODELED_MAX_LEN;
       modeled_len++) {
    allowed_len = allowed_len || (len == to_expr((uint64_t)modeled_len));
  }
  z3::expr last_offset = offset + len - to_expr((uint64_t)1);
  z3::expr in_range = uge(last_offset, offset) &&
      ugt(to_expr((uint64_t)mem_t::_layout._skb_max_sz), last_offset);
  z3::expr f = (ctx == smt_input::reg_expr(1)) && (out == to_expr((int64_t)0)) &&
               allowed_len && in_range;

  for (unsigned int i = 0; i < SKB_LOAD_BYTES_MODELED_MAX_LEN; i++) {
    z3::expr byte = sv.new_var(8);
    z3::expr byte_is_copied = Z3_false;
    for (unsigned int modeled_len = i + 1; modeled_len <= SKB_LOAD_BYTES_MODELED_MAX_LEN;
         modeled_len++) {
      byte_is_copied = byte_is_copied || (len == to_expr((uint64_t)modeled_len));
    }
    f = f && predicate_ldskb_data_byte_cond(offset + to_expr((uint64_t)i), sv, byte,
                                            byte_is_copied, block) &&
        predicate_st_byte(byte, dst, to_expr((uint64_t)i), sv, block,
                          byte_is_copied, false, enable_addr_off);
  }
  return f;
}

z3::expr predicate_skb_load_bytes_relative_helper(z3::expr ctx, z3::expr offset,
                                                  z3::expr dst, z3::expr len,
                                                  z3::expr start_header,
                                                  z3::expr out, smt_var& sv,
                                                  unsigned int block,
                                                  bool enable_addr_off) {
  return (start_header == to_expr((uint64_t)SKB_LOAD_BYTES_RELATIVE_START_MAC)) &&
         predicate_skb_load_bytes_helper(ctx, offset, dst, len, out, sv, block,
                                         enable_addr_off);
}

z3::expr predicate_skb_store_bytes_helper(z3::expr ctx, z3::expr offset,
                                          z3::expr src, z3::expr len,
                                          z3::expr flags, z3::expr out,
                                          smt_var& sv, unsigned int block,
                                          bool enable_addr_off, bool is_win) {
  if (mem_t::_layout._skb_max_sz == 0) {
    return Z3_false;
  }

  z3::expr allowed_len = Z3_false;
  for (unsigned int modeled_len = 1; modeled_len <= SKB_STORE_BYTES_MODELED_MAX_LEN;
       modeled_len++) {
    allowed_len = allowed_len || (len == to_expr((uint64_t)modeled_len));
  }
  z3::expr last_offset = offset + len - to_expr((uint64_t)1);
  z3::expr in_range = uge(last_offset, offset) &&
      ugt(to_expr((uint64_t)mem_t::_layout._skb_max_sz), last_offset);
  z3::expr f = (ctx == smt_input::reg_expr(1)) && (out == to_expr((int64_t)0)) &&
               allowed_len && (flags == to_expr((uint64_t)0)) && in_range;

  for (unsigned int i = 0; i < SKB_STORE_BYTES_MODELED_MAX_LEN; i++) {
    z3::expr byte = sv.new_var(8);
    z3::expr byte_is_written = Z3_false;
    for (unsigned int modeled_len = i + 1; modeled_len <= SKB_STORE_BYTES_MODELED_MAX_LEN;
         modeled_len++) {
      byte_is_written = byte_is_written || (len == to_expr((uint64_t)modeled_len));
    }
    f = f && predicate_ld_byte(src, to_expr((uint64_t)i), sv, byte, block,
                               byte_is_written, enable_addr_off, is_win) &&
        predicate_stskb_data_byte_cond(byte, offset + to_expr((uint64_t)i), sv,
                                       byte_is_written, block);
  }
  return f;
}

z3::expr predicate_xdp_load_bytes_helper(z3::expr ctx, z3::expr offset,
                                         z3::expr dst, z3::expr len,
                                         z3::expr out, smt_var& sv,
                                         unsigned int block,
                                         bool enable_addr_off) {
  if (mem_t::_layout._pkt_sz == 0) {
    return Z3_false;
  }

  z3::expr allowed_len = Z3_false;
  for (unsigned int modeled_len = 1; modeled_len <= XDP_LOAD_BYTES_MODELED_MAX_LEN;
       modeled_len++) {
    allowed_len = allowed_len || (len == to_expr((uint64_t)modeled_len));
  }
  z3::expr last_offset = offset + len - to_expr((uint64_t)1);
  z3::expr in_range = uge(last_offset, offset) &&
      ugt(to_expr((uint64_t)mem_t::_layout._pkt_sz), last_offset);
  z3::expr f = (ctx == smt_input::reg_expr(1)) && (out == to_expr((int64_t)0)) &&
               allowed_len && in_range;

  for (unsigned int i = 0; i < XDP_LOAD_BYTES_MODELED_MAX_LEN; i++) {
    z3::expr byte = sv.new_var(8);
    z3::expr byte_is_copied = Z3_false;
    for (unsigned int modeled_len = i + 1; modeled_len <= XDP_LOAD_BYTES_MODELED_MAX_LEN;
         modeled_len++) {
      byte_is_copied = byte_is_copied || (len == to_expr((uint64_t)modeled_len));
    }
    f = f && predicate_ldpkt_data_byte_cond(offset + to_expr((uint64_t)i), sv, byte,
                                            byte_is_copied, block) &&
        predicate_st_byte(byte, dst, to_expr((uint64_t)i), sv, block,
                          byte_is_copied, false, enable_addr_off);
  }
  return f;
}

z3::expr predicate_xdp_store_bytes_helper(z3::expr ctx, z3::expr offset,
                                          z3::expr src, z3::expr len,
                                          z3::expr out, smt_var& sv,
                                          unsigned int block,
                                          bool enable_addr_off, bool is_win) {
  if (mem_t::_layout._pkt_sz == 0) {
    return Z3_false;
  }

  z3::expr allowed_len = Z3_false;
  for (unsigned int modeled_len = 1; modeled_len <= XDP_STORE_BYTES_MODELED_MAX_LEN;
       modeled_len++) {
    allowed_len = allowed_len || (len == to_expr((uint64_t)modeled_len));
  }
  z3::expr last_offset = offset + len - to_expr((uint64_t)1);
  z3::expr in_range = uge(last_offset, offset) &&
      ugt(to_expr((uint64_t)mem_t::_layout._pkt_sz), last_offset);
  z3::expr f = (ctx == smt_input::reg_expr(1)) && (out == to_expr((int64_t)0)) &&
               allowed_len && in_range;

  for (unsigned int i = 0; i < XDP_STORE_BYTES_MODELED_MAX_LEN; i++) {
    z3::expr byte = sv.new_var(8);
    z3::expr byte_is_written = Z3_false;
    for (unsigned int modeled_len = i + 1; modeled_len <= XDP_STORE_BYTES_MODELED_MAX_LEN;
         modeled_len++) {
      byte_is_written = byte_is_written || (len == to_expr((uint64_t)modeled_len));
    }
    f = f && predicate_ld_byte(src, to_expr((uint64_t)i), sv, byte, block,
                               byte_is_written, enable_addr_off, is_win) &&
        predicate_stpkt_data_byte_cond(byte, offset + to_expr((uint64_t)i), sv,
                                       byte_is_written, block);
  }
  return f;
}

// should make sure that the input "z3_bv8" is a z3 bv8 but not a formula
inline string z3_bv8_2_hex_str(z3::expr z3_bv8) {
  assert(z3_bv8.is_numeral());
  int i = z3_bv8.get_numeral_int();
  stringstream ss;
  ss << hex << setfill('0') << setw(2) << i;
  return ss.str();
}

string z3_bv_2_hex_str(z3::expr z3_bv) {
  int sz = z3_bv.get_sort().bv_size();
  string hex_str = "";
  for (int i = sz - 1; i >= 0; i -= 8) {
    // simplify() simplifies the "z3_bv.extract(i, i - 7)" formula to a z3 bv8
    hex_str += z3_bv8_2_hex_str(z3_bv.extract(i, i - 7).simplify());
  }
  return hex_str;
}

// return uint64 for the given z3 bv64 constant
// if z3 bv64 is not a constant: 1. assert flag is true, assert(false)
// 2. assert flag is false, return 0
uint64_t get_uint64_from_bv64(z3::expr & z3_val, bool assert) {
  bool is_num = z3_val.is_numeral();
  if (is_num) return z3_val.get_numeral_uint64();
  if (assert) {
    assert(false);
  } else {
    return 0;
  }
}

// get an addr-val list for the given memory table,
// if the null_addr_chk is true, the NULL value address in the memory table entry will be ignored
void get_mem_from_mdl(vector<pair<uint64_t, uint8_t>>& mem_addr_val,
                      z3::model & mdl, smt_var& sv, int mem_id,
                      bool null_addr_chk = true) {
  smt_wt& mem_urt = sv.mem_var._mem_tables[mem_id]._urt;
  for (int i = 0; i < mem_urt.size(); i++) {
    z3::expr z3_is_valid = mem_urt.is_valid[i];
    int is_valid = mdl.eval(z3_is_valid).bool_value();
    if (is_valid != 1) continue; // -1 means z3 false, 1 means z3 true, 0: z3 const (not know it is true or false)

    z3::expr z3_addr = mem_urt.addr[i];
    z3::expr z3_addr_eval = mdl.eval(z3_addr);
    if (!z3_addr_eval.is_numeral()) continue;
    uint64_t addr = z3_addr_eval.get_numeral_uint64();
    // addr whose value is NULL means the entry is invalid
    if ((addr == NULL_ADDR) && null_addr_chk) continue;

    z3::expr z3_val = mdl.eval(mem_urt.val[i]); // z3 bv8
    // That z3_val is not numeral means z3 does not care about "z3_val"'s val
    if (! z3_val.is_numeral()) continue;
    uint8_t val = (uint8_t)z3_val.get_numeral_int();
    mem_addr_val.push_back(make_pair(addr, val));
  }
}

// load v from addr_v in mem_addr_val;
// if v does not in mem_addr_val, generate a random value
void get_v_from_addr_v(vector<uint8_t>& v, uint64_t addr_v,
                       vector<pair<uint64_t, uint8_t>>& mem_addr_val) {
  for (int i = 0; i < v.size(); i++) {
    bool found_i = false;
    uint64_t addr = addr_v + i;
    for (int j = 0; j < mem_addr_val.size(); j++) {
      if (addr == mem_addr_val[j].first) {
        v[i] = mem_addr_val[j].second;
        found_i = true;
        break;
      }
    }
    if (!found_i) {
      v[i] = unidist_codegen(gen_codegen) * (double)0xff; // uint8_t: 0 - 0xff
    }
  }
}

void counterex_urt_2_input_map(inout_t& input, z3::model & mdl, smt_var& sv, int mem_id, int map_id) {
  vector<pair< uint64_t, uint8_t>> mem_addr_val;
  get_mem_from_mdl(mem_addr_val, mdl, sv, mem_id);

  smt_map_wt& map_urt = sv.mem_var._map_tables[map_id]._urt;
  smt_wt& mem_urt = sv.mem_var._mem_tables[mem_id]._urt;
  unsigned int val_sz = mem_t::map_val_sz(map_id) / NUM_BYTE_BITS;

  for (int i = 0; i < map_urt.size(); i++) {
    z3::expr z3_is_valid = map_urt.is_valid[i];
    int is_valid = mdl.eval(z3_is_valid).bool_value();
    if (is_valid != 1) continue; // -1 means z3 false, 1 means z3 true, 0: z3 const (not know it is true or false)

    z3::expr z3_addr_v = mdl.eval(map_urt.addr_v[i]);
    if (! z3_addr_v.is_numeral()) continue;
    uint64_t addr_v = z3_addr_v.get_numeral_uint64();
    if (addr_v == 0) continue;

    z3::expr z3_k = mdl.eval(map_urt.key[i]);
    if (! z3_k.is_numeral()) continue;
    string k = z3_bv_2_hex_str(z3_k);
    vector<uint8_t> v(val_sz);
    // get the corresponding "v" according to "addr_v"
    get_v_from_addr_v(v, addr_v, mem_addr_val);
    input.update_kv(map_id, k, v);
  }
}

void counterex_urt_2_input_map_mem_win(inout_t& input, z3::model & mdl, smt_var& sv, int mem_id, int map_id) {
  vector<pair< uint64_t, uint8_t>> mem_addr_val;
  bool stack_null_off_chk = false; // map memory for win prog eq check is offset-record in the table
  get_mem_from_mdl(mem_addr_val, mdl, sv, mem_id, stack_null_off_chk);
  assert(map_id < input.maps_mem.size());
  int map_sz = input.maps_mem[map_id].size();

  for (int i = 0; i < mem_addr_val.size(); i++) {
    uint64_t off = mem_addr_val[i].first;
    uint8_t val = mem_addr_val[i].second;
    // todo: add the map value off check in the safety check
    if (off >= map_sz) {
      string err_msg = "off >= map_sz";
      throw err_msg;
    }
    // assert(off < map_sz);
    input.maps_mem[map_id][off] = val;
  }
}

// set input memory, for now, set pkt, stack(for window program eq check)
// 1. get mem_addr_val list according to the pkt mem urt;
// 2. traverse mem_addr_val list, if the addr is in input memory address range, update "input"
void counterex_urt_2_input_mem(inout_t& input, z3::model & mdl, smt_var& sv, smt_input& sin, uint64_t pkt_s) {
  int pkt_sz = mem_t::_layout._pkt_sz;
  if (pkt_sz > 0) {
    int pkt_mem_id = sv.mem_var.get_mem_table_id(MEM_TABLE_pkt);
    assert(pkt_mem_id != -1);
    vector<pair< uint64_t, uint8_t>> mem_addr_val;
    if (smt_var::enable_addr_off) {
      bool pkt_null_off_chk = false; // since pkt is offset-record in the table
      get_mem_from_mdl(mem_addr_val, mdl, sv, pkt_mem_id, pkt_null_off_chk);
    } else {
      bool pkt_null_off_chk = true;
      get_mem_from_mdl(mem_addr_val, mdl, sv, pkt_mem_id, pkt_null_off_chk);
    }

    for (int i = 0; i < mem_addr_val.size(); i++) {
      uint64_t off;
      if (smt_var::enable_addr_off) off = mem_addr_val[i].first;
      else off = mem_addr_val[i].first - pkt_s;

      uint8_t val = mem_addr_val[i].second;
      assert(off < pkt_sz);
      input.pkt[off] = val;
    }
  }
  if (smt_var::is_win) { // update stack value
    auto it = sin.prog_read.mem.find(PTR_TO_STACK);
    if (it != sin.prog_read.mem.end()) {
      for (auto off : it->second) {
        input.stack_readble[off] = true;
        input.stack[off] = unidist_codegen(gen_codegen) * 0x100; // [0 - 0xff]
      }
    }

    int mem_id = sv.mem_var.get_mem_table_id(MEM_TABLE_stack);
    assert(mem_id != -1);
    vector<pair< uint64_t, uint8_t>> mem_addr_val;
    bool stack_null_off_chk = false; // since stack is offset-record in the table
    get_mem_from_mdl(mem_addr_val, mdl, sv, mem_id, stack_null_off_chk);

    for (int i = 0; i < mem_addr_val.size(); i++) {
      uint64_t off = mem_addr_val[i].first;
      uint8_t val = mem_addr_val[i].second;
      assert(off < STACK_SIZE);
      input.stack[off] = val;
    }

  }
}

void counterex_urt_2_input_skb(inout_t& input, z3::model& mdl, smt_var& sv) {
  int skb_sz = mem_t::_layout._skb_max_sz;
  if (skb_sz == 0) return;
  int skb_mem_id = sv.mem_var.get_mem_table_id(MEM_TABLE_skb);
  assert(skb_mem_id != -1);
  vector<pair<uint64_t, uint8_t>> mem_addr_val;
  bool skb_null_off_chk = false;
  get_mem_from_mdl(mem_addr_val, mdl, sv, skb_mem_id, skb_null_off_chk);
  for (int i = 0; i < mem_addr_val.size(); i++) {
    uint64_t off = mem_addr_val[i].first;
    uint8_t val = mem_addr_val[i].second;
    assert(off < (uint64_t)skb_sz);
    input.skb[off] = val;
  }
}

void counterex_2_input_simu_pkt_s(inout_t& input, z3::model& mdl, smt_var& sv) {
  z3::expr z3_pkt_s = mdl.eval(sv.get_pkt_start_addr());
  input.input_simu_pkt_s = get_uint64_from_bv64(z3_pkt_s, false); // r10: stack bottom
  if (input.input_simu_pkt_s == 0) {// means z3 does not care about r10, assign a random value
    // 0x10000000 is to make sure r10 >> stack_s
    input.input_simu_pkt_s = 0x10000000 + unidist_codegen(gen_codegen) * (double)0xffff;
  }
}

void counterex_2_input_simu_r10(inout_t& input, z3::model & mdl, smt_var& sv) {
  z3::expr z3_stack_bottom = mdl.eval(sv.get_stack_bottom_addr());
  input.input_simu_r10 = get_uint64_from_bv64(z3_stack_bottom, false); // r10: stack bottom
  if (input.input_simu_r10 == 0) {// means z3 does not care about r10, assign a random value
    // 0x10000 is to make sure r10 > 512
    input.input_simu_r10 = 0x10000 + unidist_codegen(gen_codegen) * (double)0xffff;
  }
}

void counterex_2_input_simu_pkt_ptrs(inout_t& input, z3::model & mdl, smt_var& sv) {
  if (mem_t::get_pgm_input_type() == PGM_INPUT_pkt_ptrs) {
    z3::expr z3_pkt_ptrs_s = mdl.eval(sv.get_pkt_start_ptr_addr());
    input.input_simu_pkt_ptrs_s = get_uint64_from_bv64(z3_pkt_ptrs_s, true);
    z3::expr z3_pkt_start = mdl.eval(sv.get_pkt_start_addr());
    input.input_simu_pkt_ptrs[0] = (uint32_t)get_uint64_from_bv64(z3_pkt_start, true);
    z3::expr z3_pkt_end = mdl.eval(sv.get_pkt_end_addr());
    input.input_simu_pkt_ptrs[1] = (uint32_t)get_uint64_from_bv64(z3_pkt_end, true);
  }
}

void counterex_2_input_randoms_u32(inout_t& input, z3::model & mdl, smt_var& sv) {
  input.set_randoms_u32();
  for (int i = 0; i < smt_var::randoms_u32.size(); i++) {
    z3::expr z3_rand_u32 = mdl.eval(smt_var::randoms_u32[i]);
    if (! z3_rand_u32.is_numeral()) continue;
    uint32_t rand_u32 = z3_rand_u32.get_numeral_uint64();
    input.randoms_u32[i] = rand_u32;
  }
}

void counterex_urt_2_input_mem_for_one_sv(inout_t& input, z3::model & mdl, smt_var& sv, smt_input& sin) {
  counterex_2_input_simu_pkt_s(input, mdl, sv);
  counterex_2_input_simu_r10(input, mdl, sv);
  counterex_2_input_simu_pkt_ptrs(input, mdl, sv);
  counterex_2_input_randoms_u32(input, mdl, sv);
  counterex_urt_2_input_mem(input, mdl, sv, sin, input.input_simu_pkt_s);
  counterex_urt_2_input_skb(input, mdl, sv);
  for (int i = 0; i < mem_t::maps_number(); i++) {
    int mem_id = sv.mem_var.get_mem_table_id(MEM_TABLE_map, i);
    assert(mem_id != -1);
    if (! smt_var::is_win) {
      counterex_urt_2_input_map(input, mdl, sv, mem_id, i);
    } else {
      counterex_urt_2_input_map_mem_win(input, mdl, sv, mem_id, i);
    }
  }
}

void counterex_2_input_regs(inout_t& input, z3::model& mdl, smt_var& sv, smt_input& sin) {
  if (! smt_var::is_win) return;
  vector<vector<register_state>>& pre_regs = smt_input::reg_state;
  for (auto reg : sin.prog_read.regs) {
    // update register readable state
    input.reg_readable[reg] = true;
    // update register value
    z3::expr r_expr = smt_input::reg_expr(reg);
    z3::expr r_val = mdl.eval(r_expr);
    if (r_val.is_numeral()) { // if not is_numeral,  mean Z3 does not care about this value
      input.regs[reg] = (int64_t)r_val.get_numeral_uint64();
    }
    // update register type
    bool pc_in_mdl = false;
    for (int i = 0; i < pre_regs[reg].size(); i++) {
      z3::expr pc_expr = smt_input::reg_path_cond(reg, i);
      z3::expr pc_val = mdl.eval(pc_expr);
      int pc = mdl.eval(pc_val).bool_value();
      if (pc != 1) continue; // -1 means z3 false, 1 means z3 true, 0: z3 const (not know it is true or false)
      input.reg_type[reg] = pre_regs[reg][i].type;
      pc_in_mdl = true;
      break;
    }
    if (! pc_in_mdl) {
      assert(pre_regs[reg].size() > 0);
      input.reg_type[reg] = pre_regs[reg][0].type;
    }
  }
}

// make sure sv1 is for the original program
void counterex_2_input_mem(inout_t& input, z3::model & mdl,
                           smt_var& sv1, smt_var& sv2,
                           smt_input& sin1, smt_input& sin2) {
  input.clear();
  input.init();
  input.set_pkt_random_val();
  input.set_skb_random_val();
  // update input memory for executing path condition later
  counterex_urt_2_input_mem_for_one_sv(input, mdl, sv2, sin2);
  // update sv1[sv1_id] finally, the same update before will be overwritten
  counterex_urt_2_input_mem_for_one_sv(input, mdl, sv1, sin1);
  if (smt_var::is_win) {
    counterex_2_input_regs(input, mdl, sv2, sin2);
    counterex_2_input_regs(input, mdl, sv1, sin1);
  }
}

// make sure sv1 is for the original program
void counterex_2_input_mem(inout_t& input, z3::model & mdl, smt_var& sv, smt_input& sin) {
  input.clear();
  input.init();
  input.set_pkt_random_val();
  input.set_skb_random_val();
  counterex_urt_2_input_mem_for_one_sv(input, mdl, sv, sin);
  counterex_2_input_regs(input, mdl, sv, sin);
}


// safety check related functions
// size > 0
z3::expr stack_safety_chk(z3::expr addr_off, int size, smt_var& sv) {
  // check if addr is a stack pointer, if so, addr_off should be aligned
  // srem: signed remainder operator for bitvectors
  z3::expr f = (z3::srem(addr_off, size) == 0);
  // [addr_off, addr_off + size - 1] should within [0, 512)
  // sle(a, b): a s<= b; slt(a, b): a s< b
  z3::expr addr_off_max = addr_off + size - 1;
  f = f && sle(0, addr_off) && slt(addr_off, STACK_SIZE);
  f = f && sle(0, addr_off_max) && slt(addr_off_max, STACK_SIZE);
  return f;
}

z3::expr safety_chk_ldx(z3::expr addr, z3::expr off, int size, smt_var& sv, bool enable_addr_off) {
  z3::expr f = Z3_true;
  vector<int> ids;
  vector<mem_ptr_info> info_list;
  sv.mem_var.get_mem_ptr_info(ids, info_list, addr);
  if (ids.size() == 0) {string s = "error!!!"; throw (s); return Z3_true;} // todo: addr is not a pointer
  for (int i = 0; i < ids.size(); i++) {
    if (ids[i] == sv.mem_var.get_mem_table_id(MEM_TABLE_stack)) {
      z3::expr addr_off = off + info_list[i].off;
      if (! enable_addr_off) {
        addr_off = addr + off - sv.get_stack_bottom_addr();
      }
      z3::expr stack_chk = stack_safety_chk(addr_off, size, sv);
      f = f && z3::implies(info_list[i].path_cond, stack_chk);
    }
  }
  return f;
}

z3::expr safety_chk_stx(z3::expr addr, z3::expr off, int size, smt_var& sv, bool enable_addr_off) {
  z3::expr f = Z3_true;
  vector<int> ids;
  vector<mem_ptr_info> info_list;
  sv.mem_var.get_mem_ptr_info(ids, info_list, addr);
  if (ids.size() == 0) {string s = "error!!!"; throw (s); return Z3_true;} // todo: addr is not a pointer
  for (int i = 0; i < ids.size(); i++) {
    if (ids[i] == sv.mem_var.get_mem_table_id(MEM_TABLE_stack)) {
      z3::expr addr_off = off + info_list[i].off;
      if (! enable_addr_off) {
        addr_off = addr + off - sv.get_stack_bottom_addr();
      }      z3::expr stack_chk = stack_safety_chk(addr_off, size, sv);
      f = f && z3::implies(info_list[i].path_cond, stack_chk);
    }
  }
  return f;
}

z3::expr safety_chk_st(z3::expr addr, z3::expr off, int size, smt_var& sv, bool enable_addr_off) {
  z3::expr f = Z3_true;
  vector<int> ids;
  vector<mem_ptr_info> info_list;
  sv.mem_var.get_mem_ptr_info(ids, info_list, addr);
  if (ids.size() == 0) {string s = "error!!!"; throw (s); return Z3_true;} // todo: addr is not a pointer
  for (int i = 0; i < ids.size(); i++) {
    if (ids[i] == sv.mem_var.get_mem_table_id(MEM_TABLE_stack)) {
      z3::expr addr_off = off + info_list[i].off;
      if (! enable_addr_off) {
        addr_off = addr + off - sv.get_stack_bottom_addr();
      }      z3::expr stack_chk = stack_safety_chk(addr_off, size, sv);
      f = f && z3::implies(info_list[i].path_cond, stack_chk);
    }
  }
  return f;
}
