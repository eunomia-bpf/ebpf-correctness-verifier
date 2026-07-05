#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: real_app_corpus.sh SMT_EQUIV EBPF_TV REPO_ROOT" >&2
  exit 2
fi

SMT_EQUIV="$1"
EBPF_TV="$2"
REPO_ROOT="$3"
SOURCE_DIR="$REPO_ROOT/tests/real_apps"
CLANG="${CLANG:-clang}"
OBJCOPY="${OBJCOPY:-llvm-objcopy}"

if ! command -v "$CLANG" >/dev/null 2>&1 || ! command -v "$OBJCOPY" >/dev/null 2>&1; then
  echo "SKIP: clang or objcopy is unavailable"
  exit 0
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

compile_bpf() {
  local source="$1"
  local output="$2"
  local debug="$3"
  local debug_flag="-g0"
  if [ "$debug" = "yes" ]; then
    debug_flag="-g"
  fi
  if ! "$CLANG" -target bpf -O2 "$debug_flag" -c "$source" -o "$output" \
    >"$tmp/clang.out" 2>"$tmp/clang.err"; then
    echo "SKIP: clang cannot compile -target bpf on this host"
    cat "$tmp/clang.err"
    exit 0
  fi
}

assert_result() {
  local name="$1"
  local output="$2"
  local rc="$3"
  local expected="$4"
  local unknown_reason="$5"
  local expected_rc=1
  if [ "$expected" = "PASS" ]; then
    expected_rc=0
  fi
  if [ "$rc" -ne "$expected_rc" ]; then
    echo "$name: expected return code $expected_rc, got $rc" >&2
    cat "$output" >&2
    exit 1
  fi
  if ! grep -q "\"result\": \"$expected\"" "$output"; then
    echo "$name: expected $expected result" >&2
    cat "$output" >&2
    exit 1
  fi
  if [ -n "$unknown_reason" ] && ! grep -q "$unknown_reason" "$output"; then
    echo "$name: missing UNKNOWN reason '$unknown_reason'" >&2
    cat "$output" >&2
    exit 1
  fi
}

run_case() {
  local name="$1"
  local old_source="$2"
  local new_source="$3"
  local expected="$4"
  local section="$5"
  local debug="$6"
  local unknown_reason="$7"
  local old_object="$tmp/$name.old.o"
  local new_object="$tmp/$name.new.o"
  local output="$tmp/$name.json"

  compile_bpf "$SOURCE_DIR/$old_source" "$old_object" "$debug"
  compile_bpf "$SOURCE_DIR/$new_source" "$new_object" "$debug"

  set +e
  "$EBPF_TV" check "$old_object" "$new_object" \
    --section "$section" \
    --equiv-backend smt \
    --smt-equiv "$SMT_EQUIV" \
    --objcopy-bin "$OBJCOPY" \
    --timeout 120 \
    >"$output" 2>"$tmp/$name.stderr"
  local rc=$?
  set -e

  if [ -s "$tmp/$name.stderr" ]; then
    cat "$tmp/$name.stderr" >&2
  fi
  assert_result "$name" "$output" "$rc" "$expected" "$unknown_reason"
  echo "$name: $expected"
}

while IFS='|' read -r name old_source new_source expected section debug unknown_reason; do
  [ -n "$name" ] || continue
  run_case "$name" "$old_source" "$new_source" "$expected" "$section" "$debug" "$unknown_reason"
done <<'CASES'
xdp_packet_filter_equivalent|xdp_packet_filter_old.c|xdp_packet_filter_new.c|PASS|xdp|no|
xdp_packet_filter_counterexample|xdp_packet_filter_old.c|xdp_packet_filter_fail.c|FAIL|xdp|no|
xdp_hash_update_lookup_equivalent|xdp_hash_update_old.c|xdp_hash_update_new.c|PASS|xdp|no|
xdp_hash_update_flags_equivalent|xdp_hash_update_flags_old.c|xdp_hash_update_flags_new.c|PASS|xdp|no|
xdp_btf_hash_update_lookup_equivalent|xdp_btf_hash_update_old.c|xdp_btf_hash_update_new.c|PASS|xdp|yes|
xdp_lru_hash_update_lookup_equivalent|xdp_lru_hash_update_old.c|xdp_lru_hash_update_new.c|PASS|xdp|no|
xdp_lru_percpu_hash_update_lookup_equivalent|xdp_lru_percpu_hash_update_old.c|xdp_lru_percpu_hash_update_new.c|PASS|xdp|no|
xdp_btf_lru_hash_update_lookup_equivalent|xdp_btf_lru_hash_update_old.c|xdp_btf_lru_hash_update_new.c|PASS|xdp|yes|
xdp_btf_array_update_lookup_equivalent|xdp_btf_array_update_old.c|xdp_btf_array_update_new.c|PASS|xdp|yes|
xdp_percpu_array_update_lookup_equivalent|xdp_percpu_array_update_old.c|xdp_percpu_array_update_new.c|PASS|xdp|no|
xdp_percpu_lookup_elem_equivalent|xdp_percpu_lookup_elem_old.c|xdp_percpu_lookup_elem_new.c|PASS|xdp|no|
xdp_btf_percpu_hash_update_lookup_equivalent|xdp_btf_percpu_hash_update_old.c|xdp_btf_percpu_hash_update_new.c|PASS|xdp|yes|
xdp_btf_two_maps_equivalent|xdp_btf_two_maps_old.c|xdp_btf_two_maps_new.c|PASS|xdp|yes|
xdp_hash_delete_equivalent|xdp_hash_delete_old.c|xdp_hash_delete_new.c|PASS|xdp|no|
xdp_array_update_lookup_equivalent|xdp_array_update_old.c|xdp_array_update_new.c|PASS|xdp|no|
xdp_prandom_equivalent|xdp_prandom_old.c|xdp_prandom_new.c|PASS|xdp|no|
xdp_ktime_equivalent|xdp_ktime_old.c|xdp_ktime_new.c|PASS|xdp|no|
xdp_modern_time_helpers_equivalent|xdp_modern_time_helpers_old.c|xdp_modern_time_helpers_new.c|PASS|xdp|no|
xdp_scalar_helpers_equivalent|xdp_scalar_helpers_old.c|xdp_scalar_helpers_new.c|PASS|xdp|no|
xdp_netns_cookie_equivalent|xdp_netns_cookie_old.c|xdp_netns_cookie_new.c|PASS|xdp|no|
xdp_socket_cookie_uid_equivalent|xdp_socket_cookie_uid_old.c|xdp_socket_cookie_uid_new.c|PASS|xdp|no|
xdp_get_buff_len_equivalent|xdp_get_buff_len_old.c|xdp_get_buff_len_new.c|PASS|xdp|no|
xdp_load_bytes_equivalent|xdp_load_bytes_old.c|xdp_load_bytes_new.c|PASS|xdp|no|
xdp_store_bytes_equivalent|xdp_store_bytes_old.c|xdp_store_bytes_new.c|PASS|xdp|no|
xdp_csum_diff_equivalent|xdp_csum_diff_old.c|xdp_csum_diff_new.c|PASS|xdp|no|
xdp_ringbuf_query_equivalent|xdp_ringbuf_query_old.c|xdp_ringbuf_query_new.c|PASS|xdp|no|
xdp_tail_call_equivalent|xdp_tail_call_old.c|xdp_tail_call_new.c|PASS|xdp|no|
tc_hash_recalc_equivalent|tc_hash_recalc_old.c|tc_hash_recalc_new.c|PASS|classifier|no|
tc_skb_load_bytes_equivalent|tc_skb_load_bytes_old.c|tc_skb_load_bytes_new.c|PASS|classifier|no|
tc_skb_load_bytes_relative_equivalent|tc_skb_load_bytes_relative_old.c|tc_skb_load_bytes_relative_new.c|PASS|classifier|no|
tc_skb_store_bytes_equivalent|tc_skb_store_bytes_old.c|tc_skb_store_bytes_new.c|PASS|classifier|no|
tc_skb_metadata_helpers_equivalent|tc_skb_metadata_helpers_old.c|tc_skb_metadata_helpers_new.c|PASS|classifier|no|
tc_skb_ancestor_cgroup_equivalent|tc_skb_ancestor_cgroup_old.c|tc_skb_ancestor_cgroup_new.c|PASS|classifier|no|
tc_skb_under_cgroup_equivalent|tc_skb_under_cgroup_old.c|tc_skb_under_cgroup_new.c|PASS|classifier|no|
sk_skb_cgroup_helpers_equivalent|sk_skb_cgroup_helpers_old.c|sk_skb_cgroup_helpers_new.c|PASS|sk_skb/stream_parser|no|
tp_get_current_comm_equivalent|tp_get_current_comm_old.c|tp_get_current_comm_new.c|PASS|tracepoint/syscalls/sys_enter_execve|no|
tp_get_current_comm_small_buffer_equivalent|tp_get_current_comm_small_old.c|tp_get_current_comm_small_new.c|PASS|tracepoint/syscalls/sys_enter_execve|no|
tp_probe_read_kernel_equivalent|tp_probe_read_kernel_old.c|tp_probe_read_kernel_new.c|PASS|tracepoint/syscalls/sys_enter_execve|no|
tp_probe_read_legacy_equivalent|tp_probe_read_legacy_old.c|tp_probe_read_legacy_new.c|PASS|tracepoint/syscalls/sys_enter_execve|no|
tp_probe_read_user_equivalent|tp_probe_read_user_old.c|tp_probe_read_user_new.c|PASS|tracepoint/syscalls/sys_enter_execve|no|
tp_copy_from_user_equivalent|tp_copy_from_user_old.c|tp_copy_from_user_new.c|PASS|tracepoint/syscalls/sys_enter_execve|no|
tp_probe_read_str_helpers_equivalent|tp_probe_read_str_helpers_old.c|tp_probe_read_str_helpers_new.c|PASS|tracepoint/syscalls/sys_enter_execve|no|
tp_get_stack_equivalent|tp_get_stack_old.c|tp_get_stack_new.c|PASS|tracepoint/syscalls/sys_enter_execve|no|
tp_get_branch_snapshot_equivalent|tp_get_branch_snapshot_old.c|tp_get_branch_snapshot_new.c|PASS|tracepoint/syscalls/sys_enter_execve|no|
perf_read_branch_records_equivalent|perf_read_branch_records_old.c|perf_read_branch_records_new.c|PASS|perf_event|no|
tp_get_ns_current_pid_tgid_equivalent|tp_get_ns_current_pid_tgid_old.c|tp_get_ns_current_pid_tgid_new.c|PASS|tracepoint/syscalls/sys_enter_execve|no|
tp_perf_event_read_equivalent|tp_perf_event_read_old.c|tp_perf_event_read_new.c|PASS|tracepoint/syscalls/sys_enter_execve|no|
tp_perf_event_read_value_equivalent|tp_perf_event_read_value_old.c|tp_perf_event_read_value_new.c|PASS|tracepoint/syscalls/sys_enter_execve|no|
perf_prog_read_value_equivalent|perf_prog_read_value_old.c|perf_prog_read_value_new.c|PASS|perf_event|no|
tp_get_stackid_equivalent|tp_get_stackid_old.c|tp_get_stackid_new.c|PASS|tracepoint/syscalls/sys_enter_execve|no|
tp_current_task_equivalent|tp_current_task_old.c|tp_current_task_new.c|PASS|tracepoint/syscalls/sys_enter_execve|no|
tp_current_task_btf_equivalent|tp_current_task_btf_old.c|tp_current_task_btf_new.c|PASS|tracepoint/syscalls/sys_enter_execve|no|
tp_current_task_under_cgroup_equivalent|tp_current_task_under_cgroup_old.c|tp_current_task_under_cgroup_new.c|PASS|tracepoint/syscalls/sys_enter_execve|no|
tp_current_ancestor_cgroup_equivalent|tp_current_ancestor_cgroup_old.c|tp_current_ancestor_cgroup_new.c|PASS|tracepoint/syscalls/sys_enter_execve|no|
tp_func_ip_attach_cookie_equivalent|tp_func_ip_attach_cookie_old.c|tp_func_ip_attach_cookie_new.c|PASS|tracepoint/syscalls/sys_enter_execve|no|
tp_get_func_arg_cnt_equivalent|tp_get_func_arg_cnt_old.c|tp_get_func_arg_cnt_new.c|PASS|tracepoint/syscalls/sys_enter_execve|no|
fentry_get_func_arg_equivalent|fentry_get_func_arg_old.c|fentry_get_func_arg_new.c|PASS|fentry/do_sys_openat2|no|
fexit_get_func_ret_equivalent|fexit_get_func_ret_old.c|fexit_get_func_ret_new.c|PASS|fexit/do_sys_openat2|no|
cgroup_get_retval_equivalent|cgroup_get_retval_old.c|cgroup_get_retval_new.c|PASS|cgroup_skb/ingress|no|
xdp_trace_printk_unsupported_is_unknown|xdp_trace_printk_unsupported.c|xdp_trace_printk_unsupported.c|UNKNOWN|xdp|no|unsupported helper id
xdp_redirect_unsupported_is_unknown|xdp_redirect_unsupported.c|xdp_redirect_unsupported.c|UNKNOWN|xdp|no|unsupported helper id
xdp_queue_map_unsupported_is_unknown|xdp_queue_map_unsupported.c|xdp_queue_map_unsupported.c|UNKNOWN|xdp|no|unsupported map type
CASES
