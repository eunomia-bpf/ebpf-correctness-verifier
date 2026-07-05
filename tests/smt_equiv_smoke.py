#!/usr/bin/env python3
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

from ebpf_fixtures import (
    BPF_ANY,
    BPF_EXIST,
    BPF_F_CURRENT_CPU,
    BPF_MAP_TYPE_ARRAY,
    BPF_MAP_TYPE_HASH,
    BPF_MAP_TYPE_LRU_HASH,
    BPF_MAP_TYPE_LRU_PERCPU_HASH,
    BPF_MAP_TYPE_PERF_EVENT_ARRAY,
    BPF_MAP_TYPE_PERCPU_ARRAY,
    BPF_MAP_TYPE_PERCPU_HASH,
    BPF_MAP_TYPE_PROG_ARRAY,
    BPF_MAP_TYPE_CGROUP_ARRAY,
    BPF_MAP_TYPE_QUEUE,
    BPF_MAP_TYPE_RINGBUF,
    BPF_MAP_TYPE_STACK_TRACE,
    BPF_NOEXIST,
    BPF_FUNC_PROBE_READ,
    BPF_FUNC_PROBE_READ_KERNEL,
    BPF_FUNC_PROBE_READ_KERNEL_STR,
    BPF_FUNC_PROBE_READ_STR,
    BPF_FUNC_PROBE_READ_USER,
    BPF_FUNC_PROBE_READ_USER_STR,
    BPF_FUNC_COPY_FROM_USER,
    BPF_HDR_START_NET,
    cgroup_classid_mask,
    current_cgroup_id_mask,
    current_comm_first_byte_mask,
    csum_diff_seed_mask,
    current_pid_tgid_mask,
    current_task_btf_mask,
    current_task_mask,
    current_uid_gid_mask,
    attach_cookie_mask,
    func_ip_mask,
    get_func_arg_first_byte_mask,
    get_func_arg_cnt_mask,
    get_func_ret_first_byte_mask,
    get_ns_current_pid_tgid_first_byte_mask,
    get_retval_mask,
    get_branch_snapshot_first_byte_mask,
    read_branch_records_first_byte_mask,
    get_stack_first_byte_mask,
    get_stackid_mask,
    skb_under_cgroup_mask,
    current_task_under_cgroup_mask,
    ringbuf_query_mask,
    perf_event_read_mask,
    perf_event_read_value_first_byte_mask,
    perf_prog_read_value_first_byte_mask,
    hash_recalc_mask,
    route_realm_mask,
    skb_load_bytes_first_byte_mask,
    skb_load_bytes_relative_first_byte_mask,
    skb_store_bytes_return_constant,
    skb_store_bytes_then_load_mask,
    xdp_load_bytes_first_byte_mask,
    xdp_store_bytes_return_constant,
    xdp_store_bytes_then_load_mask,
    skb_ancestor_cgroup_id_mask,
    skb_cgroup_classid_mask,
    skb_cgroup_id_mask,
    sk_ancestor_cgroup_id_mask,
    sk_cgroup_id_mask,
    current_ancestor_cgroup_id_mask,
    ktime_boot_mask,
    ktime_coarse_mask,
    map_lookup_only,
    map_lookup_presence_u32_key,
    map_update_delete_then_lookup,
    map_update_flag_then_lookup,
    map_update_then_lookup,
    map_update_then_lookup_percpu,
    map_update_then_stack_read,
    netns_cookie_mask,
    numa_node_id_mask,
    socket_cookie_mask,
    socket_uid_mask,
    xdp_get_buff_len_mask,
    packet_byte,
    probe_read_str_first_byte_mask,
    probe_read_stack_u32,
    prandom_mask,
    redirect_call,
    jiffies64_mask,
    return_constant,
    return_input_direct,
    return_input_via_stack,
    ktime_mask,
    ktime_tai_mask,
    smp_processor_id_mask,
    set_retval_call,
    tail_call,
    trace_printk,
)


def run_case(
    tool: Path,
    old_path: Path,
    new_path: Path,
    map_path: Path,
    desc_path: Path,
) -> tuple[int, dict[str, object], str]:
    completed = subprocess.run(
        [
            str(tool),
            "--old",
            str(old_path),
            "--new",
            str(new_path),
            "--map",
            str(map_path),
            "--desc",
            str(desc_path),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(
            f"tool did not emit JSON on stdout\nstdout={completed.stdout}\nstderr={completed.stderr}"
        ) from exc
    return completed.returncode, payload, completed.stderr


def run_version(tool: Path) -> dict[str, object]:
    completed = subprocess.run(
        [str(tool), "--version"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, (completed.stdout, completed.stderr)
    try:
        return json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(
            f"tool did not emit version JSON\nstdout={completed.stdout}\nstderr={completed.stderr}"
        ) from exc


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        raise SystemExit("usage: smt_equiv_smoke.py SMT_EQUIV")

    tool = Path(argv[1]).resolve()

    version = run_version(tool)
    assert version["backend"] == "smt", version
    assert version["wrapper"] == "smt_ebpf_equiv", version
    assert version["source"]["origin_commit"] == "f50ee1f", version
    assert version["z3"]["mode"] == "in-process-system-library", version
    assert version["z3"]["major"] >= 4, version
    assert version["z3server"] is False, version

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        ret0 = tmp_path / "ret0.ins"
        ret0_copy = tmp_path / "ret0-copy.ins"
        ret1 = tmp_path / "ret1.ins"
        ret2 = tmp_path / "ret2.ins"
        ret17 = tmp_path / "ret17.ins"
        direct = tmp_path / "direct.ins"
        stack = tmp_path / "stack.ins"
        maps = tmp_path / "empty.maps"
        desc = tmp_path / "constant.desc"
        skb_desc = tmp_path / "skb.desc"
        map_update_lookup = tmp_path / "map-update-lookup.ins"
        map_update_lookup_percpu = tmp_path / "map-update-lookup-percpu.ins"
        map_update_lookup_percpu_cpu1 = tmp_path / "map-update-lookup-percpu-cpu1.ins"
        map_update_stack = tmp_path / "map-update-stack.ins"
        map_update_any_flag = tmp_path / "map-update-any-flag.ins"
        map_update_any_first = tmp_path / "map-update-any-first.ins"
        map_update_noexist_missing = tmp_path / "map-update-noexist-missing.ins"
        map_update_noexist_existing = tmp_path / "map-update-noexist-existing.ins"
        map_update_exist_existing = tmp_path / "map-update-exist-existing.ins"
        map_update_bad_flag = tmp_path / "map-update-bad-flag.ins"
        map_delete_old = tmp_path / "map-delete-old.ins"
        map_delete_new = tmp_path / "map-delete-new.ins"
        map_lookup = tmp_path / "map-lookup.ins"
        map_meta = tmp_path / "map.maps"
        percpu_hash_map_meta = tmp_path / "percpu-hash-map.maps"
        lru_hash_map_meta = tmp_path / "lru-hash-map.maps"
        lru_percpu_hash_map_meta = tmp_path / "lru-percpu-hash-map.maps"
        array_lookup_hit = tmp_path / "array-lookup-hit.ins"
        array_lookup_oob = tmp_path / "array-lookup-oob.ins"
        array_map_meta = tmp_path / "array-map.maps"
        percpu_array_map_meta = tmp_path / "percpu-array-map.maps"
        stack_trace_map_meta = tmp_path / "stack-trace-map.maps"
        cgroup_array_map_meta = tmp_path / "cgroup-array-map.maps"
        unsupported_map_meta = tmp_path / "unsupported-map.maps"
        prandom_a = tmp_path / "prandom-a.ins"
        prandom_b = tmp_path / "prandom-b.ins"
        ktime_a = tmp_path / "ktime-a.ins"
        ktime_b = tmp_path / "ktime-b.ins"
        jiffies_a = tmp_path / "jiffies-a.ins"
        jiffies_b = tmp_path / "jiffies-b.ins"
        retval_a = tmp_path / "retval-a.ins"
        retval_b = tmp_path / "retval-b.ins"
        set_retval_unsupported = tmp_path / "set-retval-unsupported.ins"
        redirect_unsupported = tmp_path / "redirect-unsupported.ins"
        ktime_boot_a = tmp_path / "ktime-boot-a.ins"
        ktime_boot_b = tmp_path / "ktime-boot-b.ins"
        ktime_coarse_a = tmp_path / "ktime-coarse-a.ins"
        ktime_coarse_b = tmp_path / "ktime-coarse-b.ins"
        ktime_tai_a = tmp_path / "ktime-tai-a.ins"
        ktime_tai_b = tmp_path / "ktime-tai-b.ins"
        smp_a = tmp_path / "smp-a.ins"
        smp_b = tmp_path / "smp-b.ins"
        pid_tgid_a = tmp_path / "pid-tgid-a.ins"
        pid_tgid_b = tmp_path / "pid-tgid-b.ins"
        uid_gid_a = tmp_path / "uid-gid-a.ins"
        uid_gid_b = tmp_path / "uid-gid-b.ins"
        task_a = tmp_path / "task-a.ins"
        task_b = tmp_path / "task-b.ins"
        task_btf_a = tmp_path / "task-btf-a.ins"
        task_btf_b = tmp_path / "task-btf-b.ins"
        comm_a = tmp_path / "comm-a.ins"
        comm_b = tmp_path / "comm-b.ins"
        comm_small_a = tmp_path / "comm-small-a.ins"
        comm_small_b = tmp_path / "comm-small-b.ins"
        comm_bad_size = tmp_path / "comm-bad-size.ins"
        get_stack_a = tmp_path / "get-stack-a.ins"
        get_stack_b = tmp_path / "get-stack-b.ins"
        get_stack_bad_ctx = tmp_path / "get-stack-bad-ctx.ins"
        get_stack_bad_size = tmp_path / "get-stack-bad-size.ins"
        get_stack_bad_flags = tmp_path / "get-stack-bad-flags.ins"
        branch_snapshot_a = tmp_path / "branch-snapshot-a.ins"
        branch_snapshot_b = tmp_path / "branch-snapshot-b.ins"
        branch_snapshot_bad_size = tmp_path / "branch-snapshot-bad-size.ins"
        branch_snapshot_bad_flags = tmp_path / "branch-snapshot-bad-flags.ins"
        get_func_arg_a = tmp_path / "get-func-arg-a.ins"
        get_func_arg_b = tmp_path / "get-func-arg-b.ins"
        get_func_arg_bad_ctx = tmp_path / "get-func-arg-bad-ctx.ins"
        get_func_arg_bad_index = tmp_path / "get-func-arg-bad-index.ins"
        get_func_ret_a = tmp_path / "get-func-ret-a.ins"
        get_func_ret_b = tmp_path / "get-func-ret-b.ins"
        get_func_ret_bad_ctx = tmp_path / "get-func-ret-bad-ctx.ins"
        read_branch_records_a = tmp_path / "read-branch-records-a.ins"
        read_branch_records_b = tmp_path / "read-branch-records-b.ins"
        read_branch_records_bad_ctx = tmp_path / "read-branch-records-bad-ctx.ins"
        read_branch_records_bad_size = tmp_path / "read-branch-records-bad-size.ins"
        read_branch_records_bad_flags = tmp_path / "read-branch-records-bad-flags.ins"
        get_ns_pid_tgid_a = tmp_path / "get-ns-pid-tgid-a.ins"
        get_ns_pid_tgid_b = tmp_path / "get-ns-pid-tgid-b.ins"
        get_ns_pid_tgid_bad_dev = tmp_path / "get-ns-pid-tgid-bad-dev.ins"
        get_ns_pid_tgid_bad_ino = tmp_path / "get-ns-pid-tgid-bad-ino.ins"
        get_ns_pid_tgid_bad_size = tmp_path / "get-ns-pid-tgid-bad-size.ins"
        get_stackid_a = tmp_path / "get-stackid-a.ins"
        get_stackid_b = tmp_path / "get-stackid-b.ins"
        get_stackid_bad_ctx = tmp_path / "get-stackid-bad-ctx.ins"
        get_stackid_bad_flags = tmp_path / "get-stackid-bad-flags.ins"
        skb_under_cgroup_a = tmp_path / "skb-under-cgroup-a.ins"
        skb_under_cgroup_b = tmp_path / "skb-under-cgroup-b.ins"
        skb_under_cgroup_bad_ctx = tmp_path / "skb-under-cgroup-bad-ctx.ins"
        skb_under_cgroup_bad_index = tmp_path / "skb-under-cgroup-bad-index.ins"
        current_task_under_cgroup_a = tmp_path / "current-task-under-cgroup-a.ins"
        current_task_under_cgroup_b = tmp_path / "current-task-under-cgroup-b.ins"
        current_task_under_cgroup_bad_index = (
            tmp_path / "current-task-under-cgroup-bad-index.ins"
        )
        prog_array_map_meta = tmp_path / "prog-array-map.maps"
        tail_call_a = tmp_path / "tail-call-a.ins"
        tail_call_b = tmp_path / "tail-call-b.ins"
        tail_call_index1 = tmp_path / "tail-call-index1.ins"
        tail_call_bad_ctx = tmp_path / "tail-call-bad-ctx.ins"
        tail_call_bad_map = tmp_path / "tail-call-bad-map.ins"
        tail_call_bad_index = tmp_path / "tail-call-bad-index.ins"
        prog_array_lookup_unsupported = tmp_path / "prog-array-lookup-unsupported.ins"
        ringbuf_map_meta = tmp_path / "ringbuf-map.maps"
        ringbuf_query_a = tmp_path / "ringbuf-query-a.ins"
        ringbuf_query_b = tmp_path / "ringbuf-query-b.ins"
        ringbuf_query_bad_map = tmp_path / "ringbuf-query-bad-map.ins"
        ringbuf_query_bad_flags = tmp_path / "ringbuf-query-bad-flags.ins"
        ringbuf_lookup_unsupported = tmp_path / "ringbuf-lookup-unsupported.ins"
        perf_event_map_meta = tmp_path / "perf-event-map.maps"
        perf_event_read_a = tmp_path / "perf-event-read-a.ins"
        perf_event_read_b = tmp_path / "perf-event-read-b.ins"
        perf_event_read_current_cpu_a = tmp_path / "perf-event-read-current-cpu-a.ins"
        perf_event_read_current_cpu_b = tmp_path / "perf-event-read-current-cpu-b.ins"
        perf_event_read_bad_map = tmp_path / "perf-event-read-bad-map.ins"
        perf_event_read_bad_flags = tmp_path / "perf-event-read-bad-flags.ins"
        perf_event_read_value_a = tmp_path / "perf-event-read-value-a.ins"
        perf_event_read_value_b = tmp_path / "perf-event-read-value-b.ins"
        perf_event_read_value_current_cpu_a = (
            tmp_path / "perf-event-read-value-current-cpu-a.ins"
        )
        perf_event_read_value_current_cpu_b = (
            tmp_path / "perf-event-read-value-current-cpu-b.ins"
        )
        perf_event_read_value_bad_map = tmp_path / "perf-event-read-value-bad-map.ins"
        perf_event_read_value_bad_flags = (
            tmp_path / "perf-event-read-value-bad-flags.ins"
        )
        perf_event_read_value_bad_size = (
            tmp_path / "perf-event-read-value-bad-size.ins"
        )
        perf_prog_read_value_a = tmp_path / "perf-prog-read-value-a.ins"
        perf_prog_read_value_b = tmp_path / "perf-prog-read-value-b.ins"
        perf_prog_read_value_bad_ctx = tmp_path / "perf-prog-read-value-bad-ctx.ins"
        perf_prog_read_value_bad_size = (
            tmp_path / "perf-prog-read-value-bad-size.ins"
        )
        perf_event_lookup_unsupported = tmp_path / "perf-event-lookup-unsupported.ins"
        csum_diff_a = tmp_path / "csum-diff-a.ins"
        csum_diff_b = tmp_path / "csum-diff-b.ins"
        csum_diff_words_a = tmp_path / "csum-diff-words-a.ins"
        csum_diff_words_b = tmp_path / "csum-diff-words-b.ins"
        csum_diff_seed = tmp_path / "csum-diff-seed.ins"
        csum_diff_bad_size = tmp_path / "csum-diff-bad-size.ins"
        copy_from_user_copy = tmp_path / "copy-from-user-copy.ins"
        copy_from_user_bad_size = tmp_path / "copy-from-user-bad-size.ins"
        probe_read_variants = [
            (
                tmp_path / "probe-read-legacy-copy.ins",
                tmp_path / "probe-read-legacy-bad-size.ins",
                BPF_FUNC_PROBE_READ,
            ),
            (
                tmp_path / "probe-read-user-copy.ins",
                tmp_path / "probe-read-user-bad-size.ins",
                BPF_FUNC_PROBE_READ_USER,
            ),
            (
                tmp_path / "probe-read-kernel-copy.ins",
                tmp_path / "probe-read-kernel-bad-size.ins",
                BPF_FUNC_PROBE_READ_KERNEL,
            ),
        ]
        probe_read_str_variants = [
            (
                tmp_path / "probe-read-str-legacy-copy.ins",
                tmp_path / "probe-read-str-legacy-bad-size.ins",
                BPF_FUNC_PROBE_READ_STR,
            ),
            (
                tmp_path / "probe-read-str-user-copy.ins",
                tmp_path / "probe-read-str-user-bad-size.ins",
                BPF_FUNC_PROBE_READ_USER_STR,
            ),
            (
                tmp_path / "probe-read-str-kernel-copy.ins",
                tmp_path / "probe-read-str-kernel-bad-size.ins",
                BPF_FUNC_PROBE_READ_KERNEL_STR,
            ),
        ]
        numa_a = tmp_path / "numa-a.ins"
        numa_b = tmp_path / "numa-b.ins"
        cgroup_a = tmp_path / "cgroup-a.ins"
        cgroup_b = tmp_path / "cgroup-b.ins"
        cgroup_classid_a = tmp_path / "cgroup-classid-a.ins"
        cgroup_classid_b = tmp_path / "cgroup-classid-b.ins"
        cgroup_classid_bad_ctx = tmp_path / "cgroup-classid-bad-ctx.ins"
        route_realm_a = tmp_path / "route-realm-a.ins"
        route_realm_b = tmp_path / "route-realm-b.ins"
        route_realm_bad_ctx = tmp_path / "route-realm-bad-ctx.ins"
        hash_recalc_a = tmp_path / "hash-recalc-a.ins"
        hash_recalc_b = tmp_path / "hash-recalc-b.ins"
        hash_recalc_bad_ctx = tmp_path / "hash-recalc-bad-ctx.ins"
        skb_cgroup_id_a = tmp_path / "skb-cgroup-id-a.ins"
        skb_cgroup_id_b = tmp_path / "skb-cgroup-id-b.ins"
        skb_cgroup_id_bad_ctx = tmp_path / "skb-cgroup-id-bad-ctx.ins"
        skb_ancestor_cgroup_id_a = tmp_path / "skb-ancestor-cgroup-id-a.ins"
        skb_ancestor_cgroup_id_b = tmp_path / "skb-ancestor-cgroup-id-b.ins"
        skb_ancestor_cgroup_id_bad_ctx = (
            tmp_path / "skb-ancestor-cgroup-id-bad-ctx.ins"
        )
        skb_ancestor_cgroup_id_level1 = (
            tmp_path / "skb-ancestor-cgroup-id-level1.ins"
        )
        skb_cgroup_classid_a = tmp_path / "skb-cgroup-classid-a.ins"
        skb_cgroup_classid_b = tmp_path / "skb-cgroup-classid-b.ins"
        skb_cgroup_classid_bad_ctx = tmp_path / "skb-cgroup-classid-bad-ctx.ins"
        sk_cgroup_id_a = tmp_path / "sk-cgroup-id-a.ins"
        sk_cgroup_id_b = tmp_path / "sk-cgroup-id-b.ins"
        sk_cgroup_id_bad_ctx = tmp_path / "sk-cgroup-id-bad-ctx.ins"
        sk_ancestor_cgroup_id_a = tmp_path / "sk-ancestor-cgroup-id-a.ins"
        sk_ancestor_cgroup_id_b = tmp_path / "sk-ancestor-cgroup-id-b.ins"
        sk_ancestor_cgroup_id_bad_ctx = tmp_path / "sk-ancestor-cgroup-id-bad-ctx.ins"
        sk_ancestor_cgroup_id_level1 = tmp_path / "sk-ancestor-cgroup-id-level1.ins"
        netns_a = tmp_path / "netns-a.ins"
        netns_b = tmp_path / "netns-b.ins"
        netns_bad_ctx = tmp_path / "netns-bad-ctx.ins"
        socket_cookie_a = tmp_path / "socket-cookie-a.ins"
        socket_cookie_b = tmp_path / "socket-cookie-b.ins"
        socket_uid_a = tmp_path / "socket-uid-a.ins"
        socket_uid_b = tmp_path / "socket-uid-b.ins"
        socket_uid_bad_ctx = tmp_path / "socket-uid-bad-ctx.ins"
        xdp_buff_len_a = tmp_path / "xdp-buff-len-a.ins"
        xdp_buff_len_b = tmp_path / "xdp-buff-len-b.ins"
        xdp_buff_len_bad_ctx = tmp_path / "xdp-buff-len-bad-ctx.ins"
        func_ip_a = tmp_path / "func-ip-a.ins"
        func_ip_b = tmp_path / "func-ip-b.ins"
        func_arg_cnt_a = tmp_path / "func-arg-cnt-a.ins"
        func_arg_cnt_b = tmp_path / "func-arg-cnt-b.ins"
        func_arg_cnt_bad_ctx = tmp_path / "func-arg-cnt-bad-ctx.ins"
        attach_cookie_a = tmp_path / "attach-cookie-a.ins"
        attach_cookie_b = tmp_path / "attach-cookie-b.ins"
        attach_cookie_bad_ctx = tmp_path / "attach-cookie-bad-ctx.ins"
        ancestor_cgroup_a = tmp_path / "ancestor-cgroup-a.ins"
        ancestor_cgroup_b = tmp_path / "ancestor-cgroup-b.ins"
        ancestor_cgroup_level1 = tmp_path / "ancestor-cgroup-level1.ins"
        unsupported_helper = tmp_path / "unsupported-helper.ins"
        pkt0 = tmp_path / "pkt0.ins"
        pkt0_copy = tmp_path / "pkt0-copy.ins"
        pkt1 = tmp_path / "pkt1.ins"
        pkt_desc = tmp_path / "packet.desc"
        skb_load_bytes_a = tmp_path / "skb-load-bytes-a.ins"
        skb_load_bytes_b = tmp_path / "skb-load-bytes-b.ins"
        skb_load_bytes_bad_ctx = tmp_path / "skb-load-bytes-bad-ctx.ins"
        skb_load_bytes_bad_size = tmp_path / "skb-load-bytes-bad-size.ins"
        skb_load_bytes_bad_offset = tmp_path / "skb-load-bytes-bad-offset.ins"
        skb_load_bytes_relative_a = tmp_path / "skb-load-bytes-relative-a.ins"
        skb_load_bytes_relative_b = tmp_path / "skb-load-bytes-relative-b.ins"
        skb_load_bytes_relative_bad_start = (
            tmp_path / "skb-load-bytes-relative-bad-start.ins"
        )
        skb_store_bytes_a = tmp_path / "skb-store-bytes-a.ins"
        skb_store_bytes_b = tmp_path / "skb-store-bytes-b.ins"
        skb_store_bytes_diff = tmp_path / "skb-store-bytes-diff.ins"
        skb_store_bytes_side_effect_a = tmp_path / "skb-store-bytes-side-effect-a.ins"
        skb_store_bytes_side_effect_diff = (
            tmp_path / "skb-store-bytes-side-effect-diff.ins"
        )
        skb_store_bytes_bad_ctx = tmp_path / "skb-store-bytes-bad-ctx.ins"
        skb_store_bytes_bad_size = tmp_path / "skb-store-bytes-bad-size.ins"
        skb_store_bytes_bad_offset = tmp_path / "skb-store-bytes-bad-offset.ins"
        skb_store_bytes_bad_flags = tmp_path / "skb-store-bytes-bad-flags.ins"
        xdp_load_bytes_a = tmp_path / "xdp-load-bytes-a.ins"
        xdp_load_bytes_b = tmp_path / "xdp-load-bytes-b.ins"
        xdp_load_bytes_bad_ctx = tmp_path / "xdp-load-bytes-bad-ctx.ins"
        xdp_load_bytes_bad_size = tmp_path / "xdp-load-bytes-bad-size.ins"
        xdp_load_bytes_bad_offset = tmp_path / "xdp-load-bytes-bad-offset.ins"
        xdp_store_bytes_a = tmp_path / "xdp-store-bytes-a.ins"
        xdp_store_bytes_b = tmp_path / "xdp-store-bytes-b.ins"
        xdp_store_bytes_diff = tmp_path / "xdp-store-bytes-diff.ins"
        xdp_store_bytes_side_effect_a = tmp_path / "xdp-store-bytes-side-effect-a.ins"
        xdp_store_bytes_side_effect_diff = (
            tmp_path / "xdp-store-bytes-side-effect-diff.ins"
        )
        xdp_store_bytes_bad_ctx = tmp_path / "xdp-store-bytes-bad-ctx.ins"
        xdp_store_bytes_bad_size = tmp_path / "xdp-store-bytes-bad-size.ins"
        xdp_store_bytes_bad_offset = tmp_path / "xdp-store-bytes-bad-offset.ins"

        ret0.write_bytes(return_constant(0))
        ret0_copy.write_bytes(return_constant(0))
        ret1.write_bytes(return_constant(1))
        ret2.write_bytes(return_constant(2))
        ret17.write_bytes(return_constant(0x11))
        direct.write_bytes(return_input_direct())
        stack.write_bytes(return_input_via_stack())
        maps.write_text("")
        desc.write_text("{ pgm_input_type = 0, }\n{ max_pkt_sz = 0, }\n")
        map_update_lookup.write_bytes(map_update_then_lookup())
        map_update_lookup_percpu.write_bytes(map_update_then_lookup_percpu())
        map_update_lookup_percpu_cpu1.write_bytes(map_update_then_lookup_percpu(cpu=1))
        map_update_stack.write_bytes(map_update_then_stack_read())
        map_update_any_flag.write_bytes(map_update_flag_then_lookup(BPF_ANY))
        map_update_any_first.write_bytes(
            map_update_flag_then_lookup(BPF_ANY, second_value=0x11)
        )
        map_update_noexist_missing.write_bytes(map_update_flag_then_lookup(BPF_NOEXIST))
        map_update_noexist_existing.write_bytes(
            map_update_flag_then_lookup(BPF_NOEXIST, preinsert=True)
        )
        map_update_exist_existing.write_bytes(
            map_update_flag_then_lookup(BPF_EXIST, preinsert=True)
        )
        map_update_bad_flag.write_bytes(map_update_flag_then_lookup(3))
        map_delete_old.write_bytes(map_update_delete_then_lookup(0x11))
        map_delete_new.write_bytes(map_update_delete_then_lookup(0x11))
        map_lookup.write_bytes(map_lookup_only())
        array_lookup_hit.write_bytes(map_lookup_presence_u32_key(3))
        array_lookup_oob.write_bytes(map_lookup_presence_u32_key(4))
        map_meta.write_text(
            f"map0 {{ type = {BPF_MAP_TYPE_HASH}, key_size = 1, value_size = 1, "
            "max_entries = 32, fd = 0 }\n"
        )
        percpu_hash_map_meta.write_text(
            f"map0 {{ type = {BPF_MAP_TYPE_PERCPU_HASH}, key_size = 1, "
            "value_size = 1, max_entries = 32, fd = 0 }\n"
        )
        lru_hash_map_meta.write_text(
            f"map0 {{ type = {BPF_MAP_TYPE_LRU_HASH}, key_size = 1, value_size = 1, "
            "max_entries = 32, fd = 0 }\n"
        )
        lru_percpu_hash_map_meta.write_text(
            f"map0 {{ type = {BPF_MAP_TYPE_LRU_PERCPU_HASH}, key_size = 1, "
            "value_size = 1, max_entries = 32, fd = 0 }\n"
        )
        array_map_meta.write_text(
            f"map0 {{ type = {BPF_MAP_TYPE_ARRAY}, key_size = 4, value_size = 1, "
            "max_entries = 4, fd = 0 }\n"
        )
        percpu_array_map_meta.write_text(
            f"map0 {{ type = {BPF_MAP_TYPE_PERCPU_ARRAY}, key_size = 4, "
            "value_size = 1, max_entries = 4, fd = 0 }\n"
        )
        stack_trace_map_meta.write_text(
            f"map0 {{ type = {BPF_MAP_TYPE_STACK_TRACE}, key_size = 4, "
            "value_size = 8, max_entries = 16, fd = 0 }\n"
        )
        cgroup_array_map_meta.write_text(
            f"map0 {{ type = {BPF_MAP_TYPE_CGROUP_ARRAY}, key_size = 4, "
            "value_size = 4, max_entries = 1, fd = 0 }\n"
        )
        prog_array_map_meta.write_text(
            f"map0 {{ type = {BPF_MAP_TYPE_PROG_ARRAY}, key_size = 4, "
            "value_size = 4, max_entries = 2, fd = 0 }\n"
        )
        ringbuf_map_meta.write_text(
            f"map0 {{ type = {BPF_MAP_TYPE_RINGBUF}, key_size = 0, "
            "value_size = 0, max_entries = 4096, fd = 0 }\n"
        )
        perf_event_map_meta.write_text(
            f"map0 {{ type = {BPF_MAP_TYPE_PERF_EVENT_ARRAY}, key_size = 4, "
            "value_size = 4, max_entries = 4, fd = 0 }\n"
        )
        unsupported_map_meta.write_text(
            f"map0 {{ type = {BPF_MAP_TYPE_QUEUE}, key_size = 1, value_size = 1, "
            "max_entries = 32, fd = 0 }\n"
        )
        pkt0.write_bytes(packet_byte(0))
        pkt0_copy.write_bytes(packet_byte(0))
        pkt1.write_bytes(packet_byte(1))
        skb_load_bytes_a.write_bytes(skb_load_bytes_first_byte_mask(7))
        skb_load_bytes_b.write_bytes(skb_load_bytes_first_byte_mask(7))
        skb_load_bytes_bad_ctx.write_bytes(
            skb_load_bytes_first_byte_mask(7, original_ctx=False)
        )
        skb_load_bytes_bad_size.write_bytes(skb_load_bytes_first_byte_mask(7, size=32))
        skb_load_bytes_bad_offset.write_bytes(
            skb_load_bytes_first_byte_mask(7, offset=16, size=1)
        )
        skb_load_bytes_relative_a.write_bytes(
            skb_load_bytes_relative_first_byte_mask(7)
        )
        skb_load_bytes_relative_b.write_bytes(
            skb_load_bytes_relative_first_byte_mask(7)
        )
        skb_load_bytes_relative_bad_start.write_bytes(
            skb_load_bytes_relative_first_byte_mask(
                7, start_header=BPF_HDR_START_NET
            )
        )
        skb_store_bytes_a.write_bytes(skb_store_bytes_then_load_mask(7, store_value=0x11))
        skb_store_bytes_b.write_bytes(skb_store_bytes_then_load_mask(7, store_value=0x11))
        skb_store_bytes_diff.write_bytes(
            skb_store_bytes_then_load_mask(7, store_value=0x12)
        )
        skb_store_bytes_side_effect_a.write_bytes(
            skb_store_bytes_return_constant(store_value=0x11)
        )
        skb_store_bytes_side_effect_diff.write_bytes(
            skb_store_bytes_return_constant(store_value=0x12)
        )
        skb_store_bytes_bad_ctx.write_bytes(
            skb_store_bytes_then_load_mask(7, original_ctx=False)
        )
        skb_store_bytes_bad_size.write_bytes(
            skb_store_bytes_then_load_mask(7, size=32)
        )
        skb_store_bytes_bad_offset.write_bytes(
            skb_store_bytes_then_load_mask(7, offset=16, size=1)
        )
        skb_store_bytes_bad_flags.write_bytes(
            skb_store_bytes_then_load_mask(7, flags=1)
        )
        xdp_load_bytes_a.write_bytes(xdp_load_bytes_first_byte_mask(7))
        xdp_load_bytes_b.write_bytes(xdp_load_bytes_first_byte_mask(7))
        xdp_load_bytes_bad_ctx.write_bytes(
            xdp_load_bytes_first_byte_mask(7, original_ctx=False)
        )
        xdp_load_bytes_bad_size.write_bytes(xdp_load_bytes_first_byte_mask(7, size=32))
        xdp_load_bytes_bad_offset.write_bytes(
            xdp_load_bytes_first_byte_mask(7, offset=16, size=1)
        )
        xdp_store_bytes_a.write_bytes(xdp_store_bytes_then_load_mask(7, store_value=0x11))
        xdp_store_bytes_b.write_bytes(xdp_store_bytes_then_load_mask(7, store_value=0x11))
        xdp_store_bytes_diff.write_bytes(
            xdp_store_bytes_then_load_mask(7, store_value=0x12)
        )
        xdp_store_bytes_side_effect_a.write_bytes(
            xdp_store_bytes_return_constant(store_value=0x11)
        )
        xdp_store_bytes_side_effect_diff.write_bytes(
            xdp_store_bytes_return_constant(store_value=0x12)
        )
        xdp_store_bytes_bad_ctx.write_bytes(
            xdp_store_bytes_then_load_mask(7, original_ctx=False)
        )
        xdp_store_bytes_bad_size.write_bytes(
            xdp_store_bytes_then_load_mask(7, size=32)
        )
        xdp_store_bytes_bad_offset.write_bytes(
            xdp_store_bytes_then_load_mask(7, offset=16, size=1)
        )
        prandom_a.write_bytes(prandom_mask(7))
        prandom_b.write_bytes(prandom_mask(7))
        ktime_a.write_bytes(ktime_mask(7))
        ktime_b.write_bytes(ktime_mask(7))
        jiffies_a.write_bytes(jiffies64_mask(3))
        jiffies_b.write_bytes(jiffies64_mask(3))
        retval_a.write_bytes(get_retval_mask(7))
        retval_b.write_bytes(get_retval_mask(7))
        set_retval_unsupported.write_bytes(set_retval_call(1))
        redirect_unsupported.write_bytes(redirect_call())
        ktime_boot_a.write_bytes(ktime_boot_mask(7))
        ktime_boot_b.write_bytes(ktime_boot_mask(7))
        ktime_coarse_a.write_bytes(ktime_coarse_mask(7))
        ktime_coarse_b.write_bytes(ktime_coarse_mask(7))
        ktime_tai_a.write_bytes(ktime_tai_mask(7))
        ktime_tai_b.write_bytes(ktime_tai_mask(7))
        smp_a.write_bytes(smp_processor_id_mask(15))
        smp_b.write_bytes(smp_processor_id_mask(15))
        pid_tgid_a.write_bytes(current_pid_tgid_mask(255))
        pid_tgid_b.write_bytes(current_pid_tgid_mask(255))
        uid_gid_a.write_bytes(current_uid_gid_mask(255))
        uid_gid_b.write_bytes(current_uid_gid_mask(255))
        task_a.write_bytes(current_task_mask(255))
        task_b.write_bytes(current_task_mask(255))
        task_btf_a.write_bytes(current_task_btf_mask(255))
        task_btf_b.write_bytes(current_task_btf_mask(255))
        comm_a.write_bytes(current_comm_first_byte_mask(7))
        comm_b.write_bytes(current_comm_first_byte_mask(7))
        comm_small_a.write_bytes(current_comm_first_byte_mask(7, size=8))
        comm_small_b.write_bytes(current_comm_first_byte_mask(7, size=8))
        comm_bad_size.write_bytes(current_comm_first_byte_mask(7, size=0))
        get_stack_a.write_bytes(get_stack_first_byte_mask(7))
        get_stack_b.write_bytes(get_stack_first_byte_mask(7))
        get_stack_bad_ctx.write_bytes(
            get_stack_first_byte_mask(7, original_ctx=False)
        )
        get_stack_bad_size.write_bytes(get_stack_first_byte_mask(7, size=32))
        get_stack_bad_flags.write_bytes(get_stack_first_byte_mask(7, flags=1))
        branch_snapshot_a.write_bytes(get_branch_snapshot_first_byte_mask(7))
        branch_snapshot_b.write_bytes(get_branch_snapshot_first_byte_mask(7))
        branch_snapshot_bad_size.write_bytes(
            get_branch_snapshot_first_byte_mask(7, size=32)
        )
        branch_snapshot_bad_flags.write_bytes(
            get_branch_snapshot_first_byte_mask(7, flags=1)
        )
        get_func_arg_a.write_bytes(get_func_arg_first_byte_mask(7))
        get_func_arg_b.write_bytes(get_func_arg_first_byte_mask(15 - 8))
        get_func_arg_bad_ctx.write_bytes(
            get_func_arg_first_byte_mask(7, original_ctx=False)
        )
        get_func_arg_bad_index.write_bytes(
            get_func_arg_first_byte_mask(7, arg_index=1)
        )
        get_func_ret_a.write_bytes(get_func_ret_first_byte_mask(7))
        get_func_ret_b.write_bytes(get_func_ret_first_byte_mask(7))
        get_func_ret_bad_ctx.write_bytes(
            get_func_ret_first_byte_mask(7, original_ctx=False)
        )
        read_branch_records_a.write_bytes(read_branch_records_first_byte_mask(7))
        read_branch_records_b.write_bytes(read_branch_records_first_byte_mask(7))
        read_branch_records_bad_ctx.write_bytes(
            read_branch_records_first_byte_mask(7, original_ctx=False)
        )
        read_branch_records_bad_size.write_bytes(
            read_branch_records_first_byte_mask(7, size=16)
        )
        read_branch_records_bad_flags.write_bytes(
            read_branch_records_first_byte_mask(7, flags=1)
        )
        get_ns_pid_tgid_a.write_bytes(get_ns_current_pid_tgid_first_byte_mask(7))
        get_ns_pid_tgid_b.write_bytes(
            get_ns_current_pid_tgid_first_byte_mask(15 - 8)
        )
        get_ns_pid_tgid_bad_dev.write_bytes(
            get_ns_current_pid_tgid_first_byte_mask(7, dev=1)
        )
        get_ns_pid_tgid_bad_ino.write_bytes(
            get_ns_current_pid_tgid_first_byte_mask(7, ino=1)
        )
        get_ns_pid_tgid_bad_size.write_bytes(
            get_ns_current_pid_tgid_first_byte_mask(7, size=4)
        )
        get_stackid_a.write_bytes(get_stackid_mask(7))
        get_stackid_b.write_bytes(get_stackid_mask(7))
        get_stackid_bad_ctx.write_bytes(get_stackid_mask(7, original_ctx=False))
        get_stackid_bad_flags.write_bytes(get_stackid_mask(7, flags=1))
        skb_under_cgroup_a.write_bytes(skb_under_cgroup_mask(7))
        skb_under_cgroup_b.write_bytes(skb_under_cgroup_mask(15 - 8))
        skb_under_cgroup_bad_ctx.write_bytes(
            skb_under_cgroup_mask(7, original_ctx=False)
        )
        skb_under_cgroup_bad_index.write_bytes(skb_under_cgroup_mask(7, index=1))
        current_task_under_cgroup_a.write_bytes(current_task_under_cgroup_mask(7))
        current_task_under_cgroup_b.write_bytes(
            current_task_under_cgroup_mask(15 - 8)
        )
        current_task_under_cgroup_bad_index.write_bytes(
            current_task_under_cgroup_mask(7, index=1)
        )
        tail_call_a.write_bytes(tail_call(0))
        tail_call_b.write_bytes(tail_call(0))
        tail_call_index1.write_bytes(tail_call(1))
        tail_call_bad_ctx.write_bytes(tail_call(0, original_ctx=False))
        tail_call_bad_map.write_bytes(tail_call(0))
        tail_call_bad_index.write_bytes(tail_call(2))
        prog_array_lookup_unsupported.write_bytes(map_lookup_only())
        ringbuf_query_a.write_bytes(ringbuf_query_mask(7))
        ringbuf_query_b.write_bytes(ringbuf_query_mask(15 - 8))
        ringbuf_query_bad_map.write_bytes(ringbuf_query_mask(7))
        ringbuf_query_bad_flags.write_bytes(ringbuf_query_mask(7, flags=4))
        ringbuf_lookup_unsupported.write_bytes(map_lookup_only())
        perf_event_read_a.write_bytes(perf_event_read_mask(7))
        perf_event_read_b.write_bytes(perf_event_read_mask(15 - 8))
        perf_event_read_current_cpu_a.write_bytes(
            perf_event_read_mask(7, flags=BPF_F_CURRENT_CPU)
        )
        perf_event_read_current_cpu_b.write_bytes(
            perf_event_read_mask(15 - 8, flags=BPF_F_CURRENT_CPU)
        )
        perf_event_read_bad_map.write_bytes(perf_event_read_mask(7))
        perf_event_read_bad_flags.write_bytes(perf_event_read_mask(7, flags=4))
        perf_event_read_value_a.write_bytes(
            perf_event_read_value_first_byte_mask(7)
        )
        perf_event_read_value_b.write_bytes(
            perf_event_read_value_first_byte_mask(15 - 8)
        )
        perf_event_read_value_current_cpu_a.write_bytes(
            perf_event_read_value_first_byte_mask(7, flags=BPF_F_CURRENT_CPU)
        )
        perf_event_read_value_current_cpu_b.write_bytes(
            perf_event_read_value_first_byte_mask(15 - 8, flags=BPF_F_CURRENT_CPU)
        )
        perf_event_read_value_bad_map.write_bytes(
            perf_event_read_value_first_byte_mask(7)
        )
        perf_event_read_value_bad_flags.write_bytes(
            perf_event_read_value_first_byte_mask(7, flags=4)
        )
        perf_event_read_value_bad_size.write_bytes(
            perf_event_read_value_first_byte_mask(7, size=16)
        )
        perf_prog_read_value_a.write_bytes(perf_prog_read_value_first_byte_mask(7))
        perf_prog_read_value_b.write_bytes(
            perf_prog_read_value_first_byte_mask(15 - 8)
        )
        perf_prog_read_value_bad_ctx.write_bytes(
            perf_prog_read_value_first_byte_mask(7, original_ctx=False)
        )
        perf_prog_read_value_bad_size.write_bytes(
            perf_prog_read_value_first_byte_mask(7, size=16)
        )
        perf_event_lookup_unsupported.write_bytes(map_lookup_only())
        csum_diff_a.write_bytes(csum_diff_seed_mask(255))
        csum_diff_b.write_bytes(csum_diff_seed_mask(255))
        csum_diff_words_a.write_bytes(
            csum_diff_seed_mask(
                255,
                seed=0,
                from_size=4,
                to_size=4,
                from_value=0x00010002,
                to_value=0x00010005,
            )
        )
        csum_diff_words_b.write_bytes(
            csum_diff_seed_mask(
                255,
                seed=0,
                from_size=4,
                to_size=4,
                from_value=0x00010002,
                to_value=0x00010005,
            )
        )
        csum_diff_seed.write_bytes(return_constant(0x78))
        csum_diff_bad_size.write_bytes(csum_diff_seed_mask(255, from_size=8))
        for copy_path, bad_size_path, helper_id in probe_read_variants:
            copy_path.write_bytes(probe_read_stack_u32(0x11, helper_id=helper_id))
            bad_size_path.write_bytes(
                probe_read_stack_u32(0x11, helper_id=helper_id, size=32)
            )
        copy_from_user_copy.write_bytes(
            probe_read_stack_u32(0x11, helper_id=BPF_FUNC_COPY_FROM_USER)
        )
        copy_from_user_bad_size.write_bytes(
            probe_read_stack_u32(
                0x11, helper_id=BPF_FUNC_COPY_FROM_USER, size=32
            )
        )
        for copy_path, bad_size_path, helper_id in probe_read_str_variants:
            copy_path.write_bytes(
                probe_read_str_first_byte_mask(7, helper_id=helper_id)
            )
            bad_size_path.write_bytes(
                probe_read_str_first_byte_mask(7, helper_id=helper_id, size=32)
            )
        numa_a.write_bytes(numa_node_id_mask(15))
        numa_b.write_bytes(numa_node_id_mask(15))
        cgroup_a.write_bytes(current_cgroup_id_mask(255))
        cgroup_b.write_bytes(current_cgroup_id_mask(255))
        cgroup_classid_a.write_bytes(cgroup_classid_mask(255))
        cgroup_classid_b.write_bytes(cgroup_classid_mask(255))
        cgroup_classid_bad_ctx.write_bytes(cgroup_classid_mask(255, original_ctx=False))
        route_realm_a.write_bytes(route_realm_mask(255))
        route_realm_b.write_bytes(route_realm_mask(255))
        route_realm_bad_ctx.write_bytes(route_realm_mask(255, original_ctx=False))
        hash_recalc_a.write_bytes(hash_recalc_mask(255))
        hash_recalc_b.write_bytes(hash_recalc_mask(255))
        hash_recalc_bad_ctx.write_bytes(hash_recalc_mask(255, original_ctx=False))
        skb_cgroup_id_a.write_bytes(skb_cgroup_id_mask(255))
        skb_cgroup_id_b.write_bytes(skb_cgroup_id_mask(255))
        skb_cgroup_id_bad_ctx.write_bytes(skb_cgroup_id_mask(255, original_ctx=False))
        skb_ancestor_cgroup_id_a.write_bytes(skb_ancestor_cgroup_id_mask(255))
        skb_ancestor_cgroup_id_b.write_bytes(skb_ancestor_cgroup_id_mask(255))
        skb_ancestor_cgroup_id_bad_ctx.write_bytes(
            skb_ancestor_cgroup_id_mask(255, original_ctx=False)
        )
        skb_ancestor_cgroup_id_level1.write_bytes(
            skb_ancestor_cgroup_id_mask(255, level=1)
        )
        skb_cgroup_classid_a.write_bytes(skb_cgroup_classid_mask(255))
        skb_cgroup_classid_b.write_bytes(skb_cgroup_classid_mask(255))
        skb_cgroup_classid_bad_ctx.write_bytes(
            skb_cgroup_classid_mask(255, original_ctx=False)
        )
        sk_cgroup_id_a.write_bytes(sk_cgroup_id_mask(255))
        sk_cgroup_id_b.write_bytes(sk_cgroup_id_mask(255))
        sk_cgroup_id_bad_ctx.write_bytes(
            sk_cgroup_id_mask(255, original_ctx=False)
        )
        sk_ancestor_cgroup_id_a.write_bytes(sk_ancestor_cgroup_id_mask(255))
        sk_ancestor_cgroup_id_b.write_bytes(sk_ancestor_cgroup_id_mask(255))
        sk_ancestor_cgroup_id_bad_ctx.write_bytes(
            sk_ancestor_cgroup_id_mask(255, original_ctx=False)
        )
        sk_ancestor_cgroup_id_level1.write_bytes(
            sk_ancestor_cgroup_id_mask(255, level=1)
        )
        netns_a.write_bytes(netns_cookie_mask(255))
        netns_b.write_bytes(netns_cookie_mask(255))
        netns_bad_ctx.write_bytes(netns_cookie_mask(255, original_ctx=False))
        socket_cookie_a.write_bytes(socket_cookie_mask(255))
        socket_cookie_b.write_bytes(socket_cookie_mask(255))
        socket_uid_a.write_bytes(socket_uid_mask(255))
        socket_uid_b.write_bytes(socket_uid_mask(255))
        socket_uid_bad_ctx.write_bytes(socket_uid_mask(255, original_ctx=False))
        xdp_buff_len_a.write_bytes(xdp_get_buff_len_mask(255))
        xdp_buff_len_b.write_bytes(xdp_get_buff_len_mask(255))
        xdp_buff_len_bad_ctx.write_bytes(
            xdp_get_buff_len_mask(255, original_ctx=False)
        )
        func_ip_a.write_bytes(func_ip_mask(255))
        func_ip_b.write_bytes(func_ip_mask(255))
        func_arg_cnt_a.write_bytes(get_func_arg_cnt_mask(255))
        func_arg_cnt_b.write_bytes(get_func_arg_cnt_mask(255))
        func_arg_cnt_bad_ctx.write_bytes(
            get_func_arg_cnt_mask(255, original_ctx=False)
        )
        attach_cookie_a.write_bytes(attach_cookie_mask(255))
        attach_cookie_b.write_bytes(attach_cookie_mask(255))
        attach_cookie_bad_ctx.write_bytes(attach_cookie_mask(255, original_ctx=False))
        ancestor_cgroup_a.write_bytes(current_ancestor_cgroup_id_mask(255))
        ancestor_cgroup_b.write_bytes(current_ancestor_cgroup_id_mask(255))
        ancestor_cgroup_level1.write_bytes(
            current_ancestor_cgroup_id_mask(255, level=1)
        )
        unsupported_helper.write_bytes(trace_printk())
        pkt_desc.write_text("{ pgm_input_type = 1, }\n{ max_pkt_sz = 16, }\n")
        skb_desc.write_text("{ pgm_input_type = 3, }\n{ max_pkt_sz = 16, }\n")

        code, payload, stderr = run_case(tool, ret0, ret0_copy, maps, desc)
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(tool, direct, stack, maps, desc)
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(tool, ret0, ret1, maps, desc)
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        code, payload, stderr = run_case(
            tool, ret0, ret0_copy, unsupported_map_meta, desc
        )
        assert code == 2, (code, payload, stderr)
        assert payload["result"] == "UNKNOWN", payload
        assert "unsupported map type" in payload["reason"], payload

        code, payload, stderr = run_case(
            tool, map_update_lookup, map_update_stack, map_meta, desc
        )
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(
            tool, map_update_lookup, map_lookup, map_meta, desc
        )
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        code, payload, stderr = run_case(
            tool, map_delete_old, map_delete_new, map_meta, desc
        )
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(
            tool, map_update_lookup, map_update_stack, lru_hash_map_meta, desc
        )
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        for per_cpu_map_meta in [
            percpu_hash_map_meta,
            lru_percpu_hash_map_meta,
        ]:
            code, payload, stderr = run_case(
                tool, map_update_lookup, map_update_stack, per_cpu_map_meta, desc
            )
            assert code == 0, (code, payload, stderr)
            assert payload["result"] == "PASS", payload

            code, payload, stderr = run_case(
                tool, map_update_lookup_percpu, map_update_stack, per_cpu_map_meta, desc
            )
            assert code == 0, (code, payload, stderr)
            assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(
            tool, map_update_noexist_missing, map_update_noexist_missing, map_meta, desc
        )
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(
            tool, map_update_any_flag, map_update_noexist_missing, map_meta, desc
        )
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        code, payload, stderr = run_case(
            tool, map_update_noexist_existing, map_update_any_first, map_meta, desc
        )
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(
            tool, map_update_exist_existing, map_update_any_flag, map_meta, desc
        )
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(
            tool, map_update_bad_flag, map_update_bad_flag, map_meta, desc
        )
        assert code == 2, (code, payload, stderr)
        assert payload["result"] == "UNKNOWN", payload
        assert "unsupported bpf_map_update_elem flags" in payload["reason"], payload

        code, payload, stderr = run_case(
            tool, map_update_lookup_percpu_cpu1, map_update_stack, percpu_hash_map_meta, desc
        )
        assert code == 2, (code, payload, stderr)
        assert payload["result"] == "UNKNOWN", payload
        assert "unsupported bpf_map_lookup_percpu_elem cpu" in payload["reason"], payload

        code, payload, stderr = run_case(
            tool, map_update_lookup_percpu, map_update_stack, map_meta, desc
        )
        assert code == 2, (code, payload, stderr)
        assert payload["result"] == "UNKNOWN", payload
        assert "unsupported bpf_map_lookup_percpu_elem map" in payload["reason"], payload

        code, payload, stderr = run_case(
            tool, array_lookup_hit, ret2, array_map_meta, desc
        )
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(
            tool, array_lookup_hit, ret2, percpu_array_map_meta, desc
        )
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(
            tool, array_lookup_oob, ret1, array_map_meta, desc
        )
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(
            tool, get_stackid_a, get_stackid_b, stack_trace_map_meta, desc
        )
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(
            tool, get_stackid_a, ret1, stack_trace_map_meta, desc
        )
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        for bad_get_stackid, map_path, expected_reason in [
            (
                get_stackid_bad_ctx,
                stack_trace_map_meta,
                "unsupported BPF_FUNC_get_stackid ctx",
            ),
            (
                get_stackid_bad_flags,
                stack_trace_map_meta,
                "unsupported bpf_get_stackid flags",
            ),
            (get_stackid_a, map_meta, "unsupported bpf_get_stackid map"),
            (
                map_lookup,
                stack_trace_map_meta,
                "unsupported BPF_FUNC_map_lookup_elem map",
            ),
        ]:
            code, payload, stderr = run_case(
                tool, bad_get_stackid, bad_get_stackid, map_path, desc
            )
            assert code == 2, (code, payload, stderr)
            assert payload["result"] == "UNKNOWN", payload
            assert expected_reason in payload["reason"], payload

        for old_path, new_path in [
            (skb_under_cgroup_a, skb_under_cgroup_b),
            (current_task_under_cgroup_a, current_task_under_cgroup_b),
        ]:
            code, payload, stderr = run_case(
                tool, old_path, new_path, cgroup_array_map_meta, desc
            )
            assert code == 0, (code, payload, stderr)
            assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(
            tool, ret0, skb_under_cgroup_a, cgroup_array_map_meta, desc
        )
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        for bad_cgroup_helper, map_path, expected_reason in [
            (
                skb_under_cgroup_bad_ctx,
                cgroup_array_map_meta,
                "unsupported BPF_FUNC_skb_under_cgroup ctx",
            ),
            (
                skb_under_cgroup_bad_index,
                cgroup_array_map_meta,
                "unsupported bpf_skb_under_cgroup index",
            ),
            (
                skb_under_cgroup_a,
                map_meta,
                "unsupported bpf_skb_under_cgroup map",
            ),
            (
                current_task_under_cgroup_bad_index,
                cgroup_array_map_meta,
                "unsupported bpf_current_task_under_cgroup index",
            ),
            (
                current_task_under_cgroup_a,
                map_meta,
                "unsupported bpf_current_task_under_cgroup map",
            ),
            (
                map_lookup,
                cgroup_array_map_meta,
                "unsupported BPF_FUNC_map_lookup_elem map",
            ),
        ]:
            code, payload, stderr = run_case(
                tool, bad_cgroup_helper, bad_cgroup_helper, map_path, desc
            )
            assert code == 2, (code, payload, stderr)
            assert payload["result"] == "UNKNOWN", payload
            assert expected_reason in payload["reason"], payload

        code, payload, stderr = run_case(
            tool, tail_call_a, tail_call_b, prog_array_map_meta, desc
        )
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        for old_path, new_path in [
            (tail_call_a, tail_call_index1),
            (tail_call_a, ret0),
        ]:
            code, payload, stderr = run_case(
                tool, old_path, new_path, prog_array_map_meta, desc
            )
            assert code == 1, (code, payload, stderr)
            assert payload["result"] == "FAIL", payload

        for bad_tail_call, map_path, expected_reason in [
            (
                tail_call_bad_ctx,
                prog_array_map_meta,
                "unsupported BPF_FUNC_tail_call ctx",
            ),
            (
                tail_call_bad_map,
                map_meta,
                "unsupported BPF_FUNC_tail_call map",
            ),
            (
                tail_call_bad_index,
                prog_array_map_meta,
                "unsupported bpf_tail_call index",
            ),
            (
                prog_array_lookup_unsupported,
                prog_array_map_meta,
                "unsupported BPF_FUNC_map_lookup_elem map",
            ),
        ]:
            code, payload, stderr = run_case(
                tool, bad_tail_call, bad_tail_call, map_path, desc
            )
            assert code == 2, (code, payload, stderr)
            assert payload["result"] == "UNKNOWN", payload
            assert expected_reason in payload["reason"], payload

        code, payload, stderr = run_case(
            tool, ringbuf_query_a, ringbuf_query_b, ringbuf_map_meta, desc
        )
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(
            tool, ret0, ringbuf_query_a, ringbuf_map_meta, desc
        )
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        for bad_ringbuf, map_path, expected_reason in [
            (
                ringbuf_query_bad_map,
                map_meta,
                "unsupported BPF_FUNC_ringbuf_query map",
            ),
            (
                ringbuf_query_bad_flags,
                ringbuf_map_meta,
                "unsupported bpf_ringbuf_query flags",
            ),
            (
                ringbuf_lookup_unsupported,
                ringbuf_map_meta,
                "unsupported BPF_FUNC_map_lookup_elem map",
            ),
        ]:
            code, payload, stderr = run_case(
                tool, bad_ringbuf, bad_ringbuf, map_path, desc
            )
            assert code == 2, (code, payload, stderr)
            assert payload["result"] == "UNKNOWN", payload
            assert expected_reason in payload["reason"], payload

        for old_path, new_path in [
            (perf_event_read_a, perf_event_read_b),
            (perf_event_read_current_cpu_a, perf_event_read_current_cpu_b),
        ]:
            code, payload, stderr = run_case(
                tool, old_path, new_path, perf_event_map_meta, desc
            )
            assert code == 0, (code, payload, stderr)
            assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(
            tool, ret0, perf_event_read_a, perf_event_map_meta, desc
        )
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        for bad_perf_event, map_path, expected_reason in [
            (
                perf_event_read_bad_map,
                map_meta,
                "unsupported BPF_FUNC_perf_event_read map",
            ),
            (
                perf_event_read_bad_flags,
                perf_event_map_meta,
                "unsupported bpf_perf_event_read flags",
            ),
            (
                perf_event_lookup_unsupported,
                perf_event_map_meta,
                "unsupported BPF_FUNC_map_lookup_elem map",
            ),
        ]:
            code, payload, stderr = run_case(
                tool, bad_perf_event, bad_perf_event, map_path, desc
            )
            assert code == 2, (code, payload, stderr)
            assert payload["result"] == "UNKNOWN", payload
            assert expected_reason in payload["reason"], payload

        for old_path, new_path in [
            (perf_event_read_value_a, perf_event_read_value_b),
            (
                perf_event_read_value_current_cpu_a,
                perf_event_read_value_current_cpu_b,
            ),
        ]:
            code, payload, stderr = run_case(
                tool, old_path, new_path, perf_event_map_meta, desc
            )
            assert code == 0, (code, payload, stderr)
            assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(
            tool, ret0, perf_event_read_value_a, perf_event_map_meta, desc
        )
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        for bad_perf_event_value, map_path, expected_reason in [
            (
                perf_event_read_value_bad_map,
                map_meta,
                "unsupported BPF_FUNC_perf_event_read_value map",
            ),
            (
                perf_event_read_value_bad_flags,
                perf_event_map_meta,
                "unsupported bpf_perf_event_read_value flags",
            ),
            (
                perf_event_read_value_bad_size,
                perf_event_map_meta,
                "unsupported bpf_perf_event_read_value size",
            ),
        ]:
            code, payload, stderr = run_case(
                tool, bad_perf_event_value, bad_perf_event_value, map_path, desc
            )
            assert code == 2, (code, payload, stderr)
            assert payload["result"] == "UNKNOWN", payload
            assert expected_reason in payload["reason"], payload

        code, payload, stderr = run_case(
            tool, perf_prog_read_value_a, perf_prog_read_value_b, maps, desc
        )
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(
            tool, ret0, perf_prog_read_value_a, maps, desc
        )
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        for bad_perf_prog_value, expected_reason in [
            (
                perf_prog_read_value_bad_ctx,
                "unsupported BPF_FUNC_perf_prog_read_value ctx",
            ),
            (
                perf_prog_read_value_bad_size,
                "unsupported bpf_perf_prog_read_value size",
            ),
        ]:
            code, payload, stderr = run_case(
                tool, bad_perf_prog_value, bad_perf_prog_value, maps, desc
            )
            assert code == 2, (code, payload, stderr)
            assert payload["result"] == "UNKNOWN", payload
            assert expected_reason in payload["reason"], payload

        code, payload, stderr = run_case(tool, csum_diff_a, csum_diff_b, maps, desc)
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(
            tool, csum_diff_a, csum_diff_seed, maps, desc
        )
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(tool, csum_diff_a, ret1, maps, desc)
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        code, payload, stderr = run_case(
            tool, csum_diff_words_a, csum_diff_words_b, maps, desc
        )
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(tool, csum_diff_words_a, ret1, maps, desc)
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(
            tool, csum_diff_words_a, csum_diff_seed, maps, desc
        )
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        code, payload, stderr = run_case(
            tool, csum_diff_bad_size, csum_diff_bad_size, maps, desc
        )
        assert code == 2, (code, payload, stderr)
        assert payload["result"] == "UNKNOWN", payload
        assert "unsupported bpf_csum_diff size" in payload["reason"], payload

        code, payload, stderr = run_case(tool, prandom_a, prandom_b, maps, desc)
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(tool, ktime_a, ktime_b, maps, desc)
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(tool, jiffies_a, jiffies_b, maps, desc)
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(tool, retval_a, retval_b, maps, desc)
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        for old_path, new_path in [
            (smp_a, smp_b),
            (pid_tgid_a, pid_tgid_b),
            (uid_gid_a, uid_gid_b),
            (task_a, task_b),
            (task_btf_a, task_btf_b),
            (comm_a, comm_b),
            (comm_small_a, comm_small_b),
            (get_stack_a, get_stack_b),
            (branch_snapshot_a, branch_snapshot_b),
            (get_func_arg_a, get_func_arg_b),
            (get_func_ret_a, get_func_ret_b),
            (read_branch_records_a, read_branch_records_b),
            (get_ns_pid_tgid_a, get_ns_pid_tgid_b),
            *[(copy_path, copy_path) for copy_path, _, _ in probe_read_str_variants],
            (numa_a, numa_b),
            (cgroup_a, cgroup_b),
            (cgroup_classid_a, cgroup_classid_b),
            (route_realm_a, route_realm_b),
            (hash_recalc_a, hash_recalc_b),
            (skb_cgroup_id_a, skb_cgroup_id_b),
            (skb_ancestor_cgroup_id_a, skb_ancestor_cgroup_id_b),
            (skb_cgroup_classid_a, skb_cgroup_classid_b),
            (sk_cgroup_id_a, sk_cgroup_id_b),
            (sk_ancestor_cgroup_id_a, sk_ancestor_cgroup_id_b),
            (netns_a, netns_b),
            (socket_cookie_a, socket_cookie_b),
            (socket_uid_a, socket_uid_b),
            (xdp_buff_len_a, xdp_buff_len_b),
            (func_ip_a, func_ip_b),
            (func_arg_cnt_a, func_arg_cnt_b),
            (attach_cookie_a, attach_cookie_b),
            (ancestor_cgroup_a, ancestor_cgroup_b),
            (retval_a, retval_b),
            (ktime_boot_a, ktime_boot_b),
            (ktime_coarse_a, ktime_coarse_b),
            (ktime_tai_a, ktime_tai_b),
        ]:
            code, payload, stderr = run_case(tool, old_path, new_path, maps, desc)
            assert code == 0, (code, payload, stderr)
            assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(tool, ret0, ktime_a, maps, desc)
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        code, payload, stderr = run_case(tool, ret0, ktime_boot_a, maps, desc)
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        code, payload, stderr = run_case(tool, ret0, retval_a, maps, desc)
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        code, payload, stderr = run_case(tool, ret0, get_func_ret_a, maps, desc)
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        code, payload, stderr = run_case(tool, ret0, get_func_arg_a, maps, desc)
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        code, payload, stderr = run_case(tool, ret0, get_ns_pid_tgid_a, maps, desc)
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        code, payload, stderr = run_case(
            tool, unsupported_helper, unsupported_helper, maps, desc
        )
        assert code == 2, (code, payload, stderr)
        assert payload["result"] == "UNKNOWN", payload
        assert "unsupported helper id" in payload["reason"], payload

        code, payload, stderr = run_case(
            tool, redirect_unsupported, redirect_unsupported, maps, desc
        )
        assert code == 2, (code, payload, stderr)
        assert payload["result"] == "UNKNOWN", payload
        assert "unsupported helper id" in payload["reason"], payload

        code, payload, stderr = run_case(
            tool, set_retval_unsupported, set_retval_unsupported, maps, desc
        )
        assert code == 2, (code, payload, stderr)
        assert payload["result"] == "UNKNOWN", payload
        assert "unsupported helper id" in payload["reason"], payload

        for bad_ns_pid_tgid, expected_reason in [
            (
                get_ns_pid_tgid_bad_dev,
                "unsupported bpf_get_ns_current_pid_tgid dev",
            ),
            (
                get_ns_pid_tgid_bad_ino,
                "unsupported bpf_get_ns_current_pid_tgid ino",
            ),
            (
                get_ns_pid_tgid_bad_size,
                "unsupported bpf_get_ns_current_pid_tgid size",
            ),
        ]:
            code, payload, stderr = run_case(
                tool, bad_ns_pid_tgid, bad_ns_pid_tgid, maps, desc
            )
            assert code == 2, (code, payload, stderr)
            assert payload["result"] == "UNKNOWN", payload
            assert expected_reason in payload["reason"], payload

        code, payload, stderr = run_case(tool, netns_bad_ctx, netns_bad_ctx, maps, desc)
        assert code == 2, (code, payload, stderr)
        assert payload["result"] == "UNKNOWN", payload
        assert "unsupported BPF_FUNC_get_netns_cookie ctx" in payload["reason"], payload

        for bad_ctx_path, helper_name in [
            (cgroup_classid_bad_ctx, "BPF_FUNC_get_cgroup_classid"),
            (route_realm_bad_ctx, "BPF_FUNC_get_route_realm"),
            (skb_cgroup_id_bad_ctx, "BPF_FUNC_skb_cgroup_id"),
            (skb_ancestor_cgroup_id_bad_ctx, "BPF_FUNC_skb_ancestor_cgroup_id"),
            (skb_cgroup_classid_bad_ctx, "BPF_FUNC_skb_cgroup_classid"),
            (sk_cgroup_id_bad_ctx, "BPF_FUNC_sk_cgroup_id"),
            (sk_ancestor_cgroup_id_bad_ctx, "BPF_FUNC_sk_ancestor_cgroup_id"),
        ]:
            code, payload, stderr = run_case(tool, bad_ctx_path, bad_ctx_path, maps, desc)
            assert code == 2, (code, payload, stderr)
            assert payload["result"] == "UNKNOWN", payload
            assert f"unsupported {helper_name} ctx" in payload["reason"], payload

        code, payload, stderr = run_case(
            tool, sk_ancestor_cgroup_id_level1, sk_ancestor_cgroup_id_level1, maps, desc
        )
        assert code == 2, (code, payload, stderr)
        assert payload["result"] == "UNKNOWN", payload
        assert (
            "unsupported BPF_FUNC_sk_ancestor_cgroup_id ancestor_level"
            in payload["reason"]
        ), payload

        code, payload, stderr = run_case(
            tool, hash_recalc_bad_ctx, hash_recalc_bad_ctx, maps, desc
        )
        assert code == 2, (code, payload, stderr)
        assert payload["result"] == "UNKNOWN", payload
        assert "unsupported BPF_FUNC_get_hash_recalc ctx" in payload["reason"], payload

        code, payload, stderr = run_case(
            tool, socket_uid_bad_ctx, socket_uid_bad_ctx, maps, desc
        )
        assert code == 2, (code, payload, stderr)
        assert payload["result"] == "UNKNOWN", payload
        assert "unsupported BPF_FUNC_get_socket_uid ctx" in payload["reason"], payload

        code, payload, stderr = run_case(
            tool, xdp_buff_len_bad_ctx, xdp_buff_len_bad_ctx, maps, desc
        )
        assert code == 2, (code, payload, stderr)
        assert payload["result"] == "UNKNOWN", payload
        assert "unsupported BPF_FUNC_xdp_get_buff_len ctx" in payload["reason"], payload

        code, payload, stderr = run_case(
            tool, attach_cookie_bad_ctx, attach_cookie_bad_ctx, maps, desc
        )
        assert code == 2, (code, payload, stderr)
        assert payload["result"] == "UNKNOWN", payload
        assert "unsupported BPF_FUNC_get_attach_cookie ctx" in payload["reason"], payload

        code, payload, stderr = run_case(
            tool, func_arg_cnt_bad_ctx, func_arg_cnt_bad_ctx, maps, desc
        )
        assert code == 2, (code, payload, stderr)
        assert payload["result"] == "UNKNOWN", payload
        assert "unsupported BPF_FUNC_get_func_arg_cnt ctx" in payload["reason"], payload

        code, payload, stderr = run_case(
            tool, get_func_ret_bad_ctx, get_func_ret_bad_ctx, maps, desc
        )
        assert code == 2, (code, payload, stderr)
        assert payload["result"] == "UNKNOWN", payload
        assert "unsupported BPF_FUNC_get_func_ret ctx" in payload["reason"], payload

        code, payload, stderr = run_case(
            tool, get_func_arg_bad_ctx, get_func_arg_bad_ctx, maps, desc
        )
        assert code == 2, (code, payload, stderr)
        assert payload["result"] == "UNKNOWN", payload
        assert "unsupported BPF_FUNC_get_func_arg ctx" in payload["reason"], payload

        code, payload, stderr = run_case(
            tool, get_func_arg_bad_index, get_func_arg_bad_index, maps, desc
        )
        assert code == 2, (code, payload, stderr)
        assert payload["result"] == "UNKNOWN", payload
        assert "unsupported bpf_get_func_arg n" in payload["reason"], payload

        code, payload, stderr = run_case(
            tool, ancestor_cgroup_level1, ancestor_cgroup_level1, maps, desc
        )
        assert code == 2, (code, payload, stderr)
        assert payload["result"] == "UNKNOWN", payload
        assert "unsupported bpf_get_current_ancestor_cgroup_id ancestor_level" in payload["reason"], payload

        code, payload, stderr = run_case(
            tool,
            skb_ancestor_cgroup_id_level1,
            skb_ancestor_cgroup_id_level1,
            maps,
            desc,
        )
        assert code == 2, (code, payload, stderr)
        assert payload["result"] == "UNKNOWN", payload
        assert "unsupported BPF_FUNC_skb_ancestor_cgroup_id ancestor_level" in payload["reason"], payload

        code, payload, stderr = run_case(tool, comm_bad_size, comm_bad_size, maps, desc)
        assert code == 2, (code, payload, stderr)
        assert payload["result"] == "UNKNOWN", payload
        assert "unsupported bpf_get_current_comm size" in payload["reason"], payload

        code, payload, stderr = run_case(tool, get_stack_a, ret1, maps, desc)
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        code, payload, stderr = run_case(tool, branch_snapshot_a, ret1, maps, desc)
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        code, payload, stderr = run_case(tool, read_branch_records_a, ret1, maps, desc)
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        for bad_get_stack, expected_reason in [
            (get_stack_bad_ctx, "unsupported BPF_FUNC_get_stack ctx"),
            (get_stack_bad_size, "unsupported bpf_get_stack size"),
            (get_stack_bad_flags, "unsupported bpf_get_stack flags"),
        ]:
            code, payload, stderr = run_case(
                tool, bad_get_stack, bad_get_stack, maps, desc
            )
            assert code == 2, (code, payload, stderr)
            assert payload["result"] == "UNKNOWN", payload
            assert expected_reason in payload["reason"], payload

        for bad_branch_snapshot, expected_reason in [
            (
                branch_snapshot_bad_size,
                "unsupported bpf_get_branch_snapshot size",
            ),
            (
                branch_snapshot_bad_flags,
                "unsupported bpf_get_branch_snapshot flags",
            ),
        ]:
            code, payload, stderr = run_case(
                tool, bad_branch_snapshot, bad_branch_snapshot, maps, desc
            )
            assert code == 2, (code, payload, stderr)
            assert payload["result"] == "UNKNOWN", payload
            assert expected_reason in payload["reason"], payload

        for bad_read_branch_records, expected_reason in [
            (
                read_branch_records_bad_ctx,
                "unsupported BPF_FUNC_read_branch_records ctx",
            ),
            (
                read_branch_records_bad_size,
                "unsupported bpf_read_branch_records size",
            ),
            (
                read_branch_records_bad_flags,
                "unsupported bpf_read_branch_records flags",
            ),
        ]:
            code, payload, stderr = run_case(
                tool, bad_read_branch_records, bad_read_branch_records, maps, desc
            )
            assert code == 2, (code, payload, stderr)
            assert payload["result"] == "UNKNOWN", payload
            assert expected_reason in payload["reason"], payload

        for copy_path, bad_size_path, _helper_id in probe_read_variants:
            code, payload, stderr = run_case(tool, copy_path, ret1, maps, desc)
            assert code == 1, (code, payload, stderr)
            assert payload["result"] == "FAIL", payload

            code, payload, stderr = run_case(tool, copy_path, ret17, maps, desc)
            assert code == 0, (code, payload, stderr)
            assert payload["result"] == "PASS", payload

            code, payload, stderr = run_case(
                tool, bad_size_path, bad_size_path, maps, desc
            )
            assert code == 2, (code, payload, stderr)
            assert payload["result"] == "UNKNOWN", payload
            assert "unsupported bpf_probe_read size" in payload["reason"], payload

        code, payload, stderr = run_case(tool, copy_from_user_copy, ret1, maps, desc)
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        code, payload, stderr = run_case(tool, copy_from_user_copy, ret17, maps, desc)
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(
            tool, copy_from_user_bad_size, copy_from_user_bad_size, maps, desc
        )
        assert code == 2, (code, payload, stderr)
        assert payload["result"] == "UNKNOWN", payload
        assert "unsupported bpf_copy_from_user size" in payload["reason"], payload

        for copy_path, bad_size_path, _helper_id in probe_read_str_variants:
            code, payload, stderr = run_case(tool, copy_path, ret1, maps, desc)
            assert code == 1, (code, payload, stderr)
            assert payload["result"] == "FAIL", payload

            code, payload, stderr = run_case(
                tool, bad_size_path, bad_size_path, maps, desc
            )
            assert code == 2, (code, payload, stderr)
            assert payload["result"] == "UNKNOWN", payload
            assert "unsupported bpf_probe_read_str size" in payload["reason"], payload

        code, payload, stderr = run_case(tool, pkt0, pkt0_copy, maps, pkt_desc)
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(tool, pkt0, pkt1, maps, pkt_desc)
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        code, payload, stderr = run_case(
            tool, xdp_load_bytes_a, xdp_load_bytes_b, maps, pkt_desc
        )
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(tool, xdp_load_bytes_a, ret1, maps, pkt_desc)
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        for bad_xdp_load_bytes in [
            xdp_load_bytes_bad_ctx,
            xdp_load_bytes_bad_size,
            xdp_load_bytes_bad_offset,
        ]:
            code, payload, stderr = run_case(
                tool, bad_xdp_load_bytes, bad_xdp_load_bytes, maps, pkt_desc
            )
            assert code == 2, (code, payload, stderr)
            assert payload["result"] == "UNKNOWN", payload
            assert (
                "unsupported bpf_xdp_load_bytes" in payload["reason"]
                or "unsupported BPF_FUNC_xdp_load_bytes" in payload["reason"]
            ), payload

        code, payload, stderr = run_case(
            tool, xdp_store_bytes_a, xdp_store_bytes_b, maps, pkt_desc
        )
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(
            tool, xdp_store_bytes_a, xdp_store_bytes_diff, maps, pkt_desc
        )
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        code, payload, stderr = run_case(
            tool,
            xdp_store_bytes_side_effect_a,
            xdp_store_bytes_side_effect_diff,
            maps,
            pkt_desc,
        )
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        for bad_xdp_store_bytes in [
            xdp_store_bytes_bad_ctx,
            xdp_store_bytes_bad_size,
            xdp_store_bytes_bad_offset,
        ]:
            code, payload, stderr = run_case(
                tool, bad_xdp_store_bytes, bad_xdp_store_bytes, maps, pkt_desc
            )
            assert code == 2, (code, payload, stderr)
            assert payload["result"] == "UNKNOWN", payload
            assert (
                "unsupported bpf_xdp_store_bytes" in payload["reason"]
                or "unsupported BPF_FUNC_xdp_store_bytes" in payload["reason"]
            ), payload

        code, payload, stderr = run_case(
            tool, skb_load_bytes_a, skb_load_bytes_b, maps, skb_desc
        )
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(tool, skb_load_bytes_a, ret1, maps, skb_desc)
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        for bad_skb_load_bytes in [
            skb_load_bytes_bad_ctx,
            skb_load_bytes_bad_size,
            skb_load_bytes_bad_offset,
        ]:
            code, payload, stderr = run_case(
                tool, bad_skb_load_bytes, bad_skb_load_bytes, maps, skb_desc
            )
            assert code == 2, (code, payload, stderr)
            assert payload["result"] == "UNKNOWN", payload
            assert (
                "unsupported bpf_skb_load_bytes" in payload["reason"]
                or "unsupported BPF_FUNC_skb_load_bytes" in payload["reason"]
            ), payload

        code, payload, stderr = run_case(
            tool, skb_load_bytes_relative_a, skb_load_bytes_relative_b, maps, skb_desc
        )
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(
            tool, skb_load_bytes_relative_a, ret1, maps, skb_desc
        )
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        code, payload, stderr = run_case(
            tool,
            skb_load_bytes_relative_bad_start,
            skb_load_bytes_relative_bad_start,
            maps,
            skb_desc,
        )
        assert code == 2, (code, payload, stderr)
        assert payload["result"] == "UNKNOWN", payload
        assert "unsupported bpf_skb_load_bytes_relative start_header" in payload[
            "reason"
        ], payload

        code, payload, stderr = run_case(
            tool, skb_store_bytes_a, skb_store_bytes_b, maps, skb_desc
        )
        assert code == 0, (code, payload, stderr)
        assert payload["result"] == "PASS", payload

        code, payload, stderr = run_case(
            tool, skb_store_bytes_a, skb_store_bytes_diff, maps, skb_desc
        )
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        code, payload, stderr = run_case(
            tool,
            skb_store_bytes_side_effect_a,
            skb_store_bytes_side_effect_diff,
            maps,
            skb_desc,
        )
        assert code == 1, (code, payload, stderr)
        assert payload["result"] == "FAIL", payload

        for bad_skb_store_bytes in [
            skb_store_bytes_bad_ctx,
            skb_store_bytes_bad_size,
            skb_store_bytes_bad_offset,
            skb_store_bytes_bad_flags,
        ]:
            code, payload, stderr = run_case(
                tool, bad_skb_store_bytes, bad_skb_store_bytes, maps, skb_desc
            )
            assert code == 2, (code, payload, stderr)
            assert payload["result"] == "UNKNOWN", payload
            assert (
                "unsupported bpf_skb_store_bytes" in payload["reason"]
                or "unsupported BPF_FUNC_skb_store_bytes" in payload["reason"]
            ), payload

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
