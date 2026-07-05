#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class CorpusCase:
    name: str
    old_source: str
    new_source: str
    expected: str
    section: str = "xdp"
    debug_info: bool = False
    unknown_reason: str = ""


CASES = [
    CorpusCase(
        name="xdp_packet_filter_equivalent",
        old_source="xdp_packet_filter_old.c",
        new_source="xdp_packet_filter_new.c",
        expected="PASS",
    ),
    CorpusCase(
        name="xdp_packet_filter_counterexample",
        old_source="xdp_packet_filter_old.c",
        new_source="xdp_packet_filter_fail.c",
        expected="FAIL",
    ),
    CorpusCase(
        name="xdp_hash_update_lookup_equivalent",
        old_source="xdp_hash_update_old.c",
        new_source="xdp_hash_update_new.c",
        expected="PASS",
    ),
    CorpusCase(
        name="xdp_hash_update_flags_equivalent",
        old_source="xdp_hash_update_flags_old.c",
        new_source="xdp_hash_update_flags_new.c",
        expected="PASS",
    ),
    CorpusCase(
        name="xdp_btf_hash_update_lookup_equivalent",
        old_source="xdp_btf_hash_update_old.c",
        new_source="xdp_btf_hash_update_new.c",
        expected="PASS",
        debug_info=True,
    ),
    CorpusCase(
        name="xdp_lru_hash_update_lookup_equivalent",
        old_source="xdp_lru_hash_update_old.c",
        new_source="xdp_lru_hash_update_new.c",
        expected="PASS",
    ),
    CorpusCase(
        name="xdp_lru_percpu_hash_update_lookup_equivalent",
        old_source="xdp_lru_percpu_hash_update_old.c",
        new_source="xdp_lru_percpu_hash_update_new.c",
        expected="PASS",
    ),
    CorpusCase(
        name="xdp_btf_lru_hash_update_lookup_equivalent",
        old_source="xdp_btf_lru_hash_update_old.c",
        new_source="xdp_btf_lru_hash_update_new.c",
        expected="PASS",
        debug_info=True,
    ),
    CorpusCase(
        name="xdp_btf_array_update_lookup_equivalent",
        old_source="xdp_btf_array_update_old.c",
        new_source="xdp_btf_array_update_new.c",
        expected="PASS",
        debug_info=True,
    ),
    CorpusCase(
        name="xdp_percpu_array_update_lookup_equivalent",
        old_source="xdp_percpu_array_update_old.c",
        new_source="xdp_percpu_array_update_new.c",
        expected="PASS",
    ),
    CorpusCase(
        name="xdp_percpu_lookup_elem_equivalent",
        old_source="xdp_percpu_lookup_elem_old.c",
        new_source="xdp_percpu_lookup_elem_new.c",
        expected="PASS",
    ),
    CorpusCase(
        name="xdp_btf_percpu_hash_update_lookup_equivalent",
        old_source="xdp_btf_percpu_hash_update_old.c",
        new_source="xdp_btf_percpu_hash_update_new.c",
        expected="PASS",
        debug_info=True,
    ),
    CorpusCase(
        name="xdp_btf_two_maps_equivalent",
        old_source="xdp_btf_two_maps_old.c",
        new_source="xdp_btf_two_maps_new.c",
        expected="PASS",
        debug_info=True,
    ),
    CorpusCase(
        name="xdp_hash_delete_equivalent",
        old_source="xdp_hash_delete_old.c",
        new_source="xdp_hash_delete_new.c",
        expected="PASS",
    ),
    CorpusCase(
        name="xdp_array_update_lookup_equivalent",
        old_source="xdp_array_update_old.c",
        new_source="xdp_array_update_new.c",
        expected="PASS",
    ),
    CorpusCase(
        name="xdp_prandom_equivalent",
        old_source="xdp_prandom_old.c",
        new_source="xdp_prandom_new.c",
        expected="PASS",
    ),
    CorpusCase(
        name="xdp_ktime_equivalent",
        old_source="xdp_ktime_old.c",
        new_source="xdp_ktime_new.c",
        expected="PASS",
    ),
    CorpusCase(
        name="xdp_modern_time_helpers_equivalent",
        old_source="xdp_modern_time_helpers_old.c",
        new_source="xdp_modern_time_helpers_new.c",
        expected="PASS",
    ),
    CorpusCase(
        name="xdp_scalar_helpers_equivalent",
        old_source="xdp_scalar_helpers_old.c",
        new_source="xdp_scalar_helpers_new.c",
        expected="PASS",
    ),
    CorpusCase(
        name="xdp_netns_cookie_equivalent",
        old_source="xdp_netns_cookie_old.c",
        new_source="xdp_netns_cookie_new.c",
        expected="PASS",
    ),
    CorpusCase(
        name="xdp_socket_cookie_uid_equivalent",
        old_source="xdp_socket_cookie_uid_old.c",
        new_source="xdp_socket_cookie_uid_new.c",
        expected="PASS",
    ),
    CorpusCase(
        name="xdp_get_buff_len_equivalent",
        old_source="xdp_get_buff_len_old.c",
        new_source="xdp_get_buff_len_new.c",
        expected="PASS",
    ),
    CorpusCase(
        name="xdp_load_bytes_equivalent",
        old_source="xdp_load_bytes_old.c",
        new_source="xdp_load_bytes_new.c",
        expected="PASS",
    ),
    CorpusCase(
        name="xdp_store_bytes_equivalent",
        old_source="xdp_store_bytes_old.c",
        new_source="xdp_store_bytes_new.c",
        expected="PASS",
    ),
    CorpusCase(
        name="xdp_csum_diff_equivalent",
        old_source="xdp_csum_diff_old.c",
        new_source="xdp_csum_diff_new.c",
        expected="PASS",
    ),
    CorpusCase(
        name="xdp_ringbuf_query_equivalent",
        old_source="xdp_ringbuf_query_old.c",
        new_source="xdp_ringbuf_query_new.c",
        expected="PASS",
    ),
    CorpusCase(
        name="xdp_tail_call_equivalent",
        old_source="xdp_tail_call_old.c",
        new_source="xdp_tail_call_new.c",
        expected="PASS",
    ),
    CorpusCase(
        name="tc_hash_recalc_equivalent",
        old_source="tc_hash_recalc_old.c",
        new_source="tc_hash_recalc_new.c",
        expected="PASS",
        section="classifier",
    ),
    CorpusCase(
        name="tc_skb_load_bytes_equivalent",
        old_source="tc_skb_load_bytes_old.c",
        new_source="tc_skb_load_bytes_new.c",
        expected="PASS",
        section="classifier",
    ),
    CorpusCase(
        name="tc_skb_load_bytes_relative_equivalent",
        old_source="tc_skb_load_bytes_relative_old.c",
        new_source="tc_skb_load_bytes_relative_new.c",
        expected="PASS",
        section="classifier",
    ),
    CorpusCase(
        name="tc_skb_store_bytes_equivalent",
        old_source="tc_skb_store_bytes_old.c",
        new_source="tc_skb_store_bytes_new.c",
        expected="PASS",
        section="classifier",
    ),
    CorpusCase(
        name="tc_skb_metadata_helpers_equivalent",
        old_source="tc_skb_metadata_helpers_old.c",
        new_source="tc_skb_metadata_helpers_new.c",
        expected="PASS",
        section="classifier",
    ),
    CorpusCase(
        name="tc_skb_ancestor_cgroup_equivalent",
        old_source="tc_skb_ancestor_cgroup_old.c",
        new_source="tc_skb_ancestor_cgroup_new.c",
        expected="PASS",
        section="classifier",
    ),
    CorpusCase(
        name="tc_skb_under_cgroup_equivalent",
        old_source="tc_skb_under_cgroup_old.c",
        new_source="tc_skb_under_cgroup_new.c",
        expected="PASS",
        section="classifier",
    ),
    CorpusCase(
        name="sk_skb_cgroup_helpers_equivalent",
        old_source="sk_skb_cgroup_helpers_old.c",
        new_source="sk_skb_cgroup_helpers_new.c",
        expected="PASS",
        section="sk_skb/stream_parser",
    ),
    CorpusCase(
        name="tp_get_current_comm_equivalent",
        old_source="tp_get_current_comm_old.c",
        new_source="tp_get_current_comm_new.c",
        expected="PASS",
        section="tracepoint/syscalls/sys_enter_execve",
    ),
    CorpusCase(
        name="tp_get_current_comm_small_buffer_equivalent",
        old_source="tp_get_current_comm_small_old.c",
        new_source="tp_get_current_comm_small_new.c",
        expected="PASS",
        section="tracepoint/syscalls/sys_enter_execve",
    ),
    CorpusCase(
        name="tp_probe_read_kernel_equivalent",
        old_source="tp_probe_read_kernel_old.c",
        new_source="tp_probe_read_kernel_new.c",
        expected="PASS",
        section="tracepoint/syscalls/sys_enter_execve",
    ),
    CorpusCase(
        name="tp_probe_read_legacy_equivalent",
        old_source="tp_probe_read_legacy_old.c",
        new_source="tp_probe_read_legacy_new.c",
        expected="PASS",
        section="tracepoint/syscalls/sys_enter_execve",
    ),
    CorpusCase(
        name="tp_probe_read_user_equivalent",
        old_source="tp_probe_read_user_old.c",
        new_source="tp_probe_read_user_new.c",
        expected="PASS",
        section="tracepoint/syscalls/sys_enter_execve",
    ),
    CorpusCase(
        name="tp_copy_from_user_equivalent",
        old_source="tp_copy_from_user_old.c",
        new_source="tp_copy_from_user_new.c",
        expected="PASS",
        section="tracepoint/syscalls/sys_enter_execve",
    ),
    CorpusCase(
        name="tp_probe_read_str_helpers_equivalent",
        old_source="tp_probe_read_str_helpers_old.c",
        new_source="tp_probe_read_str_helpers_new.c",
        expected="PASS",
        section="tracepoint/syscalls/sys_enter_execve",
    ),
    CorpusCase(
        name="tp_get_stack_equivalent",
        old_source="tp_get_stack_old.c",
        new_source="tp_get_stack_new.c",
        expected="PASS",
        section="tracepoint/syscalls/sys_enter_execve",
    ),
    CorpusCase(
        name="tp_get_branch_snapshot_equivalent",
        old_source="tp_get_branch_snapshot_old.c",
        new_source="tp_get_branch_snapshot_new.c",
        expected="PASS",
        section="tracepoint/syscalls/sys_enter_execve",
    ),
    CorpusCase(
        name="perf_read_branch_records_equivalent",
        old_source="perf_read_branch_records_old.c",
        new_source="perf_read_branch_records_new.c",
        expected="PASS",
        section="perf_event",
    ),
    CorpusCase(
        name="tp_get_ns_current_pid_tgid_equivalent",
        old_source="tp_get_ns_current_pid_tgid_old.c",
        new_source="tp_get_ns_current_pid_tgid_new.c",
        expected="PASS",
        section="tracepoint/syscalls/sys_enter_execve",
    ),
    CorpusCase(
        name="tp_perf_event_read_equivalent",
        old_source="tp_perf_event_read_old.c",
        new_source="tp_perf_event_read_new.c",
        expected="PASS",
        section="tracepoint/syscalls/sys_enter_execve",
    ),
    CorpusCase(
        name="tp_perf_event_read_value_equivalent",
        old_source="tp_perf_event_read_value_old.c",
        new_source="tp_perf_event_read_value_new.c",
        expected="PASS",
        section="tracepoint/syscalls/sys_enter_execve",
    ),
    CorpusCase(
        name="perf_prog_read_value_equivalent",
        old_source="perf_prog_read_value_old.c",
        new_source="perf_prog_read_value_new.c",
        expected="PASS",
        section="perf_event",
    ),
    CorpusCase(
        name="tp_get_stackid_equivalent",
        old_source="tp_get_stackid_old.c",
        new_source="tp_get_stackid_new.c",
        expected="PASS",
        section="tracepoint/syscalls/sys_enter_execve",
    ),
    CorpusCase(
        name="tp_current_task_equivalent",
        old_source="tp_current_task_old.c",
        new_source="tp_current_task_new.c",
        expected="PASS",
        section="tracepoint/syscalls/sys_enter_execve",
    ),
    CorpusCase(
        name="tp_current_task_btf_equivalent",
        old_source="tp_current_task_btf_old.c",
        new_source="tp_current_task_btf_new.c",
        expected="PASS",
        section="tracepoint/syscalls/sys_enter_execve",
    ),
    CorpusCase(
        name="tp_current_task_under_cgroup_equivalent",
        old_source="tp_current_task_under_cgroup_old.c",
        new_source="tp_current_task_under_cgroup_new.c",
        expected="PASS",
        section="tracepoint/syscalls/sys_enter_execve",
    ),
    CorpusCase(
        name="tp_current_ancestor_cgroup_equivalent",
        old_source="tp_current_ancestor_cgroup_old.c",
        new_source="tp_current_ancestor_cgroup_new.c",
        expected="PASS",
        section="tracepoint/syscalls/sys_enter_execve",
    ),
    CorpusCase(
        name="tp_func_ip_attach_cookie_equivalent",
        old_source="tp_func_ip_attach_cookie_old.c",
        new_source="tp_func_ip_attach_cookie_new.c",
        expected="PASS",
        section="tracepoint/syscalls/sys_enter_execve",
    ),
    CorpusCase(
        name="tp_get_func_arg_cnt_equivalent",
        old_source="tp_get_func_arg_cnt_old.c",
        new_source="tp_get_func_arg_cnt_new.c",
        expected="PASS",
        section="tracepoint/syscalls/sys_enter_execve",
    ),
    CorpusCase(
        name="fentry_get_func_arg_equivalent",
        old_source="fentry_get_func_arg_old.c",
        new_source="fentry_get_func_arg_new.c",
        expected="PASS",
        section="fentry/do_sys_openat2",
    ),
    CorpusCase(
        name="fexit_get_func_ret_equivalent",
        old_source="fexit_get_func_ret_old.c",
        new_source="fexit_get_func_ret_new.c",
        expected="PASS",
        section="fexit/do_sys_openat2",
    ),
    CorpusCase(
        name="cgroup_get_retval_equivalent",
        old_source="cgroup_get_retval_old.c",
        new_source="cgroup_get_retval_new.c",
        expected="PASS",
        section="cgroup_skb/ingress",
    ),
    CorpusCase(
        name="xdp_trace_printk_unsupported_is_unknown",
        old_source="xdp_trace_printk_unsupported.c",
        new_source="xdp_trace_printk_unsupported.c",
        expected="UNKNOWN",
        unknown_reason="unsupported helper id",
    ),
    CorpusCase(
        name="xdp_redirect_unsupported_is_unknown",
        old_source="xdp_redirect_unsupported.c",
        new_source="xdp_redirect_unsupported.c",
        expected="UNKNOWN",
        unknown_reason="unsupported helper id",
    ),
    CorpusCase(
        name="xdp_queue_map_unsupported_is_unknown",
        old_source="xdp_queue_map_unsupported.c",
        new_source="xdp_queue_map_unsupported.c",
        expected="UNKNOWN",
        unknown_reason="unsupported map type",
    ),
]


def compile_bpf(clang: str, source: Path, output: Path, debug_info: bool) -> bool:
    debug_flag = "-g" if debug_info else "-g0"
    completed = subprocess.run(
        [
            clang,
            "-target",
            "bpf",
            "-O2",
            debug_flag,
            "-c",
            str(source),
            "-o",
            str(output),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        print("SKIP: clang cannot compile -target bpf on this host")
        print(completed.stderr)
        return False
    return True


def run_check(
    repo_root: Path,
    smt_equiv: Path,
    objcopy: str,
    old_object: Path,
    new_object: Path,
    section: str,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    existing_pythonpath = env.get("PYTHONPATH")
    env["PYTHONPATH"] = (
        str(repo_root / "src")
        if not existing_pythonpath
        else str(repo_root / "src") + os.pathsep + existing_pythonpath
    )
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "ebpf_tv",
            "check",
            str(old_object),
            str(new_object),
            "--section",
            section,
            "--equiv-backend",
            "smt",
            "--smt-equiv",
            str(smt_equiv),
            "--objcopy-bin",
            objcopy,
            "--timeout",
            "120",
        ],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )


def assert_result(case: CorpusCase, completed: subprocess.CompletedProcess[str]) -> None:
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(
            f"{case.name}: ebpf-tv did not emit JSON\n"
            f"stdout={completed.stdout}\nstderr={completed.stderr}"
        ) from exc

    if payload["result"] != case.expected:
        raise AssertionError(
            f"{case.name}: expected {case.expected}, got {payload['result']}\n"
            f"stdout={completed.stdout}\nstderr={completed.stderr}"
        )
    expected_returncode = 0 if case.expected == "PASS" else 1
    if completed.returncode != expected_returncode:
        raise AssertionError(
            f"{case.name}: expected return code {expected_returncode}, "
            f"got {completed.returncode}\nstdout={completed.stdout}\nstderr={completed.stderr}"
        )

    if case.expected == "UNKNOWN":
        reasons = [
            detail
            for stage in payload["stages"]
            for detail in (stage.get("reason", ""), stage.get("stderr", ""))
        ]
        backend_reasons = []
        for stage in payload["stages"]:
            if stage["name"] != "equivalence" or not stage["stdout"]:
                continue
            try:
                backend_reasons.append(json.loads(stage["stdout"])["reason"])
            except (json.JSONDecodeError, KeyError):
                pass
        if case.unknown_reason and not (
            any(case.unknown_reason in reason for reason in reasons)
            or any(case.unknown_reason in reason for reason in backend_reasons)
        ):
            raise AssertionError(
                f"{case.name}: missing {case.unknown_reason!r} reason: {payload}"
            )


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        raise SystemExit("usage: real_app_corpus.py SMT_EQUIV REPO_ROOT")

    smt_equiv = Path(argv[1]).resolve()
    repo_root = Path(argv[2]).resolve()
    source_dir = repo_root / "tests" / "real_apps"

    clang = shutil.which("clang")
    objcopy = shutil.which("llvm-objcopy") or shutil.which("objcopy")
    if clang is None or objcopy is None:
        print("SKIP: clang or objcopy is unavailable")
        return 0

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        for case in CASES:
            old_object = tmp_path / f"{case.name}.old.o"
            new_object = tmp_path / f"{case.name}.new.o"
            if not compile_bpf(
                clang, source_dir / case.old_source, old_object, case.debug_info
            ):
                return 0
            if not compile_bpf(
                clang, source_dir / case.new_source, new_object, case.debug_info
            ):
                return 0

            completed = run_check(
                repo_root,
                smt_equiv,
                objcopy,
                old_object,
                new_object,
                case.section,
            )
            assert_result(case, completed)
            print(f"{case.name}: {case.expected}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
