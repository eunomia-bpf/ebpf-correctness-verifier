from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable

from . import __version__


PASS = "PASS"
FAIL = "FAIL"
UNKNOWN = "UNKNOWN"
SMT_BACKEND_ALIASES = {"smt", "builtin", "experimental-smt"}

BPF_ALU64_MOV_K = 0xB7
BPF_EXIT = 0x95
BPF_LDDW = 0x18
BPF_MAP_DEF_RECORD_SIZE = 20
BPF_MAP_TYPE_HASH = 1
BPF_MAP_TYPE_ARRAY = 2
BPF_MAP_TYPE_PROG_ARRAY = 3
BPF_MAP_TYPE_PERF_EVENT_ARRAY = 4
BPF_MAP_TYPE_PERCPU_HASH = 5
BPF_MAP_TYPE_PERCPU_ARRAY = 6
BPF_MAP_TYPE_STACK_TRACE = 7
BPF_MAP_TYPE_CGROUP_ARRAY = 8
BPF_MAP_TYPE_LRU_HASH = 9
BPF_MAP_TYPE_LRU_PERCPU_HASH = 10
BPF_MAP_TYPE_RINGBUF = 27
BTF_MAGIC = 0xEB9F
BTF_KIND_INT = 1
BTF_KIND_PTR = 2
BTF_KIND_ARRAY = 3
BTF_KIND_STRUCT = 4
BTF_KIND_UNION = 5
BTF_KIND_ENUM = 6
BTF_KIND_FWD = 7
BTF_KIND_TYPEDEF = 8
BTF_KIND_VOLATILE = 9
BTF_KIND_CONST = 10
BTF_KIND_RESTRICT = 11
BTF_KIND_FUNC = 12
BTF_KIND_FUNC_PROTO = 13
BTF_KIND_VAR = 14
BTF_KIND_DATASEC = 15
BTF_KIND_FLOAT = 16
BTF_KIND_DECL_TAG = 17
BTF_KIND_TYPE_TAG = 18
BTF_KIND_ENUM64 = 19
BTF_MODIFIER_KINDS = {
    BTF_KIND_TYPEDEF,
    BTF_KIND_VOLATILE,
    BTF_KIND_CONST,
    BTF_KIND_RESTRICT,
    BTF_KIND_TYPE_TAG,
}
SMT_DEFAULT_PACKET_SIZE = 64

SMT_INPUT_TYPES = {
    "constant": 0,
    "pkt": 1,
    "pkt-ptrs": 2,
    "skb": 3,
}
SMT_PACKET_INPUT_TYPES = {"pkt", "pkt-ptrs", "skb"}
SMT_XDP_SECTION_PREFIXES = ("xdp/", "xdp.")
SUPPORTED_SMT_MAP_TYPES = {
    BPF_MAP_TYPE_HASH: "BPF_MAP_TYPE_HASH",
    BPF_MAP_TYPE_ARRAY: "BPF_MAP_TYPE_ARRAY",
    BPF_MAP_TYPE_PROG_ARRAY: "BPF_MAP_TYPE_PROG_ARRAY",
    BPF_MAP_TYPE_PERF_EVENT_ARRAY: "BPF_MAP_TYPE_PERF_EVENT_ARRAY",
    BPF_MAP_TYPE_PERCPU_HASH: "BPF_MAP_TYPE_PERCPU_HASH",
    BPF_MAP_TYPE_PERCPU_ARRAY: "BPF_MAP_TYPE_PERCPU_ARRAY",
    BPF_MAP_TYPE_STACK_TRACE: "BPF_MAP_TYPE_STACK_TRACE",
    BPF_MAP_TYPE_CGROUP_ARRAY: "BPF_MAP_TYPE_CGROUP_ARRAY",
    BPF_MAP_TYPE_LRU_HASH: "BPF_MAP_TYPE_LRU_HASH",
    BPF_MAP_TYPE_LRU_PERCPU_HASH: "BPF_MAP_TYPE_LRU_PERCPU_HASH",
    BPF_MAP_TYPE_RINGBUF: "BPF_MAP_TYPE_RINGBUF",
}
SMT_SECTION_PROGRAM_TYPE_PREFIXES = {
    "xdp": ("xdp", "xdp/", "xdp."),
    "tracepoint": ("tracepoint/", "tp/"),
    "sched_cls": ("classifier", "tc", "tc/", "sched_cls", "sched_cls/"),
    "kprobe": ("kprobe/", "kretprobe/"),
    "uprobe": ("uprobe/", "uretprobe/"),
}


@dataclass
class StageResult:
    name: str
    result: str
    reason: str = ""
    command: list[str] = field(default_factory=list)
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""


@dataclass
class ValidationResult:
    result: str
    stages: list[StageResult]

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, sort_keys=True)


@dataclass(frozen=True)
class SMTMapSpec:
    map_type: int
    key_size: int
    value_size: int
    max_entries: int
    map_flags: int = 0
    name: str | None = field(default=None, compare=False)

    def to_smt_line(self, index: int) -> str:
        return (
            f"map{index} {{ type = {self.map_type}, key_size = {self.key_size}, "
            f"value_size = {self.value_size}, max_entries = {self.max_entries}, "
            f"fd = {index} }}\n"
        )


@dataclass(frozen=True)
class MapRelocation:
    offset: int
    symbol: str = ""


@dataclass(frozen=True)
class BTFType:
    name: str
    kind: int
    type_id: int
    size: int
    members: tuple[tuple[str, int, int], ...] = ()
    array: tuple[int, int, int] | None = None
    datasec: tuple[tuple[int, int, int], ...] = ()


class UnsupportedMapTypeError(ValueError):
    pass


def validate_supported_map_type(map_type: int, location: str) -> None:
    if map_type not in SUPPORTED_SMT_MAP_TYPES:
        supported = ", ".join(
            f"{name}({value})" for value, name in SUPPORTED_SMT_MAP_TYPES.items()
        )
        raise UnsupportedMapTypeError(
            f"{location} has unsupported map type {map_type}; supported map types: {supported}"
        )


def map_type_allows_zero_key_value(map_type: int) -> bool:
    return map_type == BPF_MAP_TYPE_RINGBUF


def build_capabilities() -> dict[str, object]:
    return {
        "version": __version__,
        "result_model": {
            "values": [PASS, FAIL, UNKNOWN],
            "precedence": [FAIL, UNKNOWN, PASS],
        },
        "pass_rule": [
            "equivalence(old, new) PASS",
            "all configured rule commands PASS",
        ],
        "dependency_policy": {
            "smt": {
                "mode": "first_party",
                "path": "lib/ebpf_smt",
                "modernization": "project CMake build against system Z3",
            },
            "z3": {
                "mode": "system",
                "package": "libz3-dev",
                "default_submodule": False,
                "upstream_release_smoke": "make test-smt-z3-release",
                "upstream_release_version": "4.16.0",
            },
        },
        "equivalence_backends": {
            "identity": {
                "status": "stable",
                "scope": ["byte-identical object PASS", "non-identical object UNKNOWN"],
            },
            "smt": {
                "status": "experimental-supported-slice",
                "features": [
                    "raw .ins equivalence through smt_ebpf_equiv",
                    "ELF section extraction through llvm-objcopy or objcopy",
                    "old/new ELF section overrides",
                    "section-inferred program-type compatibility precheck",
                    "legacy SEC(\"maps\") struct bpf_map_def extraction",
                    "libbpf-style BTF .maps metadata extraction",
                    "named map ELF relocation patching for one or more maps",
                    "conservative UNKNOWN for malformed or unsupported BTF metadata",
                    "explicit SMT .maps and .desc overrides",
                    "explicit old/new SMT .desc compatibility precheck",
                    "generated empty map environment",
                    "XDP section prefix to packet-input desc inference",
                    "TC classifier section prefix to skb-input desc inference",
                    "constant-input desc generation for unknown sections",
                    "shared old/new SMT environment",
                    "system Z3 library integration",
                    "SMT/Z3 provenance reporting through smt_ebpf_equiv --version",
                ],
                "tested_positive_cases": [
                    "byte-identical programs",
                    "ALU rewrite",
                    "stack store/load rewrite",
                    "map update/lookup rewrite",
                    "map_update_elem BPF_NOEXIST/BPF_EXIST hash-map flag semantics",
                    "map_lookup_percpu_elem CPU-0 rewrite",
                    "map delete rewrite",
                    "array map lookup max_entries boundary",
                    "LRU hash map update/lookup rewrite",
                    "per-CPU map current-CPU-view update/lookup rewrite",
                    "packet byte read equivalence",
                    "get_prandom_u32 equivalence",
                    "ktime_get_ns symbolic-scalar equivalence",
                    "modern ktime helper symbolic-scalar equivalence",
                    "jiffies64 symbolic-scalar equivalence",
                    "get_retval cgroup symbolic-scalar equivalence",
                    "read-only scalar helper equivalence",
                    "get_netns_cookie original-ctx symbolic-scalar equivalence",
                    "get_hash_recalc original-skb-ctx symbolic-scalar equivalence",
                    "skb_load_bytes original-skb-ctx bounded packet-copy equivalence",
                    "skb_load_bytes_relative original-skb-ctx MAC-start bounded packet-copy equivalence",
                    "skb_store_bytes original-skb-ctx bounded packet-write equivalence",
                    "xdp_load_bytes original-XDP-ctx bounded packet-copy equivalence",
                    "xdp_store_bytes original-XDP-ctx bounded packet-write equivalence",
                    "TC/skb metadata helper original-skb-ctx symbolic-scalar equivalence",
                    "skb_ancestor_cgroup_id original-skb-ctx level-0 symbolic-scalar equivalence",
                    "sk_cgroup_id/sk_ancestor_cgroup_id original-sk-ctx symbolic-scalar equivalence",
                    "get_socket_cookie/get_socket_uid original-ctx symbolic-scalar equivalence",
                    "xdp_get_buff_len original-ctx symbolic-scalar equivalence",
                    "get_func_ip/get_attach_cookie original-ctx symbolic-scalar equivalence",
                    "get_func_arg original-ctx arg0 symbolic copy equivalence",
                    "get_func_ret original-ctx symbolic return-value copy equivalence",
                    "get_func_arg_cnt original-ctx symbolic-scalar equivalence",
                    "get_current_task symbolic-pointer equivalence",
                    "get_current_task_btf symbolic-pointer equivalence",
                    "get_current_ancestor_cgroup_id level-0 symbolic-scalar equivalence",
                    "get_current_comm static 1..16-byte buffer equivalence",
                    "probe_read helper variants modeled-memory copy equivalence",
                    "copy_from_user modeled-memory copy equivalence",
                    "probe_read_str helper variants bounded symbolic string-copy equivalence",
                    "get_stack original-ctx bounded symbolic stack-copy equivalence",
                    "get_branch_snapshot bounded symbolic branch-entry copy equivalence",
                    "read_branch_records original-ctx single-entry symbolic branch-record copy equivalence",
                    "get_ns_current_pid_tgid zero-namespace symbolic pid/tgid copy equivalence",
                    "get_stackid original-ctx stack-trace-map symbolic id equivalence",
                    "cgroup membership helper cgroup-array symbolic membership equivalence",
                    "tail_call prog-array dispatch equivalence",
                    "ringbuf_query ringbuf-map symbolic-snapshot equivalence",
                    "perf_event_read perf-event-array symbolic-counter equivalence",
                    "perf_event_read_value perf-event-array fixed bpf_perf_event_value symbolic-copy equivalence",
                    "perf_prog_read_value original-ctx fixed bpf_perf_event_value symbolic-copy equivalence",
                    "csum_diff zero-length seed identity and 4-byte modeled-memory diff equivalence",
                    "compiled real-app corpus",
                    "BTF-defined map update/lookup real-app corpus",
                    "BTF-defined array map update/lookup real-app corpus",
                    "BTF-defined two-map relocation real-app corpus",
                ],
                "tested_negative_cases": [
                    "different return constants",
                    "section-inferred program type mismatch",
                    "map update/lookup counterexample",
                    "legacy map metadata mismatch",
                    "program description metadata mismatch",
                    "different packet byte offsets",
                ],
                "tested_conservative_unknown_cases": [
                    "malformed BTF map metadata",
                    "unsupported map types outside modeled hash, array, LRU hash, per-CPU variants, stack-trace maps used by get_stackid, cgroup arrays used by cgroup membership helpers, prog arrays used by tail_call, ringbuf maps used by ringbuf_query, and perf-event arrays used by perf_event_read/read_value",
                    "unsupported map_update_elem flags outside BPF_ANY, BPF_NOEXIST, and BPF_EXIST",
                    "unsupported map_lookup_percpu_elem map types and CPU values outside the modeled subset",
                    "unsupported get_netns_cookie ctx arguments outside the modeled subset",
                    "unsupported get_hash_recalc ctx arguments outside the modeled subset",
                    "unsupported skb_load_bytes ctx, offset, or length outside the modeled subset",
                    "unsupported skb_load_bytes_relative ctx, offset, length, or start_header outside the modeled subset",
                    "unsupported skb_store_bytes ctx, offset, length, or flags outside the modeled subset",
                    "unsupported xdp_load_bytes ctx, offset, or length outside the modeled subset",
                    "unsupported xdp_store_bytes ctx, offset, or length outside the modeled subset",
                    "unsupported TC/skb metadata helper ctx arguments outside the modeled subset",
                    "unsupported skb_ancestor_cgroup_id ctx arguments or ancestor levels outside the modeled subset",
                    "unsupported sk_cgroup_id/sk_ancestor_cgroup_id ctx arguments or ancestor levels outside the modeled subset",
                    "unsupported get_socket_cookie/get_socket_uid ctx arguments outside the modeled subset",
                    "unsupported xdp_get_buff_len ctx arguments outside the modeled subset",
                    "unsupported get_func_ip/get_attach_cookie ctx arguments outside the modeled subset",
                    "unsupported get_func_arg ctx or argument indices outside the modeled subset",
                    "unsupported get_func_ret ctx arguments outside the modeled subset",
                    "unsupported get_func_arg_cnt ctx arguments outside the modeled subset",
                    "unsupported get_current_ancestor_cgroup_id levels outside the modeled subset",
                    "unsupported copy_from_user sizes outside the 4-byte modeled subset",
                    "unsupported probe_read_str sizes outside the 1..16-byte modeled subset",
                    "unsupported get_stack ctx, size, or flags outside the modeled subset",
                    "unsupported get_branch_snapshot size or flags outside the modeled subset",
                    "unsupported read_branch_records ctx, size, or flags outside the modeled subset",
                    "unsupported get_ns_current_pid_tgid dev, ino, or size outside the modeled subset",
                    "unsupported get_stackid ctx, map, or flags outside the modeled subset",
                    "unsupported cgroup membership helper ctx, map, or index outside the modeled subset",
                    "unsupported tail_call ctx, map, or index outside the modeled subset",
                    "unsupported ringbuf_query map types or flags outside the modeled subset",
                    "unsupported perf_event_read map types or flags outside the modeled subset",
                    "unsupported perf_event_read_value map types, flags, or sizes outside the modeled subset",
                    "unsupported perf_prog_read_value ctx arguments or sizes outside the modeled subset",
                    "unsupported csum_diff sizes outside static 0/4-byte modeled-memory buffers",
                    "unsupported helpers such as trace_printk or redirect",
                    "unsupported set_retval side-effect helper",
                ],
            },
        },
        "modeled_helpers": {
            "map_lookup_elem": {
                "status": "modeled",
                "notes": "hash lookup over generic key/value maps; array lookup uses u32 keys, fixed slots, and max_entries bounds",
            },
            "map_update_elem": {
                "status": "modeled",
                "notes": "hash update over generic key/value maps with statically visible BPF_ANY, BPF_NOEXIST, and BPF_EXIST flags; array update writes fixed in-bounds slots for BPF_ANY/BPF_EXIST, rejects BPF_NOEXIST, and fails out-of-bounds without mutation",
            },
            "map_delete_elem": {
                "status": "modeled",
                "notes": "hash delete over generic key/value maps; array delete returns EINVAL without mutation",
            },
            "map_lookup_percpu_elem": {
                "status": "modeled-subset",
                "notes": "per-CPU hash/array/LRU hash lookup for statically visible CPU 0, using the current-CPU map view; other CPU values and non-per-CPU maps return UNKNOWN",
            },
            "get_prandom_u32": {
                "status": "modeled",
                "notes": "symbolic 32-bit scalar return shared across old/new programs by call sequence",
            },
            "ktime_get_ns": {
                "status": "modeled",
                "notes": "symbolic 64-bit scalar return shared across old/new programs by call sequence; no monotonic-time ordering model yet",
            },
            "ktime_get_boot_ns": {
                "status": "modeled",
                "notes": "symbolic 64-bit scalar return shared across old/new programs by call sequence; no boot-time ordering model yet",
            },
            "ktime_get_coarse_ns": {
                "status": "modeled",
                "notes": "symbolic 64-bit scalar return shared across old/new programs by call sequence; no coarse-time granularity or ordering model yet",
            },
            "ktime_get_tai_ns": {
                "status": "modeled",
                "notes": "symbolic 64-bit scalar return shared across old/new programs by call sequence; no TAI clock-domain ordering model yet",
            },
            "get_smp_processor_id": {
                "status": "modeled",
                "notes": "symbolic 32-bit scalar return shared across old/new programs by call sequence; no CPU range model yet",
            },
            "get_current_pid_tgid": {
                "status": "modeled",
                "notes": "symbolic 64-bit scalar return shared across old/new programs by call sequence; no pid/tgid range model yet",
            },
            "get_current_uid_gid": {
                "status": "modeled",
                "notes": "symbolic 64-bit scalar return shared across old/new programs by call sequence; no uid/gid range model yet",
            },
            "get_current_comm": {
                "status": "modeled-subset",
                "notes": "writes statically visible 1..16-byte symbolic comm buffers shared across old/new programs by call sequence; dynamic or out-of-range sizes return UNKNOWN",
            },
            "get_current_task": {
                "status": "modeled",
                "notes": "symbolic 64-bit task pointer return shared across old/new programs by call sequence; no task lifetime, type, or dereference model yet",
            },
            "get_current_task_btf": {
                "status": "modeled",
                "notes": "symbolic 64-bit task pointer return shared across old/new programs by call sequence; no BTF task type, lifetime, or dereference model yet",
            },
            "probe_read": {
                "status": "modeled-subset",
                "notes": "probe_read, probe_read_user, and probe_read_kernel copy 4 bytes from modeled source memory to modeled destination memory when size is statically visible; other sizes and unmodeled unsafe pointers return UNKNOWN",
            },
            "copy_from_user": {
                "status": "modeled-subset",
                "notes": "copies 4 bytes from modeled source memory to modeled destination memory when size is statically visible; other sizes and unmodeled unsafe user pointers return UNKNOWN",
            },
            "probe_read_str": {
                "status": "modeled-subset",
                "notes": "probe_read_str, probe_read_user_str, and probe_read_kernel_str write statically visible 1..16-byte destination buffers with shared symbolic bytes and a shared symbolic signed 64-bit return; source string contents, NUL termination, and exact return-length/error coupling are not modeled",
            },
            "get_stack": {
                "status": "modeled-subset",
                "notes": "writes statically visible 1..16-byte stack buffers for original ctx arguments and flags=0 with shared symbolic bytes and a shared symbolic signed 64-bit return; exact stack contents, flags, and return-length/error coupling are not modeled",
            },
            "get_branch_snapshot": {
                "status": "modeled-subset",
                "notes": "writes statically visible 1..16-byte branch-entry buffers for flags=0 with shared symbolic bytes and a shared symbolic signed 64-bit return; exact branch records, hardware availability, and return-length/error coupling are not modeled",
            },
            "read_branch_records": {
                "status": "modeled-subset",
                "notes": "writes one statically visible 24-byte perf branch entry for original ctx arguments and flags=0 with shared symbolic bytes and a shared symbolic signed 64-bit return; exact branch records, record counts, hardware availability, size-query flags, and return-length/error coupling are not modeled",
            },
            "get_ns_current_pid_tgid": {
                "status": "modeled-subset",
                "notes": "for statically visible dev=0, ino=0, and 8-byte bpf_pidns_info destinations, writes symbolic pid/tgid u32 values shared across old/new programs by call sequence and returns 0; namespace lookup failures, nonzero dev/ino, dynamic args, other sizes, exact pid/tgid ranges, and exact return/error coupling are not modeled",
            },
            "get_stackid": {
                "status": "modeled-subset",
                "notes": "returns a shared symbolic signed 64-bit stack id/error for original ctx arguments, statically visible BPF_MAP_TYPE_STACK_TRACE maps, and flags=0; stack trace contents, nonzero flags, and map entry side effects are not modeled",
            },
            "skb_under_cgroup": {
                "status": "modeled-subset",
                "notes": "returns a shared symbolic signed 64-bit membership/error result for original skb context arguments, statically visible BPF_MAP_TYPE_CGROUP_ARRAY maps, and statically visible in-bounds indexes; cgroup membership state, dynamic indexes, map contents, and exact return/error coupling are not modeled",
            },
            "current_task_under_cgroup": {
                "status": "modeled-subset",
                "notes": "returns a shared symbolic signed 64-bit membership/error result for statically visible BPF_MAP_TYPE_CGROUP_ARRAY maps and statically visible in-bounds indexes; cgroup membership state, dynamic indexes, map contents, and exact return/error coupling are not modeled",
            },
            "tail_call": {
                "status": "modeled-subset",
                "notes": "models observable successful dispatch requests for original ctx arguments, statically visible BPF_MAP_TYPE_PROG_ARRAY maps, and statically visible in-bounds indexes; callee execution, target program slot availability, failed-call continuation, dynamic indexes, and tail-call depth are not modeled",
            },
            "ringbuf_query": {
                "status": "modeled-subset",
                "notes": "symbolic 64-bit snapshot return for statically visible BPF_MAP_TYPE_RINGBUF maps and constant BPF_RB_* query flags; ringbuf contents, producer/consumer ordering, output/reserve/submit/discard side effects, and invalid flags are not modeled",
            },
            "perf_event_read": {
                "status": "modeled-subset",
                "notes": "symbolic 64-bit counter/error return for statically visible BPF_MAP_TYPE_PERF_EVENT_ARRAY maps and constant in-bounds index or BPF_F_CURRENT_CPU flags; exact counter values, ABI error/counter coupling, and perf_event_output side effects are not modeled",
            },
            "perf_event_read_value": {
                "status": "modeled-subset",
                "notes": "writes one statically visible 24-byte bpf_perf_event_value for statically visible BPF_MAP_TYPE_PERF_EVENT_ARRAY maps and constant in-bounds index or BPF_F_CURRENT_CPU flags, then returns 0; exact counter/enabled/running values, ABI error coupling, dynamic sizes, and perf_event_output side effects are not modeled",
            },
            "perf_prog_read_value": {
                "status": "modeled-subset",
                "notes": "writes one statically visible 24-byte bpf_perf_event_value for original perf-event ctx arguments, then returns 0; exact counter/enabled/running values, ABI error coupling, modified ctx arguments, and dynamic sizes are not modeled",
            },
            "csum_diff": {
                "status": "modeled-subset",
                "notes": "models the zero-length identity case and static 4-byte from/to modeled-memory buffers in the verifier checksum-diff model; other sizes, dynamic sizes, wider checksum arithmetic, folding/carry details, and source pointers outside modeled memory return UNKNOWN",
            },
            "get_numa_node_id": {
                "status": "modeled",
                "notes": "symbolic 32-bit scalar return shared across old/new programs by call sequence; no NUMA range model yet",
            },
            "get_current_cgroup_id": {
                "status": "modeled",
                "notes": "symbolic 64-bit scalar return shared across old/new programs by call sequence; no cgroup lifetime model yet",
            },
            "get_cgroup_classid": {
                "status": "modeled-subset",
                "notes": "symbolic 32-bit scalar return for original skb context arguments shared across old/new programs by call sequence; modified ctx arguments return UNKNOWN",
            },
            "get_route_realm": {
                "status": "modeled-subset",
                "notes": "symbolic 32-bit scalar return for original skb context arguments shared across old/new programs by call sequence; modified ctx arguments return UNKNOWN",
            },
            "get_netns_cookie": {
                "status": "modeled-subset",
                "notes": "symbolic 64-bit scalar return for original context arguments shared across old/new programs by call sequence; modified ctx arguments return UNKNOWN",
            },
            "get_hash_recalc": {
                "status": "modeled-subset",
                "notes": "symbolic 32-bit scalar return for original skb context arguments shared across old/new programs by call sequence; modified ctx arguments return UNKNOWN",
            },
            "skb_load_bytes": {
                "status": "modeled-subset",
                "notes": "success-only packet copy for original skb context arguments with statically visible packet offset and 1..16-byte length inside the modeled packet; modified ctx, dynamic args, out-of-range copies, and skb metadata side effects return UNKNOWN",
            },
            "skb_load_bytes_relative": {
                "status": "modeled-subset",
                "notes": "success-only packet copy for original skb context arguments with BPF_HDR_START_MAC, statically visible packet offset, and 1..16-byte length inside the modeled packet; BPF_HDR_START_NET, modified ctx, dynamic args, and out-of-range copies return UNKNOWN",
            },
            "skb_store_bytes": {
                "status": "modeled-subset",
                "notes": "success-only packet write for original skb context arguments with statically visible packet offset, 1..16-byte length inside the modeled packet, modeled source pointer, and flags 0; modified ctx, dynamic args, nonzero flags, out-of-range writes, and skb metadata/checksum side effects return UNKNOWN",
            },
            "xdp_load_bytes": {
                "status": "modeled-subset",
                "notes": "success-only packet copy for original XDP context arguments with statically visible packet offset and 1..16-byte length inside the modeled packet; modified ctx, dynamic args, and out-of-range copies return UNKNOWN",
            },
            "xdp_store_bytes": {
                "status": "modeled-subset",
                "notes": "success-only packet write for original XDP context arguments with statically visible packet offset, 1..16-byte length inside the modeled packet, and modeled source pointer; modified ctx, dynamic args, and out-of-range writes return UNKNOWN",
            },
            "get_socket_cookie": {
                "status": "modeled-subset",
                "notes": "symbolic 64-bit scalar return for original context arguments shared across old/new programs by call sequence; modified ctx arguments return UNKNOWN",
            },
            "get_socket_uid": {
                "status": "modeled-subset",
                "notes": "symbolic 32-bit scalar return for original context arguments shared across old/new programs by call sequence; modified ctx arguments return UNKNOWN",
            },
            "xdp_get_buff_len": {
                "status": "modeled-subset",
                "notes": "symbolic 64-bit scalar return for original XDP context arguments shared across old/new programs by call sequence; modified ctx arguments return UNKNOWN and packet length/data_end relations are not modeled",
            },
            "skb_cgroup_id": {
                "status": "modeled-subset",
                "notes": "symbolic 64-bit scalar return for original skb context arguments shared across old/new programs by call sequence; modified ctx arguments return UNKNOWN",
            },
            "skb_ancestor_cgroup_id": {
                "status": "modeled-subset",
                "notes": "symbolic 64-bit scalar return for original skb context arguments with statically visible ancestor_level 0 shared across old/new programs by call sequence; modified ctx arguments or other levels return UNKNOWN",
            },
            "skb_cgroup_classid": {
                "status": "modeled-subset",
                "notes": "symbolic 32-bit scalar return for original skb context arguments shared across old/new programs by call sequence; modified ctx arguments return UNKNOWN",
            },
            "sk_cgroup_id": {
                "status": "modeled-subset",
                "notes": "symbolic 64-bit scalar return for original socket context arguments shared across old/new programs by call sequence; modified ctx arguments return UNKNOWN",
            },
            "sk_ancestor_cgroup_id": {
                "status": "modeled-subset",
                "notes": "symbolic 64-bit scalar return for original socket context arguments with statically visible ancestor_level 0 shared across old/new programs by call sequence; modified ctx arguments or other levels return UNKNOWN",
            },
            "get_func_ip": {
                "status": "modeled-subset",
                "notes": "symbolic 64-bit scalar return for original tracing context arguments shared across old/new programs by call sequence; modified ctx arguments return UNKNOWN",
            },
            "get_attach_cookie": {
                "status": "modeled-subset",
                "notes": "symbolic 64-bit scalar return for original tracing context arguments shared across old/new programs by call sequence; modified ctx arguments return UNKNOWN",
            },
            "get_func_arg": {
                "status": "modeled-subset",
                "notes": "writes a symbolic traced-function argument 0 value into an 8-byte modeled destination for original tracing context arguments and returns 0; modified ctx arguments, dynamic or nonzero argument indices, destination pointers outside modeled memory, exact argument values, exact return/error coupling, and fentry/fexit attach metadata are not modeled",
            },
            "get_func_ret": {
                "status": "modeled-subset",
                "notes": "writes a symbolic traced-function return value into an 8-byte modeled destination for original tracing context arguments and returns 0; modified ctx arguments, destination pointers outside modeled memory, exact return/error coupling, and fentry/fexit attach metadata are not modeled",
            },
            "get_func_arg_cnt": {
                "status": "modeled-subset",
                "notes": "symbolic 64-bit scalar return for original tracing context arguments shared across old/new programs by call sequence; modified ctx arguments return UNKNOWN and exact argument-count range constraints are not modeled",
            },
            "get_current_ancestor_cgroup_id": {
                "status": "modeled-subset",
                "notes": "symbolic 64-bit scalar return for statically visible ancestor_level 0 shared across old/new programs by call sequence; other levels return UNKNOWN",
            },
            "jiffies64": {
                "status": "modeled",
                "notes": "symbolic 64-bit scalar return shared across old/new programs by call sequence; no monotonic counter ordering model yet",
            },
            "get_retval": {
                "status": "modeled-subset",
                "notes": "symbolic cgroup return value shared across old/new programs by call sequence; exact signed 32-bit range, stability across calls, and set_retval side effects are not modeled",
            },
        },
        "modeled_maps": {
            "legacy_bpf_map_def": {
                "status": "modeled",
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
                    "BPF_MAP_TYPE_RINGBUF",
                ],
                "semantics": {
                    "BPF_MAP_TYPE_HASH": "generic key/value lookup, update, and delete",
                    "BPF_MAP_TYPE_ARRAY": "u32 key fixed-slot lookup/update with max_entries bounds; delete fails without mutation",
                    "BPF_MAP_TYPE_PROG_ARRAY": "metadata-only support for bpf_tail_call dispatch decisions; ordinary key/value helpers and callee execution are not modeled",
                    "BPF_MAP_TYPE_PERF_EVENT_ARRAY": "metadata-only support for bpf_perf_event_read and bpf_perf_event_read_value; perf_event_output and ordinary key/value helpers are not modeled",
                    "BPF_MAP_TYPE_PERCPU_HASH": "current-CPU key/value lookup, update, delete, and map_lookup_percpu_elem CPU-0 lookup using the hash-compatible model; cross-CPU copies are not modeled",
                    "BPF_MAP_TYPE_PERCPU_ARRAY": "current-CPU u32-key fixed-slot lookup/update and map_lookup_percpu_elem CPU-0 lookup using the array-compatible model; cross-CPU copies are not modeled",
                    "BPF_MAP_TYPE_STACK_TRACE": "metadata-only support for bpf_get_stackid; ordinary lookup/update/delete helpers are not modeled on stack-trace maps",
                    "BPF_MAP_TYPE_CGROUP_ARRAY": "metadata-only support for bpf_skb_under_cgroup and bpf_current_task_under_cgroup; ordinary lookup/update/delete helpers are not modeled on cgroup-array maps",
                    "BPF_MAP_TYPE_LRU_HASH": "hash-compatible key/value lookup, update, and delete; LRU eviction and capacity are not modeled",
                    "BPF_MAP_TYPE_LRU_PERCPU_HASH": "current-CPU hash-compatible lookup, update, delete, and map_lookup_percpu_elem CPU-0 lookup; cross-CPU copies, LRU eviction, and capacity are not modeled",
                    "BPF_MAP_TYPE_RINGBUF": "metadata-only support for bpf_ringbuf_query; ringbuf output/reserve/submit/discard and ordinary key/value helpers are not modeled",
                },
            },
            "btf_defined_maps": {
                "status": "modeled-subset",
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
                    "BPF_MAP_TYPE_RINGBUF",
                ],
                "reason": "libbpf __uint/__type definitions for hash maps, hash-compatible LRU hash maps, u32-key fixed-slot array maps, per-CPU variants modeled as current-CPU views, stack-trace maps for bpf_get_stackid metadata, cgroup arrays for cgroup membership helper metadata, prog arrays for bpf_tail_call metadata, ringbuf maps for bpf_ringbuf_query metadata, and perf-event arrays for bpf_perf_event_read/read_value metadata; map-in-map and other special map semantics are not modeled",
            },
        },
        "test_gates": {
            "default": "make test",
            "real_app_corpus": "make test-corpus",
            "python_coverage": "make test-python-coverage",
            "z3_release": "make test-smt-z3-release",
        },
        "custom_rules": {
            "interface": "--rule-command",
            "scope": (
                "optional post-equivalence checks with placeholders for old/new "
                "objects and selected sections"
            ),
            "exit_codes": {"0": PASS, "1": FAIL, "2": UNKNOWN},
        },
        "known_gaps": [
            "BTF map forms beyond libbpf __uint/__type metadata",
            "map types beyond hash, array, LRU hash, per-CPU hash/array/LRU hash maps, stack-trace maps used by get_stackid, cgroup arrays used by cgroup membership helpers, prog arrays used by tail_call, ringbuf maps used by ringbuf_query, and perf-event arrays used by perf_event_read/read_value",
            "hash max_entries capacity, LRU eviction policy, per-CPU cross-CPU copies, map_lookup_percpu_elem CPU values other than 0, and dynamic or unsupported map_update_elem flags",
            "CO-RE relocation modeling",
            "automatic loader/BTF program/context metadata extraction beyond section-prefix inference",
            "helper side effects beyond map writes, tail_call dispatch exits, get_current_comm, bounded probe_read/copy_from_user copies, skb_load_bytes/skb_load_bytes_relative/xdp_load_bytes packet copies, skb_store_bytes/xdp_store_bytes packet writes, bounded probe_read_str/get_stack/get_branch_snapshot/read_branch_records/get_ns_current_pid_tgid/get_func_arg/get_func_ret/perf_event_read_value/perf_prog_read_value symbolic writes, get_stackid symbolic ids, cgroup membership symbolic results, ringbuf_query symbolic snapshots, perf_event_read symbolic counters, and csum_diff zero-length plus 4-byte modeled-memory diff",
            "helper coverage beyond map lookup/update/delete, tail_call prog-array dispatch exits, bounded probe_read/copy_from_user/probe_read_str/get_stack/get_branch_snapshot/read_branch_records/get_ns_current_pid_tgid/get_func_arg/get_func_ret/perf_event_read_value/perf_prog_read_value copies, get_stackid stack-trace-map ids, cgroup membership cgroup-array results, ringbuf_query ringbuf snapshots, perf_event_read perf-event-array counters, csum_diff zero-length plus 4-byte modeled-memory diff, skb_load_bytes/skb_load_bytes_relative/xdp_load_bytes packet copies, skb_store_bytes/xdp_store_bytes packet writes, and symbolic scalar helpers",
            "helper-specific monotonic, range, and stability constraints for symbolic scalar helpers",
            "bpf_get_netns_cookie arguments other than the original context",
            "bpf_get_hash_recalc arguments other than the original skb context",
            "bpf_skb_load_bytes modified skb contexts, dynamic offsets or lengths, lengths outside 1..16 bytes, and out-of-modeled-packet ranges",
            "bpf_skb_load_bytes_relative modified skb contexts, dynamic offsets or lengths, lengths outside 1..16 bytes, start_header values other than BPF_HDR_START_MAC, and out-of-modeled-packet ranges",
            "bpf_skb_store_bytes modified skb contexts, dynamic offsets or lengths, lengths outside 1..16 bytes, nonzero flags, out-of-modeled-packet ranges, source pointers outside modeled memory, and skb metadata/checksum side effects",
            "bpf_xdp_load_bytes modified XDP contexts, dynamic offsets or lengths, lengths outside 1..16 bytes, and out-of-modeled-packet ranges",
            "bpf_xdp_store_bytes modified XDP contexts, dynamic offsets or lengths, lengths outside 1..16 bytes, out-of-modeled-packet ranges, and source pointers outside modeled memory",
            "TC/skb metadata helper arguments other than the original skb context",
            "bpf_skb_ancestor_cgroup_id arguments other than the original skb context or ancestor levels other than 0",
            "bpf_sk_cgroup_id arguments other than the original socket context",
            "bpf_sk_ancestor_cgroup_id arguments other than the original socket context or ancestor levels other than 0",
            "bpf_get_socket_cookie and bpf_get_socket_uid arguments other than the original context",
            "bpf_xdp_get_buff_len arguments other than the original XDP context",
            "xdp_get_buff_len packet-length range and data/data_end relation constraints",
            "bpf_get_func_ip, bpf_get_attach_cookie, and bpf_get_func_arg_cnt arguments other than the original context",
            "bpf_get_func_arg arguments other than the original context, argument indices other than constant 0, destination pointers outside modeled memory, exact argument values, exact return/error coupling, and fentry/fexit attach metadata",
            "bpf_get_func_ret arguments other than the original context, destination pointers outside modeled memory, exact return/error coupling, and fentry/fexit attach metadata",
            "bpf_get_retval exact signed 32-bit range, stability across repeated calls, and bpf_set_retval side effects",
            "bpf_get_current_ancestor_cgroup_id levels other than 0",
            "task pointer lifetime, type, and dereference constraints for get_current_task and get_current_task_btf",
            "bpf_get_current_comm dynamic sizes or static sizes outside 1..16 bytes",
            "bpf_probe_read sizes other than 4 bytes and source pointers outside modeled memory",
            "bpf_copy_from_user sizes other than 4 bytes and source pointers outside modeled memory",
            "bpf_probe_read_str source bytes, NUL-termination, exact return length/error coupling, and sizes outside 1..16 bytes",
            "bpf_get_stack arguments other than the original context, flags other than 0, stack bytes, exact return length/error coupling, and sizes outside 1..16 bytes",
            "bpf_get_branch_snapshot flags other than 0, exact branch records, hardware availability, exact return length/error coupling, and sizes outside 1..16 bytes",
            "bpf_read_branch_records arguments other than the original perf event context, flags other than 0, exact branch records, hardware availability, size-query flags, exact return length/error coupling, and sizes other than one 24-byte entry",
            "bpf_get_ns_current_pid_tgid dev/ino values other than static 0, sizes other than static 8-byte bpf_pidns_info, destination pointers outside modeled memory, exact pid/tgid ranges, namespace lookup failures, and exact return/error coupling",
            "bpf_get_stackid arguments other than the original context, map types other than BPF_MAP_TYPE_STACK_TRACE, flags other than 0, stack trace contents, and exact return id/error coupling",
            "bpf_skb_under_cgroup arguments other than the original skb context, map types other than BPF_MAP_TYPE_CGROUP_ARRAY, dynamic or out-of-bounds indexes, cgroup membership state, and exact return/error coupling",
            "bpf_current_task_under_cgroup map types other than BPF_MAP_TYPE_CGROUP_ARRAY, dynamic or out-of-bounds indexes, cgroup membership state, and exact return/error coupling",
            "bpf_tail_call arguments other than the original context, map types other than BPF_MAP_TYPE_PROG_ARRAY, dynamic or out-of-bounds indexes, callee execution, target program slot availability, failed-call continuation, and tail-call depth limits",
            "bpf_ringbuf_query flags outside BPF_RB_AVAIL_DATA/BPF_RB_RING_SIZE/BPF_RB_CONS_POS/BPF_RB_PROD_POS, exact snapshot values, producer/consumer ordering, and ringbuf output/reserve/submit/discard side effects",
            "bpf_perf_event_read map types other than BPF_MAP_TYPE_PERF_EVENT_ARRAY, flags outside in-bounds indices or BPF_F_CURRENT_CPU, exact counter values, and ABI error/counter coupling",
            "bpf_perf_event_read_value map types other than BPF_MAP_TYPE_PERF_EVENT_ARRAY, flags outside in-bounds indices or BPF_F_CURRENT_CPU, sizes other than static 24-byte bpf_perf_event_value, destination pointers outside modeled memory, exact counter/enabled/running values, and ABI error coupling",
            "bpf_perf_prog_read_value arguments other than the original perf event context, sizes other than static 24-byte bpf_perf_event_value, destination pointers outside modeled memory, exact counter/enabled/running values, and ABI error coupling",
            "bpf_csum_diff sizes other than static 0 or 4 bytes, dynamic sizes, wider checksum arithmetic, folding/carry details, and source pointers outside modeled memory",
            "exact array update errno values",
            "mutable global equivalence",
            "ringbuf output/reserve/submit/discard and perf_event_output side effects",
            "atomicity-preservation structural checks",
            "counterexample minimization",
        ],
        "docs": {
            "dependency_policy": "docs/dependency-policy.md",
            "backend_contract": "docs/backend-contract.md",
            "test_plan": "docs/test-plan.md",
        },
    }


def capabilities(args: argparse.Namespace) -> int:
    data = build_capabilities()
    if args.output == "json":
        print(json.dumps(data, indent=2, sort_keys=True))
    else:
        dependencies = data["dependency_policy"]
        backends = data["equivalence_backends"]
        print(f"ebpf-tv {data['version']}")
        print("PASS rule: equivalence PASS AND all configured rule commands PASS")
        print(
            "Dependencies: "
            f"SMT={dependencies['smt']['mode']}, "
            f"Z3={dependencies['z3']['mode']}"
        )
        print("Equivalence backends:")
        for name, backend in backends.items():
            print(f"  {name}: {backend['status']}")
        print("Known gaps:")
        for gap in data["known_gaps"]:
            print(f"  - {gap}")
    return 0


def emit_validation_result(result: ValidationResult, output: str) -> None:
    if output == "json":
        print(result.to_json())
    else:
        print(result.result)
        for stage in result.stages:
            suffix = f" ({stage.reason})" if stage.reason else ""
            detail = (
                f": {stage.stdout}"
                if stage.stdout and "\n" not in stage.stdout
                else ""
            )
            print(f"{stage.name}: {stage.result}{suffix}{detail}")


def run_command(command: list[str], timeout: int) -> StageResult:
    try:
        completed = subprocess.run(
            command,
            check=False,
            text=True,
            capture_output=True,
            timeout=timeout,
        )
    except FileNotFoundError:
        return StageResult(
            name="command",
            result=UNKNOWN,
            reason="tool_not_found",
            command=command,
        )
    except subprocess.TimeoutExpired as exc:
        return StageResult(
            name="command",
            result=UNKNOWN,
            reason="timeout",
            command=command,
            stdout=exc.stdout or "",
            stderr=exc.stderr or "",
        )

    return StageResult(
        name="command",
        result=PASS if completed.returncode == 0 else FAIL,
        command=command,
        exit_code=completed.returncode,
        stdout=completed.stdout,
        stderr=completed.stderr,
    )


def resolve_tool(tool: str) -> str | None:
    if os.path.sep in tool:
        return tool if os.access(tool, os.X_OK) else None
    return shutil.which(tool)


def resolve_objcopy(tool: str) -> str | None:
    if tool != "auto":
        return resolve_tool(tool)
    return shutil.which("llvm-objcopy") or shutil.which("objcopy")


def resolve_readelf(tool: str) -> str | None:
    if tool != "auto":
        return resolve_tool(tool)
    return shutil.which("llvm-readelf") or shutil.which("readelf")


def locate_tool_stage(
    name: str,
    configured_tool: str,
    resolved_tool: str | None,
    found_reason: str,
    missing_reason: str,
) -> StageResult:
    if resolved_tool:
        return StageResult(
            name=name,
            result=PASS,
            reason=found_reason,
            command=[configured_tool],
            stdout=resolved_tool,
        )
    return StageResult(
        name=name,
        result=UNKNOWN,
        reason=missing_reason,
        command=[configured_tool],
    )


def diagnose_smt_equiv(smt_equiv: str, timeout: int) -> StageResult:
    tool = resolve_tool(smt_equiv)
    if tool is None:
        return StageResult(
            name="doctor_smt_equiv",
            result=UNKNOWN,
            reason="smt_equiv_not_found",
            command=[smt_equiv],
        )

    stage = run_command([tool, "--version"], timeout)
    stage.name = "doctor_smt_equiv"
    if stage.exit_code == 0:
        try:
            json.loads(stage.stdout)
        except json.JSONDecodeError:
            stage.result = UNKNOWN
            stage.reason = "smt_equiv_version_unrecognized"
        else:
            stage.result = PASS
            stage.reason = "smt_equiv_version"
    elif stage.result == FAIL:
        stage.result = UNKNOWN
        stage.reason = "smt_equiv_version_failed"
    return stage


def run_readelf_relocations(
    name: str,
    obj: Path,
    section: str,
    readelf_bin: str,
    timeout: int,
) -> tuple[StageResult, list[MapRelocation]]:
    tool = resolve_readelf(readelf_bin)
    if tool is None:
        return (
            StageResult(name=name, result=PASS, reason="readelf_not_found"),
            [],
        )

    stage = run_command([tool, "-r", str(obj)], timeout)
    stage.name = name
    if stage.exit_code != 0:
        stage.result = PASS
        stage.reason = "relocation_read_failed"
        stage.stdout = json.dumps({"section": section, "offsets": []}, sort_keys=True)
        return stage, []

    relocations: list[MapRelocation] = []
    matching_section = False
    section_names = {f".rel{section}", f".rel.{section}"}
    for line in stage.stdout.splitlines():
        if line.startswith("Relocation section"):
            parts = line.split("'", 2)
            reloc_section = parts[1] if len(parts) >= 2 else ""
            matching_section = reloc_section in section_names
            continue
        if not matching_section or "R_BPF_64_64" not in line:
            continue
        match = re.match(r"\s*([0-9a-fA-F]+)\s+", line)
        if match:
            parts = line.split()
            symbol = ""
            try:
                type_index = parts.index("R_BPF_64_64")
            except ValueError:
                type_index = -1
            if type_index >= 0 and len(parts) > type_index + 2:
                symbol = parts[type_index + 2]
            relocations.append(MapRelocation(int(match.group(1), 16), symbol))

    stage.result = PASS
    stage.reason = (
        "map_relocations_found" if relocations else "map_relocations_not_found"
    )
    stage.stdout = json.dumps(
        {
            "section": section,
            "relocations": [asdict(relocation) for relocation in relocations],
        },
        sort_keys=True,
    )
    return stage, relocations


def patch_single_map_lddw_relocations(insn_path: Path, offsets: list[int]) -> StageResult:
    stage = patch_map_lddw_relocations(
        insn_path,
        [MapRelocation(offset) for offset in offsets],
        {},
        map_count=1,
    )
    if stage.reason == "map_relocations_patched":
        stage.reason = "single_map_relocations_patched"
    return stage


def patch_map_lddw_relocations(
    insn_path: Path,
    relocations: list[MapRelocation],
    map_id_by_name: dict[str, int],
    map_count: int,
) -> StageResult:
    if not relocations:
        return StageResult(
            name="smt_map_relocations",
            result=PASS,
            reason="map_relocations_not_needed",
        )

    data = bytearray(insn_path.read_bytes())
    patched: list[dict[str, object]] = []
    for relocation in relocations:
        offset = relocation.offset
        if offset < 0 or offset + 16 > len(data):
            return StageResult(
                name="smt_map_relocations",
                result=UNKNOWN,
                reason="map_relocation_out_of_range",
            )
        if data[offset] != BPF_LDDW:
            return StageResult(
                name="smt_map_relocations",
                result=UNKNOWN,
                reason="map_relocation_not_lddw",
            )
        if relocation.symbol:
            if relocation.symbol in map_id_by_name:
                map_id = map_id_by_name[relocation.symbol]
            elif map_count == 1:
                map_id = 0
            else:
                return StageResult(
                    name="smt_map_relocations",
                    result=UNKNOWN,
                    reason="map_relocation_symbol_unmapped",
                    stderr=relocation.symbol,
                )
        elif map_count == 1:
            map_id = 0
        else:
            return StageResult(
                name="smt_map_relocations",
                result=UNKNOWN,
                reason="map_relocation_symbol_missing",
            )
        data[offset + 1] = (data[offset + 1] & 0x0F) | 0x10
        data[offset + 4 : offset + 8] = map_id.to_bytes(4, "little", signed=True)
        data[offset + 8 : offset + 16] = b"\x00" * 8
        patched.append(
            {"offset": offset, "symbol": relocation.symbol, "map_id": map_id}
        )

    insn_path.write_bytes(data)
    return StageResult(
        name="smt_map_relocations",
        result=PASS,
        reason="map_relocations_patched",
        stdout=json.dumps({"patched": patched}, sort_keys=True),
    )


def infer_smt_input_type(section: str) -> str:
    normalized = section.lower()
    if normalized == "xdp" or normalized.startswith(SMT_XDP_SECTION_PREFIXES):
        return "pkt"
    if infer_section_program_type(section) == "sched_cls":
        return "skb"
    return "constant"


def infer_section_program_type(section: str) -> str:
    normalized = section.lower()
    for program_type, prefixes in SMT_SECTION_PROGRAM_TYPE_PREFIXES.items():
        for prefix in prefixes:
            if normalized == prefix or (
                prefix.endswith(("/", ".")) and normalized.startswith(prefix)
            ):
                return program_type
    return "unknown"


def compare_section_program_types(
    old_section: str, new_section: str, require_known: bool
) -> StageResult:
    old_type = infer_section_program_type(old_section)
    new_type = infer_section_program_type(new_section)
    stdout = json.dumps(
        {
            "old_section": old_section,
            "new_section": new_section,
            "old_program_type": old_type,
            "new_program_type": new_type,
        },
        sort_keys=True,
    )
    if (old_type == "unknown" or new_type == "unknown") and require_known:
        return StageResult(
            name="smt_program_type",
            result=UNKNOWN,
            reason="program_type_unknown",
            stdout=stdout,
        )
    if old_type != new_type:
        return StageResult(
            name="smt_program_type",
            result=FAIL,
            reason="program_type_mismatch",
            stdout=stdout,
        )
    return StageResult(
        name="smt_program_type",
        result=PASS,
        reason=(
            "program_type_compatible"
            if old_type == new_type
            else "program_type_not_inferred"
        ),
        stdout=stdout,
    )


def resolve_smt_desc_inputs(
    section: str,
    requested_input_type: str,
    requested_max_pkt_size: int,
) -> tuple[str, int]:
    input_type = (
        infer_smt_input_type(section)
        if requested_input_type == "auto"
        else requested_input_type
    )
    max_pkt_size = requested_max_pkt_size
    if input_type in SMT_PACKET_INPUT_TYPES and max_pkt_size <= 0:
        max_pkt_size = SMT_DEFAULT_PACKET_SIZE
    return input_type, max_pkt_size


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_identity_equivalence(old: Path, new: Path) -> StageResult:
    if sha256(old) == sha256(new):
        return StageResult(
            name="equivalence",
            result=PASS,
            reason="byte_identical",
        )
    return StageResult(
        name="equivalence",
        result=UNKNOWN,
        reason="non_identical_requires_equivalence_backend",
    )


def run_rule_command(
    index: int,
    old: Path,
    new: Path,
    section: str,
    old_section: str,
    new_section: str,
    function: str | None,
    command_template: str,
    timeout: int,
) -> StageResult:
    try:
        command_parts = shlex.split(command_template)
    except ValueError as error:
        return StageResult(
            name=f"rule_{index}",
            result=FAIL,
            reason="rule_command_invalid",
            stderr=str(error),
        )
    if not command_parts:
        return StageResult(
            name=f"rule_{index}",
            result=FAIL,
            reason="rule_command_empty",
        )
    replacements = {
        "{old}": str(old),
        "{new}": str(new),
        "{section}": section,
        "{old_section}": old_section,
        "{new_section}": new_section,
        "{function}": function or "",
    }
    command: list[str] = []
    for part in command_parts:
        expanded = part
        for placeholder, value in replacements.items():
            expanded = expanded.replace(placeholder, value)
        command.append(expanded)
    stage = run_command(command, timeout)
    stage.name = f"rule_{index}"
    if stage.exit_code == 0:
        stage.result = PASS
        stage.reason = "rule_pass"
    elif stage.exit_code == 1:
        stage.result = FAIL
        stage.reason = "rule_fail"
    elif stage.exit_code == 2:
        stage.result = UNKNOWN
        stage.reason = "rule_unknown"
    elif stage.result == FAIL:
        stage.result = UNKNOWN
        stage.reason = "rule_error"
    return stage


def run_objcopy_dump_section(
    name: str,
    obj: Path,
    section: str,
    output: Path,
    objcopy_bin: str,
    timeout: int,
) -> StageResult:
    tool = resolve_objcopy(objcopy_bin)
    if tool is None:
        return StageResult(name=name, result=UNKNOWN, reason="objcopy_not_found")

    stage = run_command(
        [tool, f"--dump-section={section}={output}", str(obj)],
        timeout,
    )
    stage.name = name
    if stage.exit_code == 0 and output.exists() and output.stat().st_size > 0:
        stage.result = PASS
        stage.reason = "section_extracted"
    elif stage.exit_code == 0:
        stage.result = UNKNOWN
        stage.reason = "empty_or_missing_section_dump"
    else:
        stage.result = UNKNOWN
        stage.reason = "section_extract_failed"
    return stage


def parse_legacy_map_section(data: bytes) -> list[SMTMapSpec]:
    if not data:
        return []
    if len(data) % BPF_MAP_DEF_RECORD_SIZE != 0:
        raise ValueError(
            f"legacy maps section size {len(data)} is not a multiple of "
            f"{BPF_MAP_DEF_RECORD_SIZE}"
        )

    maps: list[SMTMapSpec] = []
    for offset in range(0, len(data), BPF_MAP_DEF_RECORD_SIZE):
        map_type, key_size, value_size, max_entries, map_flags = struct.unpack_from(
            "<IIIII", data, offset
        )
        if map_type == 0 or max_entries == 0:
            raise ValueError(f"legacy map record at offset {offset} has zero fields")
        validate_supported_map_type(map_type, f"legacy map record at offset {offset}")
        if (
            not map_type_allows_zero_key_value(map_type)
            and (key_size == 0 or value_size == 0)
        ):
            raise ValueError(f"legacy map record at offset {offset} has zero fields")
        maps.append(SMTMapSpec(map_type, key_size, value_size, max_entries, map_flags))
    return maps


def btf_info_kind(info: int) -> int:
    return (info >> 24) & 0x1F


def btf_info_vlen(info: int) -> int:
    return info & 0xFFFF


def parse_btf_types(data: bytes) -> list[BTFType]:
    if len(data) < 24:
        raise ValueError("BTF section is shorter than the header")

    magic, version, _flags, hdr_len, type_off, type_len, str_off, str_len = (
        struct.unpack_from("<HBBIIIII", data, 0)
    )
    if magic != BTF_MAGIC:
        raise ValueError(f"unsupported BTF magic 0x{magic:04x}")
    if version != 1:
        raise ValueError(f"unsupported BTF version {version}")
    if hdr_len < 24 or hdr_len > len(data):
        raise ValueError(f"invalid BTF header length {hdr_len}")

    type_start = hdr_len + type_off
    type_end = type_start + type_len
    str_start = hdr_len + str_off
    str_end = str_start + str_len
    if type_end > len(data) or str_end > len(data):
        raise ValueError("BTF type or string section extends past section data")
    strings = data[str_start:str_end]

    def btf_string(name_off: int) -> str:
        if name_off == 0:
            return ""
        if name_off >= len(strings):
            raise ValueError(f"BTF string offset {name_off} out of range")
        end = strings.find(b"\x00", name_off)
        if end == -1:
            raise ValueError(f"BTF string offset {name_off} is not terminated")
        return strings[name_off:end].decode("utf-8", errors="replace")

    types: list[BTFType] = []
    offset = type_start
    while offset < type_end:
        if offset + 12 > type_end:
            raise ValueError("truncated BTF type record")
        name_off, info, size_or_type = struct.unpack_from("<III", data, offset)
        offset += 12
        kind = btf_info_kind(info)
        vlen = btf_info_vlen(info)
        name = btf_string(name_off)
        members: list[tuple[str, int, int]] = []
        array: tuple[int, int, int] | None = None
        datasec: list[tuple[int, int, int]] = []

        if kind == BTF_KIND_INT:
            offset += 4
        elif kind == BTF_KIND_ARRAY:
            if offset + 12 > type_end:
                raise ValueError("truncated BTF array record")
            array = struct.unpack_from("<III", data, offset)
            offset += 12
        elif kind in (BTF_KIND_STRUCT, BTF_KIND_UNION):
            for _ in range(vlen):
                if offset + 12 > type_end:
                    raise ValueError("truncated BTF struct member")
                member_name_off, member_type, member_offset = struct.unpack_from(
                    "<III", data, offset
                )
                members.append((btf_string(member_name_off), member_type, member_offset))
                offset += 12
        elif kind == BTF_KIND_ENUM:
            offset += 8 * vlen
        elif kind == BTF_KIND_FUNC_PROTO:
            offset += 8 * vlen
        elif kind == BTF_KIND_VAR:
            offset += 4
        elif kind == BTF_KIND_DATASEC:
            for _ in range(vlen):
                if offset + 12 > type_end:
                    raise ValueError("truncated BTF datasec entry")
                datasec.append(struct.unpack_from("<III", data, offset))
                offset += 12
        elif kind == BTF_KIND_DECL_TAG:
            offset += 4
        elif kind == BTF_KIND_ENUM64:
            offset += 12 * vlen
        elif kind in (
            BTF_KIND_PTR,
            BTF_KIND_FWD,
            BTF_KIND_TYPEDEF,
            BTF_KIND_VOLATILE,
            BTF_KIND_CONST,
            BTF_KIND_RESTRICT,
            BTF_KIND_FUNC,
            BTF_KIND_FLOAT,
            BTF_KIND_TYPE_TAG,
        ):
            pass
        else:
            raise ValueError(f"unsupported BTF kind {kind}")

        if offset > type_end:
            raise ValueError("BTF type record extends past type section")
        types.append(
            BTFType(
                name=name,
                kind=kind,
                type_id=size_or_type,
                size=size_or_type,
                members=tuple(members),
                array=array,
                datasec=tuple(datasec),
            )
        )

    if offset != type_end:
        raise ValueError("BTF type parser stopped before type section end")
    return types


def btf_type_by_id(types: list[BTFType], type_id: int) -> BTFType:
    if type_id <= 0 or type_id > len(types):
        raise ValueError(f"BTF type id {type_id} out of range")
    return types[type_id - 1]


def btf_unwrap_modifier(types: list[BTFType], type_id: int) -> int:
    seen: set[int] = set()
    while type_id not in seen:
        seen.add(type_id)
        btf_type = btf_type_by_id(types, type_id)
        if btf_type.kind not in BTF_MODIFIER_KINDS:
            return type_id
        type_id = btf_type.type_id
    raise ValueError("BTF modifier cycle")


def btf_resolve_size(types: list[BTFType], type_id: int) -> int:
    type_id = btf_unwrap_modifier(types, type_id)
    btf_type = btf_type_by_id(types, type_id)
    if btf_type.kind in (
        BTF_KIND_INT,
        BTF_KIND_STRUCT,
        BTF_KIND_UNION,
        BTF_KIND_ENUM,
        BTF_KIND_FLOAT,
    ):
        return btf_type.size
    if btf_type.kind == BTF_KIND_ARRAY and btf_type.array is not None:
        elem_type, _index_type, nelems = btf_type.array
        return btf_resolve_size(types, elem_type) * nelems
    raise ValueError(f"BTF type {type_id} does not have a concrete size")


def btf_array_nelems_from_pointer(types: list[BTFType], type_id: int) -> int:
    type_id = btf_unwrap_modifier(types, type_id)
    btf_type = btf_type_by_id(types, type_id)
    if btf_type.kind != BTF_KIND_PTR:
        raise ValueError("BTF map integer field is not encoded as a pointer")
    target_id = btf_unwrap_modifier(types, btf_type.type_id)
    target = btf_type_by_id(types, target_id)
    if target.kind != BTF_KIND_ARRAY or target.array is None:
        raise ValueError("BTF map integer field is not encoded as an array")
    return target.array[2]


def btf_pointee_size(types: list[BTFType], type_id: int) -> int:
    type_id = btf_unwrap_modifier(types, type_id)
    btf_type = btf_type_by_id(types, type_id)
    if btf_type.kind != BTF_KIND_PTR:
        raise ValueError("BTF map key/value field is not encoded as a pointer")
    return btf_resolve_size(types, btf_type.type_id)


def parse_btf_map_specs(data: bytes) -> list[SMTMapSpec]:
    types = parse_btf_types(data)
    maps: list[SMTMapSpec] = []
    for btf_type in types:
        if btf_type.kind != BTF_KIND_DATASEC or btf_type.name != ".maps":
            continue
        for var_type_id, offset, _size in sorted(
            btf_type.datasec, key=lambda entry: entry[1]
        ):
            var_type = btf_type_by_id(types, btf_unwrap_modifier(types, var_type_id))
            if var_type.kind != BTF_KIND_VAR:
                raise ValueError(".maps DATASEC entry does not point to a BTF VAR")
            struct_type = btf_type_by_id(
                types, btf_unwrap_modifier(types, var_type.type_id)
            )
            if struct_type.kind != BTF_KIND_STRUCT:
                raise ValueError("BTF map variable does not point to a struct")

            attrs: dict[str, int] = {"map_flags": 0}
            for member_name, member_type_id, _member_offset in struct_type.members:
                if member_name in {
                    "type",
                    "max_entries",
                    "map_flags",
                    "key_size",
                    "value_size",
                }:
                    attrs[member_name] = btf_array_nelems_from_pointer(
                        types, member_type_id
                    )
                elif member_name == "key":
                    attrs["key_size"] = btf_pointee_size(types, member_type_id)
                elif member_name == "value":
                    attrs["value_size"] = btf_pointee_size(types, member_type_id)

            missing = {
                field
                for field in ("type", "max_entries")
                if field not in attrs or attrs[field] <= 0
            }
            if missing:
                raise ValueError(
                    f"BTF map is missing required attributes: {sorted(missing)}"
                )
            validate_supported_map_type(attrs["type"], f"BTF map {var_type.name}")
            if map_type_allows_zero_key_value(attrs["type"]):
                attrs.setdefault("key_size", 0)
                attrs.setdefault("value_size", 0)
            else:
                missing = {
                    field
                    for field in ("key_size", "value_size")
                    if field not in attrs or attrs[field] <= 0
                }
                if missing:
                    raise ValueError(
                        f"BTF map is missing required attributes: {sorted(missing)}"
                    )
            maps.append(
                SMTMapSpec(
                    attrs["type"],
                    attrs["key_size"],
                    attrs["value_size"],
                    attrs["max_entries"],
                    attrs["map_flags"],
                    var_type.name,
                )
            )
    return maps


def write_smt_maps(path: Path, maps: list[SMTMapSpec]) -> None:
    path.write_text("".join(spec.to_smt_line(index) for index, spec in enumerate(maps)))


def compare_smt_desc_pair(old_desc: Path, new_desc: Path) -> StageResult:
    try:
        old_data = old_desc.read_bytes()
        new_data = new_desc.read_bytes()
    except OSError as error:
        return StageResult(
            name="smt_desc_env",
            result=UNKNOWN,
            reason="program_description_read_failed",
            stderr=str(error),
        )

    if old_data != new_data:
        return StageResult(
            name="smt_desc_env",
            result=FAIL,
            reason="program_description_mismatch",
        )
    return StageResult(
        name="smt_desc_env",
        result=PASS,
        reason="program_description_match",
    )


def run_legacy_map_extract(
    name: str,
    obj: Path,
    output: Path,
    objcopy_bin: str,
    timeout: int,
) -> tuple[StageResult, list[SMTMapSpec]]:
    tool = resolve_objcopy(objcopy_bin)
    if tool is None:
        return (
            StageResult(name=name, result=UNKNOWN, reason="objcopy_not_found"),
            [],
        )

    stage = run_command(
        [tool, f"--dump-section=maps={output}", str(obj)],
        timeout,
    )
    stage.name = name
    if stage.exit_code != 0:
        stage.result = PASS
        stage.reason = "legacy_maps_not_found"
        return stage, []
    if not output.exists():
        stage.result = UNKNOWN
        stage.reason = "legacy_maps_dump_missing"
        return stage, []

    try:
        maps = parse_legacy_map_section(output.read_bytes())
    except UnsupportedMapTypeError as error:
        stage.result = UNKNOWN
        stage.reason = "legacy_map_type_unsupported"
        stage.stderr = f"{stage.stderr}\n{error}".strip()
        return stage, []
    except ValueError as error:
        stage.result = UNKNOWN
        stage.reason = "legacy_maps_malformed"
        stage.stderr = f"{stage.stderr}\n{error}".strip()
        return stage, []

    stage.result = PASS
    stage.reason = "legacy_maps_extracted" if maps else "legacy_maps_empty"
    stage.stdout = "".join(spec.to_smt_line(index) for index, spec in enumerate(maps))
    return stage, maps


def run_btf_section_probe(
    name: str,
    obj: Path,
    output: Path,
    objcopy_bin: str,
    timeout: int,
) -> tuple[StageResult, bool]:
    tool = resolve_objcopy(objcopy_bin)
    if tool is None:
        return (
            StageResult(name=name, result=UNKNOWN, reason="objcopy_not_found"),
            False,
        )

    stage = run_command(
        [tool, f"--dump-section=.BTF={output}", str(obj)],
        timeout,
    )
    stage.name = name
    if stage.exit_code != 0:
        stage.result = PASS
        stage.reason = "btf_section_not_found"
        return stage, False
    if output.exists() and output.stat().st_size > 0:
        stage.result = PASS
        stage.reason = "btf_section_present"
        return stage, True

    stage.result = PASS
    stage.reason = "btf_section_empty"
    return stage, False


def run_btf_map_extract(
    name: str,
    obj: Path,
    output: Path,
    objcopy_bin: str,
    timeout: int,
) -> tuple[StageResult, list[SMTMapSpec]]:
    stage, has_btf = run_btf_section_probe(name, obj, output, objcopy_bin, timeout)
    if stage.result != PASS or not has_btf:
        return stage, []

    try:
        maps = parse_btf_map_specs(output.read_bytes())
    except UnsupportedMapTypeError as error:
        stage.result = UNKNOWN
        stage.reason = "btf_map_type_unsupported"
        stage.stderr = f"{stage.stderr}\n{error}".strip()
        return stage, []
    except (OSError, ValueError) as error:
        stage.result = UNKNOWN
        stage.reason = "btf_map_metadata_malformed"
        stage.stderr = f"{stage.stderr}\n{error}".strip()
        return stage, []

    stage.result = PASS
    stage.reason = "btf_maps_extracted" if maps else "btf_maps_not_found"
    stage.stdout = "".join(spec.to_smt_line(index) for index, spec in enumerate(maps))
    return stage, maps


def combine(stages: Iterable[StageResult]) -> str:
    results = [stage.result for stage in stages]
    if FAIL in results:
        return FAIL
    if UNKNOWN in results:
        return UNKNOWN
    return PASS


def raw_bpf_insn(
    opcode: int, dst: int = 0, src: int = 0, off: int = 0, imm: int = 0
) -> bytes:
    regs = (dst & 0x0F) | ((src & 0x0F) << 4)
    return struct.pack("<BBhi", opcode, regs, off, imm)


def raw_return_constant(value: int) -> bytes:
    return raw_bpf_insn(BPF_ALU64_MOV_K, dst=0, imm=value) + raw_bpf_insn(BPF_EXIT)


def run_smt_equiv(
    smt_equiv: str,
    old: Path,
    new: Path,
    maps: Path,
    desc: Path,
    timeout: int,
) -> StageResult:
    return run_command(
        [
            smt_equiv,
            "--old",
            str(old),
            "--new",
            str(new),
            "--map",
            str(maps),
            "--desc",
            str(desc),
        ],
        timeout=timeout,
    )


def run_smt_elf_equivalence(
    old: Path,
    new: Path,
    old_section: str,
    new_section: str,
    smt_equiv: str,
    smt_map: str | None,
    smt_desc: str | None,
    smt_old_desc: str | None,
    smt_new_desc: str | None,
    smt_input_type: str,
    smt_max_pkt_size: int,
    objcopy_bin: str,
    readelf_bin: str,
    timeout: int,
) -> list[StageResult]:
    stages: list[StageResult] = []
    tool = resolve_tool(smt_equiv)
    if tool is None:
        return [
            StageResult(
                name="equivalence",
                result=UNKNOWN,
                reason="smt_equiv_not_found",
            )
        ]

    required_paths: list[tuple[str, Path]] = []
    if smt_map:
        required_paths.append(("input_smt_map", Path(smt_map)))
    if smt_desc:
        required_paths.append(("input_smt_desc", Path(smt_desc)))
    if smt_old_desc:
        required_paths.append(("input_smt_old_desc", Path(smt_old_desc)))
    if smt_new_desc:
        required_paths.append(("input_smt_new_desc", Path(smt_new_desc)))

    for name, path in required_paths:
        if not path.exists():
            stages.append(StageResult(name=name, result=FAIL, reason="file_not_found"))

    if stages:
        return stages

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        old_insns = tmp_path / "old.ins"
        new_insns = tmp_path / "new.ins"
        using_desc_pair = smt_old_desc is not None and smt_new_desc is not None
        map_path = Path(smt_map) if smt_map else tmp_path / "generated.maps"
        if smt_desc:
            desc_path = Path(smt_desc)
        elif using_desc_pair:
            desc_path = Path(smt_old_desc)
        else:
            desc_path = tmp_path / "generated.desc"
        generated_map = smt_map is None
        generated_desc = smt_desc is None and not using_desc_pair
        auto_maps: list[SMTMapSpec] = []
        auto_map_source = "none"
        map_relocations: tuple[list[MapRelocation], list[MapRelocation]] = ([], [])
        map_id_by_name_pair: tuple[dict[str, int], dict[str, int]] = ({}, {})
        if using_desc_pair:
            stages.append(compare_smt_desc_pair(Path(smt_old_desc), Path(smt_new_desc)))
            if combine(stages) != PASS:
                return stages
        if old_section != new_section:
            stages.append(
                compare_section_program_types(
                    old_section, new_section, require_known=generated_desc
                )
            )
            if combine(stages) != PASS:
                return stages
        if not smt_map:
            old_maps_stage, old_maps = run_legacy_map_extract(
                "smt_maps_old",
                old,
                tmp_path / "old.maps.raw",
                objcopy_bin,
                timeout,
            )
            new_maps_stage, new_maps = run_legacy_map_extract(
                "smt_maps_new",
                new,
                tmp_path / "new.maps.raw",
                objcopy_bin,
                timeout,
            )
            stages.extend([old_maps_stage, new_maps_stage])
            if combine(stages) != PASS:
                return stages
            if old_maps != new_maps:
                stages.append(
                    StageResult(
                        name="smt_map_env",
                        result=FAIL,
                        reason="legacy_map_metadata_mismatch",
                    )
                )
                return stages
            if not old_maps and not new_maps:
                old_btf_stage, old_btf_maps = run_btf_map_extract(
                    "smt_btf_old",
                    old,
                    tmp_path / "old.btf.raw",
                    objcopy_bin,
                    timeout,
                )
                new_btf_stage, new_btf_maps = run_btf_map_extract(
                    "smt_btf_new",
                    new,
                    tmp_path / "new.btf.raw",
                    objcopy_bin,
                    timeout,
                )
                stages.extend([old_btf_stage, new_btf_stage])
                if combine(stages) != PASS:
                    return stages
                if old_btf_maps != new_btf_maps:
                    stages.append(
                        StageResult(
                            name="smt_map_env",
                            result=FAIL,
                            reason="btf_map_metadata_mismatch",
                        )
                    )
                    return stages
                if old_btf_maps or new_btf_maps:
                    auto_maps = old_btf_maps
                    auto_map_source = "btf"
                    map_id_by_name_pair = (
                        {
                            map_spec.name: index
                            for index, map_spec in enumerate(old_btf_maps)
                            if map_spec.name
                        },
                        {
                            map_spec.name: index
                            for index, map_spec in enumerate(new_btf_maps)
                            if map_spec.name
                        },
                    )
            else:
                auto_maps = old_maps
                auto_map_source = "legacy"
                map_id_by_name_pair = (
                    {
                        map_spec.name: index
                        for index, map_spec in enumerate(old_maps)
                        if map_spec.name
                    },
                    {
                        map_spec.name: index
                        for index, map_spec in enumerate(new_maps)
                        if map_spec.name
                    },
                )
            write_smt_maps(map_path, auto_maps)
            old_reloc_stage, old_relocs = run_readelf_relocations(
                "smt_reloc_old",
                old,
                old_section,
                readelf_bin,
                timeout,
            )
            new_reloc_stage, new_relocs = run_readelf_relocations(
                "smt_reloc_new",
                new,
                new_section,
                readelf_bin,
                timeout,
            )
            stages.extend([old_reloc_stage, new_reloc_stage])
            if combine(stages) != PASS:
                return stages
            if old_relocs or new_relocs:
                if not auto_maps:
                    stages.append(
                        StageResult(
                            name="smt_map_relocations",
                            result=UNKNOWN,
                            reason="map_relocations_without_map_metadata",
                        )
                    )
                    return stages
                map_relocations = (old_relocs, new_relocs)
        if generated_desc:
            input_type_name, max_pkt_size = resolve_smt_desc_inputs(
                old_section,
                smt_input_type,
                smt_max_pkt_size,
            )
            input_type = SMT_INPUT_TYPES[input_type_name]
            desc_path.write_text(
                f"{{ pgm_input_type = {input_type}, }}\n"
                f"{{ max_pkt_sz = {max_pkt_size}, }}\n"
            )
        if generated_map or generated_desc:
            stages.append(
                StageResult(
                    name="smt_env",
                    result=PASS,
                    reason="generated_smt_environment",
                    stdout=json.dumps({"map_source": auto_map_source}, sort_keys=True),
                )
            )
        stages.append(
            run_objcopy_dump_section(
                "extract_old",
                old,
                old_section,
                old_insns,
                objcopy_bin,
                timeout,
            )
        )
        stages.append(
            run_objcopy_dump_section(
                "extract_new",
                new,
                new_section,
                new_insns,
                objcopy_bin,
                timeout,
            )
        )

        if combine(stages) == PASS:
            if generated_map:
                stages.append(
                    patch_map_lddw_relocations(
                        old_insns,
                        map_relocations[0],
                        map_id_by_name_pair[0],
                        len(auto_maps),
                    )
                )
                stages.append(
                    patch_map_lddw_relocations(
                        new_insns,
                        map_relocations[1],
                        map_id_by_name_pair[1],
                        len(auto_maps),
                    )
                )
        if combine(stages) == PASS:
            stage = run_smt_equiv(
                tool,
                old_insns,
                new_insns,
                map_path,
                desc_path,
                timeout,
            )
            stage.name = "equivalence"
            if stage.exit_code == 0:
                stage.result = PASS
                stage.reason = "smt_equivalence_pass"
            elif stage.exit_code == 1:
                stage.result = FAIL
                stage.reason = "smt_equivalence_fail"
            elif stage.exit_code == 2:
                stage.result = UNKNOWN
                stage.reason = "smt_equivalence_unknown"
            elif stage.result == FAIL:
                stage.result = UNKNOWN
                stage.reason = "smt_equivalence_error"
            stages.append(stage)

    return stages


def run_smt_equiv_smoke(smt_equiv: str | None, timeout: int) -> StageResult:
    if not smt_equiv:
        return StageResult(
            name="smt_equiv_smoke",
            result=UNKNOWN,
            reason="smt_equiv_not_configured",
        )
    tool = resolve_tool(smt_equiv)
    if tool is None:
        return StageResult(
            name="smt_equiv_smoke",
            result=UNKNOWN,
            reason="smt_equiv_not_found",
        )
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        ret0 = tmp_path / "ret0.ins"
        ret0_copy = tmp_path / "ret0-copy.ins"
        ret1 = tmp_path / "ret1.ins"
        maps = tmp_path / "empty.maps"
        desc = tmp_path / "constant.desc"

        ret0.write_bytes(raw_return_constant(0))
        ret0_copy.write_bytes(raw_return_constant(0))
        ret1.write_bytes(raw_return_constant(1))
        maps.write_text("")
        desc.write_text("{ pgm_input_type = 0, }\n{ max_pkt_sz = 0, }\n")

        pass_stage = run_smt_equiv(tool, ret0, ret0_copy, maps, desc, timeout)
        fail_stage = run_smt_equiv(tool, ret0, ret1, maps, desc, timeout)

    stdout = (
        "PASS case stdout:\n"
        + pass_stage.stdout
        + "\nFAIL case stdout:\n"
        + fail_stage.stdout
    )
    stderr = (
        "PASS case stderr:\n"
        + pass_stage.stderr
        + "\nFAIL case stderr:\n"
        + fail_stage.stderr
    )
    if pass_stage.exit_code == 0 and fail_stage.exit_code == 1:
        return StageResult(
            name="smt_equiv_smoke",
            result=PASS,
            reason="smt_equiv_pass_fail_smoke",
            command=[tool],
            stdout=stdout,
            stderr=stderr,
        )
    return StageResult(
        name="smt_equiv_smoke",
        result=FAIL,
        reason="smt_equiv_smoke_failed",
        command=[tool],
        stdout=stdout,
        stderr=stderr,
    )


def canonical_equiv_backend(name: str) -> str:
    if name in SMT_BACKEND_ALIASES:
        return "smt"
    return name


def check(args: argparse.Namespace) -> int:
    old = Path(args.old)
    new = Path(args.new)
    old_section = args.old_section or args.section
    new_section = args.new_section or args.section
    section = args.section or old_section
    stages: list[StageResult] = []

    for label, obj in (("input_old", old), ("input_new", new)):
        if not obj.exists():
            stages.append(StageResult(label, FAIL, "file_not_found"))

    if not stages:
        backend = canonical_equiv_backend(args.equiv_backend)
        if backend == "identity":
            stages.append(run_identity_equivalence(old, new))
        else:
            stages.extend(
                run_smt_elf_equivalence(
                    old,
                    new,
                    old_section,
                    new_section,
                    args.smt_equiv,
                    args.smt_map,
                    args.smt_desc,
                    args.smt_old_desc,
                    args.smt_new_desc,
                    args.smt_input_type,
                    args.smt_max_pkt_size,
                    args.objcopy_bin,
                    args.readelf_bin,
                    args.timeout,
                )
            )
        if combine(stages) == PASS:
            for index, rule_command in enumerate(args.rule_command, start=1):
                stages.append(
                    run_rule_command(
                        index,
                        old,
                        new,
                        section,
                        old_section,
                        new_section,
                        args.function,
                        rule_command,
                        args.timeout,
                    )
                )

    result = ValidationResult(combine(stages), stages)
    emit_validation_result(result, args.output)
    return 0 if result.result == PASS else 1


def doctor(args: argparse.Namespace) -> int:
    stages = [
        StageResult(
            name="doctor_ebpf_tv",
            result=PASS,
            reason="package_version",
            stdout=__version__,
        ),
        locate_tool_stage(
            "doctor_objcopy",
            args.objcopy_bin,
            resolve_objcopy(args.objcopy_bin),
            "objcopy_found",
            "objcopy_not_found",
        ),
        locate_tool_stage(
            "doctor_readelf",
            args.readelf_bin,
            resolve_readelf(args.readelf_bin),
            "readelf_found",
            "readelf_not_found",
        ),
        diagnose_smt_equiv(args.smt_equiv, args.timeout),
    ]
    result = ValidationResult(combine(stages), stages)
    emit_validation_result(result, args.output)
    return 0 if result.result == PASS else 1


def selftest(args: argparse.Namespace) -> int:
    stages: list[StageResult] = []
    if args.smt_inst_codegen_test:
        stages.append(
            run_command([args.smt_inst_codegen_test], timeout=args.timeout)
        )
        stages[-1].name = "smt_inst_codegen_test"
        stages[-1].reason = "smt_modern_z3_smoke"
    else:
        stages.append(
            StageResult(
                name="smt_inst_codegen_test",
                result=UNKNOWN,
                reason="smt_inst_codegen_test_not_configured",
            )
        )
    if args.smt_equiv:
        stages.append(run_smt_equiv_smoke(args.smt_equiv, args.timeout))
    result = ValidationResult(combine(stages), stages)
    emit_validation_result(result, "json")
    return 0 if result.result == PASS else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ebpf-tv",
        description="Check eBPF transformation equivalence within the modeled semantics.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_parser = subparsers.add_parser("check", help="validate old/new objects")
    check_parser.add_argument("old")
    check_parser.add_argument("new")
    check_parser.add_argument(
        "--section",
        help="ELF section to check in both objects unless --old-section/--new-section override it",
    )
    check_parser.add_argument(
        "--old-section",
        help="ELF section to check in the old object; defaults to --section",
    )
    check_parser.add_argument(
        "--new-section",
        help="ELF section to check in the new object; defaults to --section",
    )
    check_parser.add_argument("--function")
    check_parser.add_argument(
        "--equiv-backend",
        default="identity",
        metavar="{identity,smt,builtin,experimental-smt}",
        help="identity is conservative; SMT-style modes prove equivalence within the modeled eBPF semantics.",
    )
    check_parser.add_argument("--smt-equiv", default="smt_ebpf_equiv")
    check_parser.add_argument(
        "--smt-map",
        help=(
            "SMT map metadata file; omitted means auto-extract legacy ELF "
            "maps or supported libbpf-style BTF maps when present; otherwise "
            "generate an empty map environment"
        ),
    )
    check_parser.add_argument(
        "--smt-desc",
        help=(
            "shared SMT program description file; omitted means generate one "
            "from --smt-input-type and --smt-max-pkt-size"
        ),
    )
    check_parser.add_argument(
        "--smt-old-desc",
        help=(
            "SMT description for the old program; must be paired with "
            "--smt-new-desc and must match before SMT equivalence is invoked"
        ),
    )
    check_parser.add_argument(
        "--smt-new-desc",
        help=(
            "SMT description for the new program; must be paired with "
            "--smt-old-desc and must match before SMT equivalence is invoked"
        ),
    )
    check_parser.add_argument(
        "--smt-input-type",
        choices=sorted([*SMT_INPUT_TYPES, "auto"]),
        default="auto",
        help=(
            "generated SMT desc input type when --smt-desc is omitted; "
            "auto infers supported section prefixes"
        ),
    )
    check_parser.add_argument(
        "--smt-max-pkt-size",
        type=int,
        default=0,
        help=(
            "generated SMT desc max packet size when --smt-desc is omitted; "
            "packet-like inputs use 64 when this is zero"
        ),
    )
    check_parser.add_argument(
        "--objcopy-bin",
        default="auto",
        help="tool used to dump ELF sections for SMT; 'auto' prefers llvm-objcopy then objcopy",
    )
    check_parser.add_argument(
        "--readelf-bin",
        default="auto",
        help="tool used to read ELF relocations for SMT; 'auto' prefers llvm-readelf then readelf",
    )
    check_parser.add_argument(
        "--rule-command",
        action="append",
        default=[],
        help=(
            "additional post-equivalence rule command; exit codes 0/1/2 map "
            "to PASS/FAIL/UNKNOWN and placeholders include {old}, {new}, "
            "{section}, {old_section}, {new_section}, {function}"
        ),
    )
    check_parser.add_argument("--timeout", type=int, default=30)
    check_parser.add_argument("--output", choices=["text", "json"], default="json")
    check_parser.set_defaults(func=check)

    selftest_parser = subparsers.add_parser("selftest", help="run backend smoke tests")
    selftest_parser.add_argument("--smt-inst-codegen-test")
    selftest_parser.add_argument("--smt-equiv")
    selftest_parser.add_argument("--timeout", type=int, default=120)
    selftest_parser.set_defaults(func=selftest)

    doctor_parser = subparsers.add_parser(
        "doctor",
        help="diagnose SMT, Z3, and objcopy wiring",
    )
    doctor_parser.add_argument("--smt-equiv", default="smt_ebpf_equiv")
    doctor_parser.add_argument(
        "--objcopy-bin",
        default="auto",
        help="tool used to dump ELF sections; 'auto' prefers llvm-objcopy then objcopy",
    )
    doctor_parser.add_argument(
        "--readelf-bin",
        default="auto",
        help="tool used to read ELF relocations; 'auto' prefers llvm-readelf then readelf",
    )
    doctor_parser.add_argument("--timeout", type=int, default=30)
    doctor_parser.add_argument("--output", choices=["text", "json"], default="json")
    doctor_parser.set_defaults(func=doctor)

    capabilities_parser = subparsers.add_parser(
        "capabilities",
        help="print the supported dependency, backend, and test-coverage slice",
    )
    capabilities_parser.add_argument("--output", choices=["text", "json"], default="json")
    capabilities_parser.set_defaults(func=capabilities)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "check":
        if not args.section and not (args.old_section and args.new_section):
            parser.error(
                "--section is required unless both --old-section and --new-section are provided"
            )
        backend = canonical_equiv_backend(args.equiv_backend)
        if backend not in {"identity", "smt"}:
            parser.error(
                "--equiv-backend must be one of identity, smt, builtin, experimental-smt"
            )
        args.equiv_backend = backend
        if args.equiv_backend == "smt":
            if args.smt_max_pkt_size < 0:
                parser.error("--smt-max-pkt-size must be non-negative")
            if bool(args.smt_old_desc) != bool(args.smt_new_desc):
                parser.error("--smt-old-desc and --smt-new-desc must be provided together")
            if args.smt_desc and (args.smt_old_desc or args.smt_new_desc):
                parser.error("--smt-desc cannot be combined with --smt-old-desc/--smt-new-desc")
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
