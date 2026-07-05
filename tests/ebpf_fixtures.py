from __future__ import annotations

import struct


BPF_ALU64_ADD_K = 0x07
BPF_ALU64_AND_K = 0x57
BPF_ALU64_MOV_K = 0xB7
BPF_ALU64_MOV_X = 0xBF
BPF_ALU_MOV_X = 0xBC
BPF_CALL = 0x85
BPF_EXIT = 0x95
BPF_JMP_JEQ_K = 0x15
BPF_LDDW = 0x18
BPF_LDX_MEM_B = 0x71
BPF_LDX_MEM_W = 0x61
BPF_STX_MEM_B = 0x73
BPF_STX_MEM_W = 0x63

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
BPF_MAP_TYPE_QUEUE = 22
BPF_MAP_TYPE_RINGBUF = 27

BPF_ANY = 0
BPF_NOEXIST = 1
BPF_EXIST = 2
BPF_F_CURRENT_CPU = -1
BPF_RB_AVAIL_DATA = 0
BPF_RB_RING_SIZE = 1
BPF_RB_CONS_POS = 2
BPF_RB_PROD_POS = 3

BPF_FUNC_MAP_LOOKUP_ELEM = 1
BPF_FUNC_MAP_UPDATE_ELEM = 2
BPF_FUNC_MAP_DELETE_ELEM = 3
BPF_FUNC_PROBE_READ = 4
BPF_FUNC_KTIME_GET_NS = 5
BPF_FUNC_TRACE_PRINTK = 6
BPF_FUNC_GET_PRANDOM_U32 = 7
BPF_FUNC_GET_SMP_PROCESSOR_ID = 8
BPF_FUNC_SKB_STORE_BYTES = 9
BPF_FUNC_TAIL_CALL = 12
BPF_FUNC_GET_CURRENT_PID_TGID = 14
BPF_FUNC_GET_CURRENT_UID_GID = 15
BPF_FUNC_GET_CURRENT_COMM = 16
BPF_FUNC_GET_CGROUP_CLASSID = 17
BPF_FUNC_PERF_EVENT_READ = 22
BPF_FUNC_REDIRECT = 23
BPF_FUNC_SKB_LOAD_BYTES = 26
BPF_FUNC_GET_STACKID = 27
BPF_FUNC_CSUM_DIFF = 28
BPF_FUNC_SKB_UNDER_CGROUP = 33
BPF_FUNC_GET_ROUTE_REALM = 24
BPF_FUNC_GET_HASH_RECALC = 34
BPF_FUNC_GET_CURRENT_TASK = 35
BPF_FUNC_CURRENT_TASK_UNDER_CGROUP = 37
BPF_FUNC_GET_NUMA_NODE_ID = 42
BPF_FUNC_PROBE_READ_STR = 45
BPF_FUNC_GET_SOCKET_COOKIE = 46
BPF_FUNC_GET_SOCKET_UID = 47
BPF_FUNC_PERF_EVENT_READ_VALUE = 55
BPF_FUNC_PERF_PROG_READ_VALUE = 56
BPF_FUNC_GET_STACK = 67
BPF_FUNC_SKB_LOAD_BYTES_RELATIVE = 68
BPF_FUNC_SKB_CGROUP_ID = 79
BPF_FUNC_GET_CURRENT_CGROUP_ID = 80
BPF_FUNC_SKB_ANCESTOR_CGROUP_ID = 83
BPF_FUNC_PROBE_READ_USER = 112
BPF_FUNC_PROBE_READ_KERNEL = 113
BPF_FUNC_PROBE_READ_USER_STR = 114
BPF_FUNC_PROBE_READ_KERNEL_STR = 115
BPF_FUNC_JIFFIES64 = 118
BPF_FUNC_READ_BRANCH_RECORDS = 119
BPF_FUNC_GET_NS_CURRENT_PID_TGID = 120
BPF_FUNC_GET_NETNS_COOKIE = 122
BPF_FUNC_GET_CURRENT_ANCESTOR_CGROUP_ID = 123
BPF_FUNC_KTIME_GET_BOOT_NS = 125
BPF_FUNC_SK_CGROUP_ID = 128
BPF_FUNC_SK_ANCESTOR_CGROUP_ID = 129
BPF_FUNC_RINGBUF_QUERY = 134
BPF_FUNC_COPY_FROM_USER = 148
BPF_FUNC_SKB_CGROUP_CLASSID = 151
BPF_FUNC_GET_CURRENT_TASK_BTF = 158
BPF_FUNC_KTIME_GET_COARSE_NS = 160
BPF_FUNC_GET_FUNC_IP = 173
BPF_FUNC_GET_ATTACH_COOKIE = 174
BPF_FUNC_GET_BRANCH_SNAPSHOT = 176
BPF_FUNC_GET_FUNC_ARG = 183
BPF_FUNC_GET_FUNC_RET = 184
BPF_FUNC_GET_FUNC_ARG_CNT = 185
BPF_FUNC_GET_RETVAL = 186
BPF_FUNC_SET_RETVAL = 187
BPF_FUNC_XDP_GET_BUFF_LEN = 188
BPF_FUNC_XDP_LOAD_BYTES = 189
BPF_FUNC_XDP_STORE_BYTES = 190
BPF_FUNC_MAP_LOOKUP_PERCPU_ELEM = 195
BPF_FUNC_KTIME_GET_TAI_NS = 208
BPF_HDR_START_MAC = 0
BPF_HDR_START_NET = 1


def raw_insn(opcode: int, dst: int = 0, src: int = 0, off: int = 0, imm: int = 0) -> bytes:
    regs = (dst & 0x0F) | ((src & 0x0F) << 4)
    return struct.pack("<BBhi", opcode, regs, off, imm)


def legacy_map_def(
    map_type: int = 1,
    key_size: int = 1,
    value_size: int = 1,
    max_entries: int = 32,
    map_flags: int = 0,
) -> bytes:
    return struct.pack("<IIIII", map_type, key_size, value_size, max_entries, map_flags)


def return_constant(value: int) -> bytes:
    return raw_insn(BPF_ALU64_MOV_K, dst=0, imm=value) + raw_insn(BPF_EXIT)


def return_one_via_add() -> bytes:
    return (
        raw_insn(BPF_ALU64_MOV_K, dst=0, imm=0)
        + raw_insn(BPF_ALU64_ADD_K, dst=0, imm=1)
        + raw_insn(BPF_EXIT)
    )


def return_input_direct() -> bytes:
    return raw_insn(BPF_ALU_MOV_X, dst=0, src=1) + raw_insn(BPF_EXIT)


def return_input_via_stack() -> bytes:
    return (
        raw_insn(BPF_STX_MEM_W, dst=10, src=1, off=-4)
        + raw_insn(BPF_LDX_MEM_W, dst=0, src=10, off=-4)
        + raw_insn(BPF_EXIT)
    )


def load_map_id(dst: int, map_id: int) -> bytes:
    return raw_insn(BPF_LDDW, dst=dst, src=1, imm=map_id)


def map_update_then_lookup() -> bytes:
    return b"".join(
        [
            raw_insn(BPF_STX_MEM_B, dst=10, src=1, off=-2),
            raw_insn(BPF_ALU64_MOV_K, dst=1, imm=0x11),
            raw_insn(BPF_STX_MEM_B, dst=10, src=1, off=-1),
            load_map_id(dst=1, map_id=0),
            raw_insn(BPF_ALU64_MOV_X, dst=2, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=2, imm=-1),
            raw_insn(BPF_ALU64_MOV_X, dst=3, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=3, imm=-2),
            raw_insn(BPF_ALU64_MOV_K, dst=4, imm=0),
            raw_insn(BPF_CALL, imm=BPF_FUNC_MAP_UPDATE_ELEM),
            raw_insn(BPF_CALL, imm=BPF_FUNC_MAP_LOOKUP_ELEM),
            raw_insn(BPF_JMP_JEQ_K, dst=0, off=1, imm=0),
            raw_insn(BPF_LDX_MEM_B, dst=0, src=0),
            raw_insn(BPF_EXIT),
        ]
    )


def map_update_flag_then_lookup(
    flag: int,
    preinsert: bool = False,
    first_value: int = 0x11,
    second_value: int = 0x22,
    key: int = 0x01,
) -> bytes:
    prefix: list[bytes] = [
        raw_insn(BPF_ALU64_MOV_K, dst=1, imm=key),
        raw_insn(BPF_STX_MEM_B, dst=10, src=1, off=-1),
        raw_insn(BPF_ALU64_MOV_K, dst=1, imm=first_value),
        raw_insn(BPF_STX_MEM_B, dst=10, src=1, off=-2),
        raw_insn(BPF_ALU64_MOV_K, dst=1, imm=second_value),
        raw_insn(BPF_STX_MEM_B, dst=10, src=1, off=-3),
    ]
    if preinsert:
        prefix.extend(
            [
                load_map_id(dst=1, map_id=0),
                raw_insn(BPF_ALU64_MOV_X, dst=2, src=10),
                raw_insn(BPF_ALU64_ADD_K, dst=2, imm=-1),
                raw_insn(BPF_ALU64_MOV_X, dst=3, src=10),
                raw_insn(BPF_ALU64_ADD_K, dst=3, imm=-2),
                raw_insn(BPF_ALU64_MOV_K, dst=4, imm=BPF_ANY),
                raw_insn(BPF_CALL, imm=BPF_FUNC_MAP_UPDATE_ELEM),
            ]
        )
    return b"".join(
        [
            *prefix,
            load_map_id(dst=1, map_id=0),
            raw_insn(BPF_ALU64_MOV_X, dst=2, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=2, imm=-1),
            raw_insn(BPF_ALU64_MOV_X, dst=3, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=3, imm=-3),
            raw_insn(BPF_ALU64_MOV_K, dst=4, imm=flag),
            raw_insn(BPF_CALL, imm=BPF_FUNC_MAP_UPDATE_ELEM),
            load_map_id(dst=1, map_id=0),
            raw_insn(BPF_ALU64_MOV_X, dst=2, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=2, imm=-1),
            raw_insn(BPF_CALL, imm=BPF_FUNC_MAP_LOOKUP_ELEM),
            raw_insn(BPF_JMP_JEQ_K, dst=0, off=1, imm=0),
            raw_insn(BPF_LDX_MEM_B, dst=0, src=0),
            raw_insn(BPF_EXIT),
        ]
    )


def map_update_then_lookup_percpu(cpu: int = 0) -> bytes:
    return b"".join(
        [
            raw_insn(BPF_STX_MEM_B, dst=10, src=1, off=-2),
            raw_insn(BPF_ALU64_MOV_K, dst=1, imm=0x11),
            raw_insn(BPF_STX_MEM_B, dst=10, src=1, off=-1),
            load_map_id(dst=1, map_id=0),
            raw_insn(BPF_ALU64_MOV_X, dst=2, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=2, imm=-1),
            raw_insn(BPF_ALU64_MOV_X, dst=3, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=3, imm=-2),
            raw_insn(BPF_ALU64_MOV_K, dst=4, imm=0),
            raw_insn(BPF_CALL, imm=BPF_FUNC_MAP_UPDATE_ELEM),
            load_map_id(dst=1, map_id=0),
            raw_insn(BPF_ALU64_MOV_X, dst=2, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=2, imm=-1),
            raw_insn(BPF_ALU64_MOV_K, dst=3, imm=cpu),
            raw_insn(BPF_CALL, imm=BPF_FUNC_MAP_LOOKUP_PERCPU_ELEM),
            raw_insn(BPF_JMP_JEQ_K, dst=0, off=1, imm=0),
            raw_insn(BPF_LDX_MEM_B, dst=0, src=0),
            raw_insn(BPF_EXIT),
        ]
    )


def map_update_then_stack_read() -> bytes:
    return b"".join(
        [
            raw_insn(BPF_STX_MEM_B, dst=10, src=1, off=-2),
            raw_insn(BPF_ALU64_MOV_K, dst=1, imm=0x11),
            raw_insn(BPF_STX_MEM_B, dst=10, src=1, off=-1),
            load_map_id(dst=1, map_id=0),
            raw_insn(BPF_ALU64_MOV_X, dst=2, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=2, imm=-1),
            raw_insn(BPF_ALU64_MOV_X, dst=3, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=3, imm=-2),
            raw_insn(BPF_ALU64_MOV_K, dst=4, imm=0),
            raw_insn(BPF_CALL, imm=BPF_FUNC_MAP_UPDATE_ELEM),
            raw_insn(BPF_LDX_MEM_B, dst=0, src=10, off=-2),
            raw_insn(BPF_EXIT),
        ]
    )


def map_lookup_only() -> bytes:
    return b"".join(
        [
            raw_insn(BPF_ALU64_MOV_K, dst=1, imm=0x11),
            raw_insn(BPF_STX_MEM_B, dst=10, src=1, off=-1),
            load_map_id(dst=1, map_id=0),
            raw_insn(BPF_ALU64_MOV_X, dst=2, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=2, imm=-1),
            raw_insn(BPF_CALL, imm=BPF_FUNC_MAP_LOOKUP_ELEM),
            raw_insn(BPF_JMP_JEQ_K, dst=0, off=1, imm=0),
            raw_insn(BPF_LDX_MEM_B, dst=0, src=0),
            raw_insn(BPF_EXIT),
        ]
    )


def map_lookup_presence_u32_key(key: int) -> bytes:
    return b"".join(
        [
            raw_insn(BPF_ALU64_MOV_K, dst=1, imm=key),
            raw_insn(BPF_STX_MEM_W, dst=10, src=1, off=-4),
            load_map_id(dst=1, map_id=0),
            raw_insn(BPF_ALU64_MOV_X, dst=2, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=2, imm=-4),
            raw_insn(BPF_CALL, imm=BPF_FUNC_MAP_LOOKUP_ELEM),
            raw_insn(BPF_JMP_JEQ_K, dst=0, off=2, imm=0),
            raw_insn(BPF_ALU64_MOV_K, dst=0, imm=2),
            raw_insn(BPF_EXIT),
            raw_insn(BPF_ALU64_MOV_K, dst=0, imm=1),
            raw_insn(BPF_EXIT),
        ]
    )


def map_update_delete_then_lookup(value: int) -> bytes:
    return b"".join(
        [
            raw_insn(BPF_STX_MEM_B, dst=10, src=1, off=-2),
            raw_insn(BPF_ALU64_MOV_K, dst=1, imm=value),
            raw_insn(BPF_STX_MEM_B, dst=10, src=1, off=-1),
            load_map_id(dst=1, map_id=0),
            raw_insn(BPF_ALU64_MOV_X, dst=2, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=2, imm=-1),
            raw_insn(BPF_ALU64_MOV_X, dst=3, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=3, imm=-2),
            raw_insn(BPF_ALU64_MOV_K, dst=4, imm=0),
            raw_insn(BPF_CALL, imm=BPF_FUNC_MAP_UPDATE_ELEM),
            raw_insn(BPF_CALL, imm=BPF_FUNC_MAP_DELETE_ELEM),
            raw_insn(BPF_CALL, imm=BPF_FUNC_MAP_LOOKUP_ELEM),
            raw_insn(BPF_JMP_JEQ_K, dst=0, off=1, imm=0),
            raw_insn(BPF_LDX_MEM_B, dst=0, src=0),
            raw_insn(BPF_EXIT),
        ]
    )


def prandom_mask(mask: int) -> bytes:
    return (
        raw_insn(BPF_CALL, imm=BPF_FUNC_GET_PRANDOM_U32)
        + raw_insn(BPF_ALU64_ADD_K, dst=0, imm=0)
        + raw_insn(0x57, dst=0, imm=mask)
        + raw_insn(BPF_EXIT)
    )


def scalar_helper_mask(helper_id: int, mask: int) -> bytes:
    return (
        raw_insn(BPF_CALL, imm=helper_id)
        + raw_insn(0x57, dst=0, imm=mask)
        + raw_insn(BPF_EXIT)
    )


def ktime_mask(mask: int) -> bytes:
    return scalar_helper_mask(BPF_FUNC_KTIME_GET_NS, mask)


def jiffies64_mask(mask: int) -> bytes:
    return scalar_helper_mask(BPF_FUNC_JIFFIES64, mask)


def ktime_boot_mask(mask: int) -> bytes:
    return scalar_helper_mask(BPF_FUNC_KTIME_GET_BOOT_NS, mask)


def ktime_coarse_mask(mask: int) -> bytes:
    return scalar_helper_mask(BPF_FUNC_KTIME_GET_COARSE_NS, mask)


def ktime_tai_mask(mask: int) -> bytes:
    return scalar_helper_mask(BPF_FUNC_KTIME_GET_TAI_NS, mask)


def smp_processor_id_mask(mask: int) -> bytes:
    return scalar_helper_mask(BPF_FUNC_GET_SMP_PROCESSOR_ID, mask)


def current_pid_tgid_mask(mask: int) -> bytes:
    return scalar_helper_mask(BPF_FUNC_GET_CURRENT_PID_TGID, mask)


def current_uid_gid_mask(mask: int) -> bytes:
    return scalar_helper_mask(BPF_FUNC_GET_CURRENT_UID_GID, mask)


def current_task_mask(mask: int) -> bytes:
    return scalar_helper_mask(BPF_FUNC_GET_CURRENT_TASK, mask)


def current_task_btf_mask(mask: int) -> bytes:
    return scalar_helper_mask(BPF_FUNC_GET_CURRENT_TASK_BTF, mask)


def current_comm_first_byte_mask(mask: int, size: int = 16) -> bytes:
    return b"".join(
        [
            raw_insn(BPF_ALU64_MOV_X, dst=1, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=1, imm=-16),
            raw_insn(BPF_ALU64_MOV_K, dst=2, imm=size),
            raw_insn(BPF_CALL, imm=BPF_FUNC_GET_CURRENT_COMM),
            raw_insn(BPF_LDX_MEM_B, dst=0, src=10, off=-16),
            raw_insn(BPF_ALU64_AND_K, dst=0, imm=mask),
            raw_insn(BPF_EXIT),
        ]
    )


def probe_read_stack_u32(
    value: int,
    helper_id: int = BPF_FUNC_PROBE_READ_KERNEL,
    size: int = 4,
) -> bytes:
    return b"".join(
        [
            raw_insn(BPF_ALU64_MOV_K, dst=1, imm=value),
            raw_insn(BPF_STX_MEM_W, dst=10, src=1, off=-4),
            raw_insn(BPF_ALU64_MOV_X, dst=1, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=1, imm=-8),
            raw_insn(BPF_ALU64_MOV_K, dst=2, imm=size),
            raw_insn(BPF_ALU64_MOV_X, dst=3, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=3, imm=-4),
            raw_insn(BPF_CALL, imm=helper_id),
            raw_insn(BPF_LDX_MEM_W, dst=0, src=10, off=-8),
            raw_insn(BPF_EXIT),
        ]
    )


def probe_read_str_first_byte_mask(
    mask: int,
    helper_id: int = BPF_FUNC_PROBE_READ_KERNEL_STR,
    size: int = 8,
) -> bytes:
    return b"".join(
        [
            raw_insn(BPF_ALU64_MOV_K, dst=1, imm=0x61626300),
            raw_insn(BPF_STX_MEM_W, dst=10, src=1, off=-32),
            raw_insn(BPF_ALU64_MOV_X, dst=1, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=1, imm=-16),
            raw_insn(BPF_ALU64_MOV_K, dst=2, imm=size),
            raw_insn(BPF_ALU64_MOV_X, dst=3, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=3, imm=-32),
            raw_insn(BPF_CALL, imm=helper_id),
            raw_insn(BPF_LDX_MEM_B, dst=0, src=10, off=-16),
            raw_insn(BPF_ALU64_AND_K, dst=0, imm=mask),
            raw_insn(BPF_EXIT),
        ]
    )


def get_stack_first_byte_mask(
    mask: int,
    size: int = 8,
    flags: int = 0,
    original_ctx: bool = True,
) -> bytes:
    prefix = b""
    if not original_ctx:
        prefix = raw_insn(BPF_ALU64_MOV_K, dst=1, imm=0)
    return b"".join(
        [
            prefix,
            raw_insn(BPF_ALU64_MOV_X, dst=2, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=2, imm=-16),
            raw_insn(BPF_ALU64_MOV_K, dst=3, imm=size),
            raw_insn(BPF_ALU64_MOV_K, dst=4, imm=flags),
            raw_insn(BPF_CALL, imm=BPF_FUNC_GET_STACK),
            raw_insn(BPF_LDX_MEM_B, dst=0, src=10, off=-16),
            raw_insn(BPF_ALU64_AND_K, dst=0, imm=mask),
            raw_insn(BPF_EXIT),
        ]
    )


def get_branch_snapshot_first_byte_mask(
    mask: int,
    size: int = 8,
    flags: int = 0,
) -> bytes:
    return b"".join(
        [
            raw_insn(BPF_ALU64_MOV_X, dst=1, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=1, imm=-16),
            raw_insn(BPF_ALU64_MOV_K, dst=2, imm=size),
            raw_insn(BPF_ALU64_MOV_K, dst=3, imm=flags),
            raw_insn(BPF_CALL, imm=BPF_FUNC_GET_BRANCH_SNAPSHOT),
            raw_insn(BPF_LDX_MEM_B, dst=0, src=10, off=-16),
            raw_insn(BPF_ALU64_AND_K, dst=0, imm=mask),
            raw_insn(BPF_EXIT),
        ]
    )


def read_branch_records_first_byte_mask(
    mask: int,
    size: int = 24,
    flags: int = 0,
    original_ctx: bool = True,
) -> bytes:
    prefix = b""
    if not original_ctx:
        prefix = raw_insn(BPF_ALU64_MOV_K, dst=1, imm=0)
    return b"".join(
        [
            prefix,
            raw_insn(BPF_ALU64_MOV_X, dst=2, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=2, imm=-32),
            raw_insn(BPF_ALU64_MOV_K, dst=3, imm=size),
            raw_insn(BPF_ALU64_MOV_K, dst=4, imm=flags),
            raw_insn(BPF_CALL, imm=BPF_FUNC_READ_BRANCH_RECORDS),
            raw_insn(BPF_LDX_MEM_B, dst=0, src=10, off=-32),
            raw_insn(BPF_ALU64_AND_K, dst=0, imm=mask),
            raw_insn(BPF_EXIT),
        ]
    )


def get_ns_current_pid_tgid_first_byte_mask(
    mask: int,
    dev: int = 0,
    ino: int = 0,
    size: int = 8,
) -> bytes:
    return b"".join(
        [
            raw_insn(BPF_ALU64_MOV_K, dst=1, imm=dev),
            raw_insn(BPF_ALU64_MOV_K, dst=2, imm=ino),
            raw_insn(BPF_ALU64_MOV_X, dst=3, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=3, imm=-16),
            raw_insn(BPF_ALU64_MOV_K, dst=4, imm=size),
            raw_insn(BPF_CALL, imm=BPF_FUNC_GET_NS_CURRENT_PID_TGID),
            raw_insn(BPF_LDX_MEM_B, dst=0, src=10, off=-16),
            raw_insn(BPF_ALU64_AND_K, dst=0, imm=mask),
            raw_insn(BPF_EXIT),
        ]
    )


def get_stackid_mask(
    mask: int,
    flags: int = 0,
    original_ctx: bool = True,
) -> bytes:
    prefix = b""
    if not original_ctx:
        prefix = raw_insn(BPF_ALU64_MOV_K, dst=1, imm=0)
    return b"".join(
        [
            prefix,
            load_map_id(dst=2, map_id=0),
            raw_insn(BPF_ALU64_MOV_K, dst=3, imm=flags),
            raw_insn(BPF_CALL, imm=BPF_FUNC_GET_STACKID),
            raw_insn(BPF_ALU64_AND_K, dst=0, imm=mask),
            raw_insn(BPF_EXIT),
        ]
    )


def skb_under_cgroup_mask(
    mask: int,
    index: int = 0,
    original_ctx: bool = True,
) -> bytes:
    prefix = b""
    if not original_ctx:
        prefix = raw_insn(BPF_ALU64_MOV_K, dst=1, imm=0)
    return b"".join(
        [
            prefix,
            load_map_id(dst=2, map_id=0),
            raw_insn(BPF_ALU64_MOV_K, dst=3, imm=index),
            raw_insn(BPF_CALL, imm=BPF_FUNC_SKB_UNDER_CGROUP),
            raw_insn(BPF_ALU64_AND_K, dst=0, imm=mask),
            raw_insn(BPF_EXIT),
        ]
    )


def current_task_under_cgroup_mask(mask: int, index: int = 0) -> bytes:
    return b"".join(
        [
            load_map_id(dst=1, map_id=0),
            raw_insn(BPF_ALU64_MOV_K, dst=2, imm=index),
            raw_insn(BPF_CALL, imm=BPF_FUNC_CURRENT_TASK_UNDER_CGROUP),
            raw_insn(BPF_ALU64_AND_K, dst=0, imm=mask),
            raw_insn(BPF_EXIT),
        ]
    )


def tail_call(index: int = 0, map_id: int = 0, original_ctx: bool = True) -> bytes:
    prefix = b""
    if not original_ctx:
        prefix = raw_insn(BPF_ALU64_MOV_K, dst=1, imm=0)
    return b"".join(
        [
            prefix,
            load_map_id(dst=2, map_id=map_id),
            raw_insn(BPF_ALU64_MOV_K, dst=3, imm=index),
            raw_insn(BPF_CALL, imm=BPF_FUNC_TAIL_CALL),
        ]
    )


def redirect_call(ifindex: int = 1, flags: int = 0) -> bytes:
    return b"".join(
        [
            raw_insn(BPF_ALU64_MOV_K, dst=1, imm=ifindex),
            raw_insn(BPF_ALU64_MOV_K, dst=2, imm=flags),
            raw_insn(BPF_CALL, imm=BPF_FUNC_REDIRECT),
            raw_insn(BPF_EXIT),
        ]
    )


def ringbuf_query_mask(
    mask: int,
    flags: int = BPF_RB_AVAIL_DATA,
    map_id: int = 0,
) -> bytes:
    return b"".join(
        [
            load_map_id(dst=1, map_id=map_id),
            raw_insn(BPF_ALU64_MOV_K, dst=2, imm=flags),
            raw_insn(BPF_CALL, imm=BPF_FUNC_RINGBUF_QUERY),
            raw_insn(BPF_ALU64_AND_K, dst=0, imm=mask),
            raw_insn(BPF_EXIT),
        ]
    )


def perf_event_read_mask(
    mask: int,
    flags: int = 0,
    map_id: int = 0,
) -> bytes:
    return b"".join(
        [
            load_map_id(dst=1, map_id=map_id),
            raw_insn(BPF_ALU64_MOV_K, dst=2, imm=flags),
            raw_insn(BPF_CALL, imm=BPF_FUNC_PERF_EVENT_READ),
            raw_insn(BPF_ALU64_AND_K, dst=0, imm=mask),
            raw_insn(BPF_EXIT),
        ]
    )


def perf_event_read_value_first_byte_mask(
    mask: int,
    flags: int = 0,
    size: int = 24,
    map_id: int = 0,
) -> bytes:
    return b"".join(
        [
            load_map_id(dst=1, map_id=map_id),
            raw_insn(BPF_ALU64_MOV_K, dst=2, imm=flags),
            raw_insn(BPF_ALU64_MOV_X, dst=3, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=3, imm=-32),
            raw_insn(BPF_ALU64_MOV_K, dst=4, imm=size),
            raw_insn(BPF_CALL, imm=BPF_FUNC_PERF_EVENT_READ_VALUE),
            raw_insn(BPF_LDX_MEM_B, dst=0, src=10, off=-32),
            raw_insn(BPF_ALU64_AND_K, dst=0, imm=mask),
            raw_insn(BPF_EXIT),
        ]
    )


def perf_prog_read_value_first_byte_mask(
    mask: int,
    size: int = 24,
    original_ctx: bool = True,
) -> bytes:
    prefix = b""
    if not original_ctx:
        prefix = raw_insn(BPF_ALU64_MOV_K, dst=1, imm=0)
    return b"".join(
        [
            prefix,
            raw_insn(BPF_ALU64_MOV_X, dst=2, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=2, imm=-32),
            raw_insn(BPF_ALU64_MOV_K, dst=3, imm=size),
            raw_insn(BPF_CALL, imm=BPF_FUNC_PERF_PROG_READ_VALUE),
            raw_insn(BPF_LDX_MEM_B, dst=0, src=10, off=-32),
            raw_insn(BPF_ALU64_AND_K, dst=0, imm=mask),
            raw_insn(BPF_EXIT),
        ]
    )


def csum_diff_seed_mask(
    mask: int,
    seed: int = 0x12345678,
    from_size: int = 0,
    to_size: int = 0,
    from_value: int | None = None,
    to_value: int | None = None,
) -> bytes:
    prefix: list[bytes] = []
    if from_size == 4:
        prefix.extend(
            [
                raw_insn(
                    BPF_ALU64_MOV_K,
                    dst=0,
                    imm=0 if from_value is None else from_value,
                ),
                raw_insn(BPF_STX_MEM_W, dst=10, src=0, off=-8),
                raw_insn(BPF_ALU64_MOV_X, dst=1, src=10),
                raw_insn(BPF_ALU64_ADD_K, dst=1, imm=-8),
            ]
        )
    else:
        prefix.append(raw_insn(BPF_ALU64_MOV_K, dst=1, imm=0))

    if to_size == 4:
        prefix.extend(
            [
                raw_insn(
                    BPF_ALU64_MOV_K,
                    dst=0,
                    imm=0 if to_value is None else to_value,
                ),
                raw_insn(BPF_STX_MEM_W, dst=10, src=0, off=-16),
                raw_insn(BPF_ALU64_MOV_X, dst=3, src=10),
                raw_insn(BPF_ALU64_ADD_K, dst=3, imm=-16),
            ]
        )
    else:
        prefix.append(raw_insn(BPF_ALU64_MOV_K, dst=3, imm=0))

    return b"".join(
        prefix
        + [
            raw_insn(BPF_ALU64_MOV_K, dst=2, imm=from_size),
            raw_insn(BPF_ALU64_MOV_K, dst=4, imm=to_size),
            raw_insn(BPF_ALU64_MOV_K, dst=5, imm=seed),
            raw_insn(BPF_CALL, imm=BPF_FUNC_CSUM_DIFF),
            raw_insn(BPF_ALU64_AND_K, dst=0, imm=mask),
            raw_insn(BPF_EXIT),
        ]
    )


def skb_load_bytes_first_byte_mask(
    mask: int,
    offset: int = 0,
    size: int = 4,
    original_ctx: bool = True,
) -> bytes:
    prefix = b""
    if not original_ctx:
        prefix = raw_insn(BPF_ALU64_MOV_K, dst=1, imm=0)
    return b"".join(
        [
            prefix,
            raw_insn(BPF_ALU64_MOV_K, dst=2, imm=offset),
            raw_insn(BPF_ALU64_MOV_X, dst=3, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=3, imm=-16),
            raw_insn(BPF_ALU64_MOV_K, dst=4, imm=size),
            raw_insn(BPF_CALL, imm=BPF_FUNC_SKB_LOAD_BYTES),
            raw_insn(BPF_LDX_MEM_B, dst=0, src=10, off=-16),
            raw_insn(BPF_ALU64_AND_K, dst=0, imm=mask),
            raw_insn(BPF_EXIT),
        ]
    )


def skb_load_bytes_relative_first_byte_mask(
    mask: int,
    offset: int = 0,
    size: int = 4,
    start_header: int = BPF_HDR_START_MAC,
    original_ctx: bool = True,
) -> bytes:
    prefix = b""
    if not original_ctx:
        prefix = raw_insn(BPF_ALU64_MOV_K, dst=1, imm=0)
    return b"".join(
        [
            prefix,
            raw_insn(BPF_ALU64_MOV_K, dst=2, imm=offset),
            raw_insn(BPF_ALU64_MOV_X, dst=3, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=3, imm=-16),
            raw_insn(BPF_ALU64_MOV_K, dst=4, imm=size),
            raw_insn(BPF_ALU64_MOV_K, dst=5, imm=start_header),
            raw_insn(BPF_CALL, imm=BPF_FUNC_SKB_LOAD_BYTES_RELATIVE),
            raw_insn(BPF_LDX_MEM_B, dst=0, src=10, off=-16),
            raw_insn(BPF_ALU64_AND_K, dst=0, imm=mask),
            raw_insn(BPF_EXIT),
        ]
    )


def skb_store_bytes_then_load_mask(
    mask: int,
    store_value: int = 0x11,
    offset: int = 0,
    size: int = 1,
    flags: int = 0,
    original_ctx: bool = True,
) -> bytes:
    prefix = b""
    if not original_ctx:
        prefix = raw_insn(BPF_ALU64_MOV_K, dst=1, imm=0)
    return b"".join(
        [
            prefix,
            raw_insn(BPF_ALU64_MOV_K, dst=0, imm=store_value),
            raw_insn(BPF_STX_MEM_B, dst=10, src=0, off=-1),
            raw_insn(BPF_ALU64_MOV_K, dst=2, imm=offset),
            raw_insn(BPF_ALU64_MOV_X, dst=3, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=3, imm=-1),
            raw_insn(BPF_ALU64_MOV_K, dst=4, imm=size),
            raw_insn(BPF_ALU64_MOV_K, dst=5, imm=flags),
            raw_insn(BPF_CALL, imm=BPF_FUNC_SKB_STORE_BYTES),
            raw_insn(BPF_ALU64_MOV_K, dst=2, imm=offset),
            raw_insn(BPF_ALU64_MOV_X, dst=3, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=3, imm=-16),
            raw_insn(BPF_ALU64_MOV_K, dst=4, imm=1),
            raw_insn(BPF_CALL, imm=BPF_FUNC_SKB_LOAD_BYTES),
            raw_insn(BPF_LDX_MEM_B, dst=0, src=10, off=-16),
            raw_insn(BPF_ALU64_AND_K, dst=0, imm=mask),
            raw_insn(BPF_EXIT),
        ]
    )


def skb_store_bytes_return_constant(
    store_value: int = 0x11,
    ret: int = 0,
    offset: int = 0,
    size: int = 1,
    flags: int = 0,
    original_ctx: bool = True,
) -> bytes:
    prefix = b""
    if not original_ctx:
        prefix = raw_insn(BPF_ALU64_MOV_K, dst=1, imm=0)
    return b"".join(
        [
            prefix,
            raw_insn(BPF_ALU64_MOV_K, dst=0, imm=store_value),
            raw_insn(BPF_STX_MEM_B, dst=10, src=0, off=-1),
            raw_insn(BPF_ALU64_MOV_K, dst=2, imm=offset),
            raw_insn(BPF_ALU64_MOV_X, dst=3, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=3, imm=-1),
            raw_insn(BPF_ALU64_MOV_K, dst=4, imm=size),
            raw_insn(BPF_ALU64_MOV_K, dst=5, imm=flags),
            raw_insn(BPF_CALL, imm=BPF_FUNC_SKB_STORE_BYTES),
            raw_insn(BPF_ALU64_MOV_K, dst=0, imm=ret),
            raw_insn(BPF_EXIT),
        ]
    )


def xdp_load_bytes_first_byte_mask(
    mask: int,
    offset: int = 0,
    size: int = 4,
    original_ctx: bool = True,
) -> bytes:
    prefix = b""
    if not original_ctx:
        prefix = raw_insn(BPF_ALU64_MOV_K, dst=1, imm=0)
    return b"".join(
        [
            prefix,
            raw_insn(BPF_ALU64_MOV_K, dst=2, imm=offset),
            raw_insn(BPF_ALU64_MOV_X, dst=3, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=3, imm=-16),
            raw_insn(BPF_ALU64_MOV_K, dst=4, imm=size),
            raw_insn(BPF_CALL, imm=BPF_FUNC_XDP_LOAD_BYTES),
            raw_insn(BPF_LDX_MEM_B, dst=0, src=10, off=-16),
            raw_insn(BPF_ALU64_AND_K, dst=0, imm=mask),
            raw_insn(BPF_EXIT),
        ]
    )


def xdp_store_bytes_then_load_mask(
    mask: int,
    store_value: int = 0x11,
    offset: int = 0,
    size: int = 1,
    original_ctx: bool = True,
) -> bytes:
    prefix = b""
    if not original_ctx:
        prefix = raw_insn(BPF_ALU64_MOV_K, dst=1, imm=0)
    return b"".join(
        [
            prefix,
            raw_insn(BPF_ALU64_MOV_K, dst=0, imm=store_value),
            raw_insn(BPF_STX_MEM_B, dst=10, src=0, off=-1),
            raw_insn(BPF_ALU64_MOV_K, dst=2, imm=offset),
            raw_insn(BPF_ALU64_MOV_X, dst=3, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=3, imm=-1),
            raw_insn(BPF_ALU64_MOV_K, dst=4, imm=size),
            raw_insn(BPF_CALL, imm=BPF_FUNC_XDP_STORE_BYTES),
            raw_insn(BPF_ALU64_MOV_K, dst=2, imm=offset),
            raw_insn(BPF_ALU64_MOV_X, dst=3, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=3, imm=-16),
            raw_insn(BPF_ALU64_MOV_K, dst=4, imm=1),
            raw_insn(BPF_CALL, imm=BPF_FUNC_XDP_LOAD_BYTES),
            raw_insn(BPF_LDX_MEM_B, dst=0, src=10, off=-16),
            raw_insn(BPF_ALU64_AND_K, dst=0, imm=mask),
            raw_insn(BPF_EXIT),
        ]
    )


def xdp_store_bytes_return_constant(
    store_value: int = 0x11,
    ret: int = 0,
    offset: int = 0,
    size: int = 1,
    original_ctx: bool = True,
) -> bytes:
    prefix = b""
    if not original_ctx:
        prefix = raw_insn(BPF_ALU64_MOV_K, dst=1, imm=0)
    return b"".join(
        [
            prefix,
            raw_insn(BPF_ALU64_MOV_K, dst=0, imm=store_value),
            raw_insn(BPF_STX_MEM_B, dst=10, src=0, off=-1),
            raw_insn(BPF_ALU64_MOV_K, dst=2, imm=offset),
            raw_insn(BPF_ALU64_MOV_X, dst=3, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=3, imm=-1),
            raw_insn(BPF_ALU64_MOV_K, dst=4, imm=size),
            raw_insn(BPF_CALL, imm=BPF_FUNC_XDP_STORE_BYTES),
            raw_insn(BPF_ALU64_MOV_K, dst=0, imm=ret),
            raw_insn(BPF_EXIT),
        ]
    )


def numa_node_id_mask(mask: int) -> bytes:
    return scalar_helper_mask(BPF_FUNC_GET_NUMA_NODE_ID, mask)


def current_cgroup_id_mask(mask: int) -> bytes:
    return scalar_helper_mask(BPF_FUNC_GET_CURRENT_CGROUP_ID, mask)


def cgroup_classid_mask(mask: int, original_ctx: bool = True) -> bytes:
    return ctx_helper_mask(BPF_FUNC_GET_CGROUP_CLASSID, mask, original_ctx)


def route_realm_mask(mask: int, original_ctx: bool = True) -> bytes:
    return ctx_helper_mask(BPF_FUNC_GET_ROUTE_REALM, mask, original_ctx)


def ctx_helper_mask(helper_id: int, mask: int, original_ctx: bool = True) -> bytes:
    prefix = b""
    if not original_ctx:
        prefix = raw_insn(BPF_ALU64_MOV_K, dst=1, imm=0)
    return (
        prefix
        + raw_insn(BPF_CALL, imm=helper_id)
        + raw_insn(BPF_ALU64_AND_K, dst=0, imm=mask)
        + raw_insn(BPF_EXIT)
    )


def netns_cookie_mask(mask: int, original_ctx: bool = True) -> bytes:
    return ctx_helper_mask(BPF_FUNC_GET_NETNS_COOKIE, mask, original_ctx)


def hash_recalc_mask(mask: int, original_ctx: bool = True) -> bytes:
    return ctx_helper_mask(BPF_FUNC_GET_HASH_RECALC, mask, original_ctx)


def skb_cgroup_id_mask(mask: int, original_ctx: bool = True) -> bytes:
    return ctx_helper_mask(BPF_FUNC_SKB_CGROUP_ID, mask, original_ctx)


def skb_ancestor_cgroup_id_mask(
    mask: int, original_ctx: bool = True, level: int = 0
) -> bytes:
    prefix = b""
    if not original_ctx:
        prefix = raw_insn(BPF_ALU64_MOV_K, dst=1, imm=0)
    return (
        prefix
        + raw_insn(BPF_ALU64_MOV_K, dst=2, imm=level)
        + raw_insn(BPF_CALL, imm=BPF_FUNC_SKB_ANCESTOR_CGROUP_ID)
        + raw_insn(BPF_ALU64_AND_K, dst=0, imm=mask)
        + raw_insn(BPF_EXIT)
    )


def skb_cgroup_classid_mask(mask: int, original_ctx: bool = True) -> bytes:
    return ctx_helper_mask(BPF_FUNC_SKB_CGROUP_CLASSID, mask, original_ctx)


def sk_cgroup_id_mask(mask: int, original_ctx: bool = True) -> bytes:
    return ctx_helper_mask(BPF_FUNC_SK_CGROUP_ID, mask, original_ctx)


def sk_ancestor_cgroup_id_mask(
    mask: int, original_ctx: bool = True, level: int = 0
) -> bytes:
    prefix = b""
    if not original_ctx:
        prefix = raw_insn(BPF_ALU64_MOV_K, dst=1, imm=0)
    return (
        prefix
        + raw_insn(BPF_ALU64_MOV_K, dst=2, imm=level)
        + raw_insn(BPF_CALL, imm=BPF_FUNC_SK_ANCESTOR_CGROUP_ID)
        + raw_insn(BPF_ALU64_AND_K, dst=0, imm=mask)
        + raw_insn(BPF_EXIT)
    )


def socket_cookie_mask(mask: int, original_ctx: bool = True) -> bytes:
    return ctx_helper_mask(BPF_FUNC_GET_SOCKET_COOKIE, mask, original_ctx)


def socket_uid_mask(mask: int, original_ctx: bool = True) -> bytes:
    return ctx_helper_mask(BPF_FUNC_GET_SOCKET_UID, mask, original_ctx)


def xdp_get_buff_len_mask(mask: int, original_ctx: bool = True) -> bytes:
    return ctx_helper_mask(BPF_FUNC_XDP_GET_BUFF_LEN, mask, original_ctx)


def func_ip_mask(mask: int, original_ctx: bool = True) -> bytes:
    return ctx_helper_mask(BPF_FUNC_GET_FUNC_IP, mask, original_ctx)


def attach_cookie_mask(mask: int, original_ctx: bool = True) -> bytes:
    return ctx_helper_mask(BPF_FUNC_GET_ATTACH_COOKIE, mask, original_ctx)


def get_func_arg_cnt_mask(mask: int, original_ctx: bool = True) -> bytes:
    return ctx_helper_mask(BPF_FUNC_GET_FUNC_ARG_CNT, mask, original_ctx)


def get_func_arg_first_byte_mask(
    mask: int, original_ctx: bool = True, arg_index: int = 0
) -> bytes:
    prefix = b""
    if not original_ctx:
        prefix = raw_insn(BPF_ALU64_MOV_K, dst=1, imm=0)
    return b"".join(
        [
            prefix,
            raw_insn(BPF_ALU64_MOV_K, dst=2, imm=arg_index),
            raw_insn(BPF_ALU64_MOV_X, dst=3, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=3, imm=-16),
            raw_insn(BPF_CALL, imm=BPF_FUNC_GET_FUNC_ARG),
            raw_insn(BPF_LDX_MEM_B, dst=0, src=10, off=-16),
            raw_insn(BPF_ALU64_AND_K, dst=0, imm=mask),
            raw_insn(BPF_EXIT),
        ]
    )


def get_func_ret_first_byte_mask(mask: int, original_ctx: bool = True) -> bytes:
    prefix = b""
    if not original_ctx:
        prefix = raw_insn(BPF_ALU64_MOV_K, dst=1, imm=0)
    return b"".join(
        [
            prefix,
            raw_insn(BPF_ALU64_MOV_X, dst=2, src=10),
            raw_insn(BPF_ALU64_ADD_K, dst=2, imm=-16),
            raw_insn(BPF_CALL, imm=BPF_FUNC_GET_FUNC_RET),
            raw_insn(BPF_LDX_MEM_B, dst=0, src=10, off=-16),
            raw_insn(BPF_ALU64_AND_K, dst=0, imm=mask),
            raw_insn(BPF_EXIT),
        ]
    )


def get_retval_mask(mask: int) -> bytes:
    return scalar_helper_mask(BPF_FUNC_GET_RETVAL, mask)


def set_retval_call(retval: int = 1) -> bytes:
    return b"".join(
        [
            raw_insn(BPF_ALU64_MOV_K, dst=1, imm=retval),
            raw_insn(BPF_CALL, imm=BPF_FUNC_SET_RETVAL),
            raw_insn(BPF_EXIT),
        ]
    )


def current_ancestor_cgroup_id_mask(mask: int, level: int = 0) -> bytes:
    return (
        raw_insn(BPF_ALU64_MOV_K, dst=1, imm=level)
        + raw_insn(BPF_CALL, imm=BPF_FUNC_GET_CURRENT_ANCESTOR_CGROUP_ID)
        + raw_insn(BPF_ALU64_AND_K, dst=0, imm=mask)
        + raw_insn(BPF_EXIT)
    )


def trace_printk() -> bytes:
    return raw_insn(BPF_CALL, imm=BPF_FUNC_TRACE_PRINTK) + raw_insn(BPF_EXIT)


def packet_byte(offset: int) -> bytes:
    return raw_insn(BPF_LDX_MEM_B, dst=0, src=1, off=offset) + raw_insn(BPF_EXIT)
