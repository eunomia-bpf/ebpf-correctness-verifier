/* copy from linux/bpf.h, linux/bpf_common.h
 * commit: 9e6c535c64adf6155e4a11fe8d63b384fe3452f8
 */

#pragma once

/* Instruction classes */
#define BPF_CLASS(code) ((code) & 0x07)
#define   BPF_LD    0x00
#define   BPF_LDX   0x01
#define   BPF_ST    0x02
#define   BPF_STX   0x03
#define   BPF_ALU   0x04
#define   BPF_JMP   0x05
#define   BPF_RET   0x06
#define   BPF_MISC  0x07

/* ld/ldx fields */
#define BPF_SIZE(code)  ((code) & 0x18)
#define   BPF_W   0x00 /* 32-bit */
#define   BPF_H   0x08 /* 16-bit */
#define   BPF_B   0x10 /*  8-bit */
/* eBPF   BPF_DW    0x18  64-bit */
#define BPF_MODE(code)  ((code) & 0xe0)
#define   BPF_IMM   0x00
#define   BPF_ABS   0x20
#define   BPF_IND   0x40
#define   BPF_MEM   0x60
#define   BPF_LEN   0x80
#define   BPF_MSH   0xa0

/* alu/jmp fields */
#define BPF_OP(code)    ((code) & 0xf0)
#define   BPF_ADD   0x00
#define   BPF_SUB   0x10
#define   BPF_MUL   0x20
#define   BPF_DIV   0x30
#define   BPF_OR    0x40
#define   BPF_AND   0x50
#define   BPF_LSH   0x60
#define   BPF_RSH   0x70
#define   BPF_NEG   0x80
#define   BPF_MOD   0x90
#define   BPF_XOR   0xa0

#define   BPF_JA    0x00
#define   BPF_JEQ   0x10
#define   BPF_JGT   0x20
#define   BPF_JGE   0x30
#define   BPF_JSET  0x40
#define BPF_SRC(code)   ((code) & 0x08)
#define   BPF_K     0x00
#define   BPF_X     0x08

/* instruction classes */
#define BPF_JMP32 0x06  /* jmp mode in word width */
#define BPF_ALU64 0x07  /* alu mode in double word width */

/* ld/ldx fields */
#define BPF_DW    0x18  /* double word (64-bit) */
#define BPF_XADD  0xc0  /* exclusive add */

/* alu/jmp fields */
#define BPF_MOV   0xb0  /* mov reg to reg */
#define BPF_ARSH  0xc0  /* sign extending arithmetic shift right */

/* change endianness of a register */
#define BPF_END   0xd0  /* flags for endianness conversion: */
#define BPF_TO_LE 0x00  /* convert to little-endian */
#define BPF_TO_BE 0x08  /* convert to big-endian */
#define BPF_FROM_LE BPF_TO_LE
#define BPF_FROM_BE BPF_TO_BE

/* jmp encodings */
#define BPF_JNE   0x50  /* jump != */
#define BPF_JLT   0xa0  /* LT is unsigned, '<' */
#define BPF_JLE   0xb0  /* LE is unsigned, '<=' */
#define BPF_JSGT  0x60  /* SGT is signed '>', GT in x86 */
#define BPF_JSGE  0x70  /* SGE is signed '>=', GE in x86 */
#define BPF_JSLT  0xc0  /* SLT is signed, '<' */
#define BPF_JSLE  0xd0  /* SLE is signed, '<=' */
#define BPF_CALL  0x80  /* function call */
#define BPF_EXIT  0x90  /* function return */

/* Register numbers */
enum {
  BPF_REG_0 = 0,
  BPF_REG_1,
  BPF_REG_2,
  BPF_REG_3,
  BPF_REG_4,
  BPF_REG_5,
  BPF_REG_6,
  BPF_REG_7,
  BPF_REG_8,
  BPF_REG_9,
  BPF_REG_10,
  __MAX_BPF_REG,
};

#define __BPF_FUNC_MAPPER(FN)   \
  FN(unspec),     \
  FN(map_lookup_elem),    \
  FN(map_update_elem),    \
  FN(map_delete_elem),    \
  FN(probe_read),     \
  FN(ktime_get_ns),   \
  FN(trace_printk),   \
  FN(get_prandom_u32),    \
  FN(get_smp_processor_id), \
  FN(skb_store_bytes),    \
  FN(l3_csum_replace),    \
  FN(l4_csum_replace),    \
  FN(tail_call),      \
  FN(clone_redirect),   \
  FN(get_current_pid_tgid), \
  FN(get_current_uid_gid),  \
  FN(get_current_comm),   \
  FN(get_cgroup_classid),   \
  FN(skb_vlan_push),    \
  FN(skb_vlan_pop),   \
  FN(skb_get_tunnel_key),   \
  FN(skb_set_tunnel_key),   \
  FN(perf_event_read),    \
  FN(redirect),     \
  FN(get_route_realm),    \
  FN(perf_event_output),    \
  FN(skb_load_bytes),   \
  FN(get_stackid),    \
  FN(csum_diff),      \
  FN(skb_get_tunnel_opt),   \
  FN(skb_set_tunnel_opt),   \
  FN(skb_change_proto),   \
  FN(skb_change_type),    \
  FN(skb_under_cgroup),   \
  FN(get_hash_recalc),    \
  FN(get_current_task),   \
  FN(probe_write_user),   \
  FN(current_task_under_cgroup),  \
  FN(skb_change_tail),    \
  FN(skb_pull_data),    \
  FN(csum_update),    \
  FN(set_hash_invalid),   \
  FN(get_numa_node_id),   \
  FN(skb_change_head),    \
  FN(xdp_adjust_head),    \
  FN(probe_read_str),   \
  FN(get_socket_cookie),    \
  FN(get_socket_uid),   \
  FN(set_hash),     \
  FN(setsockopt),     \
  FN(skb_adjust_room),    \
  FN(redirect_map),   \
  FN(sk_redirect_map),    \
  FN(sock_map_update),    \
  FN(xdp_adjust_meta),    \
  FN(perf_event_read_value),  \
  FN(perf_prog_read_value), \
  FN(getsockopt),     \
  FN(override_return),    \
  FN(sock_ops_cb_flags_set),  \
  FN(msg_redirect_map),   \
  FN(msg_apply_bytes),    \
  FN(msg_cork_bytes),   \
  FN(msg_pull_data),    \
  FN(bind),     \
  FN(xdp_adjust_tail),    \
  FN(skb_get_xfrm_state),   \
  FN(get_stack),      \
  FN(skb_load_bytes_relative),  \
  FN(fib_lookup),     \
  FN(sock_hash_update),   \
  FN(msg_redirect_hash),    \
  FN(sk_redirect_hash),   \
  FN(lwt_push_encap),   \
  FN(lwt_seg6_store_bytes), \
  FN(lwt_seg6_adjust_srh),  \
  FN(lwt_seg6_action),    \
  FN(rc_repeat),      \
  FN(rc_keydown),     \
  FN(skb_cgroup_id),    \
  FN(get_current_cgroup_id),  \
  FN(get_local_storage),    \
  FN(sk_select_reuseport),  \
  FN(skb_ancestor_cgroup_id), \
  FN(sk_lookup_tcp),    \
  FN(sk_lookup_udp),    \
  FN(sk_release),     \
  FN(map_push_elem),    \
  FN(map_pop_elem),   \
  FN(map_peek_elem),    \
  FN(msg_push_data),    \
  FN(msg_pop_data),   \
  FN(rc_pointer_rel),   \
  FN(spin_lock),      \
  FN(spin_unlock),    \
  FN(sk_fullsock),    \
  FN(tcp_sock),     \
  FN(skb_ecn_set_ce),   \
  FN(get_listener_sock),    \
  FN(skc_lookup_tcp),   \
  FN(tcp_check_syncookie),  \
  FN(sysctl_get_name),    \
  FN(sysctl_get_current_value), \
  FN(sysctl_get_new_value), \
  FN(sysctl_set_new_value), \
  FN(strtol),     \
  FN(strtoul),      \
  FN(sk_storage_get),   \
  FN(sk_storage_delete),    \
  FN(send_signal),    \
  FN(tcp_gen_syncookie),    \
  FN(skb_output),     \
  FN(probe_read_user),    \
  FN(probe_read_kernel),    \
  FN(probe_read_user_str),  \
  FN(probe_read_kernel_str),  \
  FN(tcp_send_ack),   \
  FN(send_signal_thread),   \
  FN(jiffies64),      \
  FN(read_branch_records),  \
  FN(get_ns_current_pid_tgid), \
  FN(xdp_output),     \
  FN(get_netns_cookie),   \
  FN(get_current_ancestor_cgroup_id), \
  FN(sk_assign),      \
  FN(ktime_get_boot_ns),  \
  FN(seq_printf),     \
  FN(seq_write),      \
  FN(sk_cgroup_id),     \
  FN(sk_ancestor_cgroup_id), \
  FN(ringbuf_output),    \
  FN(ringbuf_reserve),   \
  FN(ringbuf_submit),    \
  FN(ringbuf_discard),   \
  FN(ringbuf_query),   \
  FN(csum_level),     \
  FN(skc_to_tcp6_sock),  \
  FN(skc_to_tcp_sock),   \
  FN(skc_to_tcp_timewait_sock), \
  FN(skc_to_tcp_request_sock), \
  FN(skc_to_udp6_sock),  \
  FN(get_task_stack),   \
  FN(load_hdr_opt),    \
  FN(store_hdr_opt),   \
  FN(reserve_hdr_opt),   \
  FN(inode_storage_get),  \
  FN(inode_storage_delete), \
  FN(d_path),      \
  FN(copy_from_user),   \
  FN(snprintf_btf),    \
  FN(seq_printf_btf),    \
  FN(skb_cgroup_classid), \
  FN(redirect_neigh),    \
  FN(per_cpu_ptr),    \
  FN(this_cpu_ptr),   \
  FN(redirect_peer),    \
  FN(task_storage_get),  \
  FN(task_storage_delete), \
  FN(get_current_task_btf), \
  FN(bprm_opts_set),    \
  FN(ktime_get_coarse_ns), \
  FN(ima_inode_hash),    \
  FN(sock_from_file),    \
  FN(check_mtu),     \
  FN(for_each_map_elem),   \
  FN(snprintf),      \
  FN(sys_bpf),     \
  FN(btf_find_by_name_kind), \
  FN(sys_close),     \
  FN(timer_init),      \
  FN(timer_set_callback),  \
  FN(timer_start),   \
  FN(timer_cancel),    \
  FN(get_func_ip),   \
  FN(get_attach_cookie), \
  FN(task_pt_regs),    \
  FN(get_branch_snapshot), \
  FN(trace_vprintk),   \
  FN(skc_to_unix_sock),  \
  FN(kallsyms_lookup_name), \
  FN(find_vma),     \
  FN(loop),      \
  FN(strncmp),     \
  FN(get_func_arg),   \
  FN(get_func_ret),   \
  FN(get_func_arg_cnt), \
  FN(get_retval),    \
  FN(set_retval),    \
  FN(xdp_get_buff_len),  \
  FN(xdp_load_bytes),   \
  FN(xdp_store_bytes),    \
  FN(copy_from_user_task), \
  FN(skb_set_tstamp),   \
  FN(ima_file_hash),    \
  FN(kptr_xchg),     \
  FN(map_lookup_percpu_elem), \
  FN(skc_to_mptcp_sock),   \
  FN(dynptr_from_mem),   \
  FN(ringbuf_reserve_dynptr), \
  FN(ringbuf_submit_dynptr),  \
  FN(ringbuf_discard_dynptr), \
  FN(dynptr_read),   \
  FN(dynptr_write),    \
  FN(dynptr_data),   \
  FN(tcp_raw_gen_syncookie_ipv4), \
  FN(tcp_raw_gen_syncookie_ipv6), \
  FN(tcp_raw_check_syncookie_ipv4), \
  FN(tcp_raw_check_syncookie_ipv6), \
  FN(ktime_get_tai_ns),

/* integer value in 'imm' field of BPF_CALL instruction selects which helper
 * function eBPF program intends to call
 */
#define __BPF_ENUM_FN(x) BPF_FUNC_ ## x
enum bpf_func_id {
  __BPF_FUNC_MAPPER(__BPF_ENUM_FN)
  __BPF_FUNC_MAX_ID,
};
#undef __BPF_ENUM_FN

static inline bool bpf_helper_returns_symbolic_u32(int func_id) {
  return func_id == BPF_FUNC_get_prandom_u32 ||
         func_id == BPF_FUNC_get_smp_processor_id ||
         func_id == BPF_FUNC_get_numa_node_id;
}

static inline bool bpf_helper_returns_symbolic_u64(int func_id) {
  return func_id == BPF_FUNC_ktime_get_ns ||
         func_id == BPF_FUNC_ktime_get_boot_ns ||
         func_id == BPF_FUNC_ktime_get_coarse_ns ||
         func_id == BPF_FUNC_ktime_get_tai_ns ||
         func_id == BPF_FUNC_get_current_pid_tgid ||
         func_id == BPF_FUNC_get_current_uid_gid ||
         func_id == BPF_FUNC_get_current_task ||
         func_id == BPF_FUNC_get_current_task_btf ||
         func_id == BPF_FUNC_get_current_cgroup_id ||
         func_id == BPF_FUNC_get_retval ||
         func_id == BPF_FUNC_jiffies64;
}

static inline bool bpf_helper_is_current_ancestor_cgroup_id(int func_id) {
  return func_id == BPF_FUNC_get_current_ancestor_cgroup_id;
}

static inline bool bpf_helper_is_skb_ancestor_cgroup_id(int func_id) {
  return func_id == BPF_FUNC_skb_ancestor_cgroup_id;
}

static inline bool bpf_helper_is_sk_ancestor_cgroup_id(int func_id) {
  return func_id == BPF_FUNC_sk_ancestor_cgroup_id;
}

static inline bool bpf_helper_returns_ctx_symbolic_u64(int func_id) {
  return func_id == BPF_FUNC_get_netns_cookie ||
         func_id == BPF_FUNC_get_socket_cookie ||
         func_id == BPF_FUNC_skb_cgroup_id ||
         func_id == BPF_FUNC_sk_cgroup_id ||
         func_id == BPF_FUNC_get_func_ip ||
         func_id == BPF_FUNC_get_attach_cookie ||
         func_id == BPF_FUNC_get_func_arg_cnt ||
         func_id == BPF_FUNC_xdp_get_buff_len;
}

static inline bool bpf_helper_returns_ctx_symbolic_u32(int func_id) {
  return func_id == BPF_FUNC_get_socket_uid ||
         func_id == BPF_FUNC_get_hash_recalc ||
         func_id == BPF_FUNC_get_cgroup_classid ||
         func_id == BPF_FUNC_get_route_realm ||
         func_id == BPF_FUNC_skb_cgroup_classid;
}

static inline bool bpf_helper_is_probe_read(int func_id) {
  return func_id == BPF_FUNC_probe_read ||
         func_id == BPF_FUNC_probe_read_user ||
         func_id == BPF_FUNC_probe_read_kernel;
}

static inline bool bpf_helper_is_copy_from_user(int func_id) {
  return func_id == BPF_FUNC_copy_from_user;
}

static inline bool bpf_helper_is_probe_read_str(int func_id) {
  return func_id == BPF_FUNC_probe_read_str ||
         func_id == BPF_FUNC_probe_read_user_str ||
         func_id == BPF_FUNC_probe_read_kernel_str;
}

static inline bool bpf_helper_is_get_stack(int func_id) {
  return func_id == BPF_FUNC_get_stack;
}

static inline bool bpf_helper_is_get_branch_snapshot(int func_id) {
  return func_id == BPF_FUNC_get_branch_snapshot;
}

static inline bool bpf_helper_is_get_func_ret(int func_id) {
  return func_id == BPF_FUNC_get_func_ret;
}

static inline bool bpf_helper_is_get_func_arg(int func_id) {
  return func_id == BPF_FUNC_get_func_arg;
}

static inline bool bpf_helper_is_read_branch_records(int func_id) {
  return func_id == BPF_FUNC_read_branch_records;
}

static inline bool bpf_helper_is_get_ns_current_pid_tgid(int func_id) {
  return func_id == BPF_FUNC_get_ns_current_pid_tgid;
}

static inline bool bpf_helper_is_get_stackid(int func_id) {
  return func_id == BPF_FUNC_get_stackid;
}

static inline bool bpf_helper_is_skb_under_cgroup(int func_id) {
  return func_id == BPF_FUNC_skb_under_cgroup;
}

static inline bool bpf_helper_is_current_task_under_cgroup(int func_id) {
  return func_id == BPF_FUNC_current_task_under_cgroup;
}

static inline bool bpf_helper_is_ringbuf_query(int func_id) {
  return func_id == BPF_FUNC_ringbuf_query;
}

static inline bool bpf_helper_is_perf_event_read(int func_id) {
  return func_id == BPF_FUNC_perf_event_read;
}

static inline bool bpf_helper_is_perf_event_read_value(int func_id) {
  return func_id == BPF_FUNC_perf_event_read_value;
}

static inline bool bpf_helper_is_perf_prog_read_value(int func_id) {
  return func_id == BPF_FUNC_perf_prog_read_value;
}

static inline bool bpf_helper_is_csum_diff(int func_id) {
  return func_id == BPF_FUNC_csum_diff;
}

static inline bool bpf_helper_is_skb_load_bytes(int func_id) {
  return func_id == BPF_FUNC_skb_load_bytes;
}

static inline bool bpf_helper_is_skb_load_bytes_relative(int func_id) {
  return func_id == BPF_FUNC_skb_load_bytes_relative;
}

static inline bool bpf_helper_is_skb_store_bytes(int func_id) {
  return func_id == BPF_FUNC_skb_store_bytes;
}

static inline bool bpf_helper_is_xdp_load_bytes(int func_id) {
  return func_id == BPF_FUNC_xdp_load_bytes;
}

static inline bool bpf_helper_is_xdp_store_bytes(int func_id) {
  return func_id == BPF_FUNC_xdp_store_bytes;
}

static inline unsigned int bpf_helper_symbolic_u32_slots(int func_id) {
  if (func_id == BPF_FUNC_get_current_comm) {
    return 4;
  }
  if (bpf_helper_is_probe_read_str(func_id)) {
    return 6;
  }
  if (bpf_helper_is_get_stack(func_id)) {
    return 6;
  }
  if (bpf_helper_is_get_branch_snapshot(func_id)) {
    return 6;
  }
  if (bpf_helper_is_get_func_arg(func_id) ||
      bpf_helper_is_get_func_ret(func_id)) {
    return 2;
  }
  if (bpf_helper_is_read_branch_records(func_id)) {
    return 8;
  }
  if (bpf_helper_is_get_ns_current_pid_tgid(func_id)) {
    return 2;
  }
  if (bpf_helper_is_get_stackid(func_id)) {
    return 2;
  }
  if (bpf_helper_is_skb_under_cgroup(func_id) ||
      bpf_helper_is_current_task_under_cgroup(func_id)) {
    return 2;
  }
  if (bpf_helper_is_ringbuf_query(func_id)) {
    return 2;
  }
  if (bpf_helper_is_perf_event_read(func_id)) {
    return 2;
  }
  if (bpf_helper_is_perf_event_read_value(func_id) ||
      bpf_helper_is_perf_prog_read_value(func_id)) {
    return 6;
  }
  if (bpf_helper_returns_symbolic_u32(func_id)) {
    return 1;
  }
  if (bpf_helper_returns_symbolic_u64(func_id)) {
    return 2;
  }
  if (bpf_helper_is_current_ancestor_cgroup_id(func_id)) {
    return 2;
  }
  if (bpf_helper_is_skb_ancestor_cgroup_id(func_id) ||
      bpf_helper_is_sk_ancestor_cgroup_id(func_id)) {
    return 2;
  }
  if (bpf_helper_returns_ctx_symbolic_u64(func_id)) {
    return 2;
  }
  if (bpf_helper_returns_ctx_symbolic_u32(func_id)) {
    return 1;
  }
  return 0;
}

enum bpf_map_type {
  BPF_MAP_TYPE_UNSPEC,
  BPF_MAP_TYPE_HASH,
  BPF_MAP_TYPE_ARRAY,
  BPF_MAP_TYPE_PROG_ARRAY,
  BPF_MAP_TYPE_PERF_EVENT_ARRAY,
  BPF_MAP_TYPE_PERCPU_HASH,
  BPF_MAP_TYPE_PERCPU_ARRAY,
  BPF_MAP_TYPE_STACK_TRACE,
  BPF_MAP_TYPE_CGROUP_ARRAY,
  BPF_MAP_TYPE_LRU_HASH,
  BPF_MAP_TYPE_LRU_PERCPU_HASH,
  BPF_MAP_TYPE_LPM_TRIE,
  BPF_MAP_TYPE_ARRAY_OF_MAPS,
  BPF_MAP_TYPE_HASH_OF_MAPS,
  BPF_MAP_TYPE_DEVMAP,
  BPF_MAP_TYPE_SOCKMAP,
  BPF_MAP_TYPE_CPUMAP,
  BPF_MAP_TYPE_XSKMAP,
  BPF_MAP_TYPE_SOCKHASH,
  BPF_MAP_TYPE_CGROUP_STORAGE,
  BPF_MAP_TYPE_REUSEPORT_SOCKARRAY,
  BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE,
  BPF_MAP_TYPE_QUEUE,
  BPF_MAP_TYPE_STACK,
  BPF_MAP_TYPE_SK_STORAGE,
  BPF_MAP_TYPE_DEVMAP_HASH,
  BPF_MAP_TYPE_STRUCT_OPS,
  BPF_MAP_TYPE_RINGBUF,
};

enum {
  BPF_F_INDEX_MASK = 0xffffffffULL,
  BPF_F_CURRENT_CPU = BPF_F_INDEX_MASK,
};

enum {
  BPF_RB_AVAIL_DATA = 0,
  BPF_RB_RING_SIZE = 1,
  BPF_RB_CONS_POS = 2,
  BPF_RB_PROD_POS = 3,
};

static inline bool bpf_map_type_is_percpu(int map_type) {
  return map_type == BPF_MAP_TYPE_PERCPU_HASH ||
         map_type == BPF_MAP_TYPE_PERCPU_ARRAY ||
         map_type == BPF_MAP_TYPE_LRU_PERCPU_HASH;
}
