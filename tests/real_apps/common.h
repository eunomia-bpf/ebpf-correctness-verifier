#define SEC(NAME) __attribute__((section(NAME), used))

typedef unsigned char __u8;
typedef unsigned int __u32;
typedef unsigned long long __u64;

struct bpf_map_def {
  __u32 type;
  __u32 key_size;
  __u32 value_size;
  __u32 max_entries;
  __u32 map_flags;
};

struct bpf_pidns_info {
  __u32 pid;
  __u32 tgid;
};

struct bpf_perf_event_value {
  __u64 counter;
  __u64 enabled;
  __u64 running;
};

#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_PROG_ARRAY 3
#define BPF_MAP_TYPE_PERF_EVENT_ARRAY 4
#define BPF_MAP_TYPE_PERCPU_HASH 5
#define BPF_MAP_TYPE_PERCPU_ARRAY 6
#define BPF_MAP_TYPE_STACK_TRACE 7
#define BPF_MAP_TYPE_CGROUP_ARRAY 8
#define BPF_MAP_TYPE_LRU_HASH 9
#define BPF_MAP_TYPE_LRU_PERCPU_HASH 10
#define BPF_MAP_TYPE_QUEUE 22
#define BPF_MAP_TYPE_RINGBUF 27
#define BPF_ANY 0
#define BPF_NOEXIST 1
#define BPF_EXIST 2
#define BPF_F_CURRENT_CPU 0xffffffffULL
#define BPF_RB_AVAIL_DATA 0
#define BPF_RB_RING_SIZE 1
#define BPF_RB_CONS_POS 2
#define BPF_RB_PROD_POS 3
#define BPF_HDR_START_MAC 0
#define BPF_HDR_START_NET 1
#define XDP_DROP 1
#define XDP_PASS 2
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value,
                                   __u64 flags) = (void *)2;
static long (*bpf_map_delete_elem)(void *map, const void *key) = (void *)3;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static long (*bpf_trace_printk)(const char *fmt, int fmt_size) = (void *)6;
static __u32 (*bpf_get_prandom_u32)(void) = (void *)7;
static __u32 (*bpf_get_smp_processor_id)(void) = (void *)8;
static long (*bpf_tail_call)(void *ctx, void *prog_array_map, __u32 index) =
    (void *)12;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static __u64 (*bpf_get_current_uid_gid)(void) = (void *)15;
static long (*bpf_get_current_comm)(void *buf, __u32 size_of_buf) = (void *)16;
static __u32 (*bpf_get_cgroup_classid)(void *ctx) = (void *)17;
static __u64 (*bpf_perf_event_read)(void *map, __u64 flags) = (void *)22;
static long (*bpf_redirect)(__u32 ifindex, __u64 flags) = (void *)23;
static long (*bpf_perf_event_read_value)(void *map, __u64 flags,
                                         struct bpf_perf_event_value *buf,
                                         __u32 buf_size) = (void *)55;
static long (*bpf_perf_prog_read_value)(void *ctx,
                                        struct bpf_perf_event_value *buf,
                                        __u32 buf_size) = (void *)56;
static __u32 (*bpf_get_route_realm)(void *ctx) = (void *)24;
static long (*bpf_skb_under_cgroup)(void *ctx, void *map, __u32 index) =
    (void *)33;
static long (*bpf_skb_store_bytes)(void *ctx, __u32 offset, const void *from,
                                   __u32 len, __u64 flags) = (void *)9;
static long (*bpf_skb_load_bytes)(void *ctx, __u32 offset, void *to,
                                  __u32 len) = (void *)26;
static long (*bpf_get_stackid)(void *ctx, void *map, __u64 flags) = (void *)27;
static long (*bpf_csum_diff)(const void *from, __u32 from_size, const void *to,
                             __u32 to_size, __u32 seed) = (void *)28;
static long (*bpf_skb_load_bytes_relative)(void *ctx, __u32 offset, void *to,
                                           __u32 len,
                                           __u32 start_header) = (void *)68;
static __u64 (*bpf_get_current_task)(void) = (void *)35;
static long (*bpf_current_task_under_cgroup)(void *map, __u32 index) =
    (void *)37;
static __u32 (*bpf_get_hash_recalc)(void *ctx) = (void *)34;
static __u32 (*bpf_get_numa_node_id)(void) = (void *)42;
static long (*bpf_probe_read_str)(void *dst, __u32 size,
                                  const void *unsafe_ptr) = (void *)45;
static __u64 (*bpf_get_socket_cookie)(void *ctx) = (void *)46;
static __u32 (*bpf_get_socket_uid)(void *ctx) = (void *)47;
static __u64 (*bpf_get_current_cgroup_id)(void) = (void *)80;
static __u64 (*bpf_skb_ancestor_cgroup_id)(void *ctx, int ancestor_level) =
    (void *)83;
static __u64 (*bpf_get_current_ancestor_cgroup_id)(int ancestor_level) =
    (void *)123;
static __u64 (*bpf_ringbuf_query)(void *ringbuf, __u64 flags) = (void *)134;
static __u64 (*bpf_skb_cgroup_id)(void *ctx) = (void *)79;
static __u32 (*bpf_skb_cgroup_classid)(void *ctx) = (void *)151;
static __u64 (*bpf_sk_cgroup_id)(void *ctx) = (void *)128;
static __u64 (*bpf_sk_ancestor_cgroup_id)(void *ctx, int ancestor_level) =
    (void *)129;
static long (*bpf_probe_read)(void *dst, __u32 size,
                              const void *unsafe_ptr) = (void *)4;
static long (*bpf_probe_read_user)(void *dst, __u32 size,
                                   const void *unsafe_ptr) = (void *)112;
static long (*bpf_probe_read_kernel)(void *dst, __u32 size,
                                     const void *unsafe_ptr) = (void *)113;
static long (*bpf_probe_read_user_str)(void *dst, __u32 size,
                                       const void *unsafe_ptr) = (void *)114;
static long (*bpf_probe_read_kernel_str)(void *dst, __u32 size,
                                         const void *unsafe_ptr) = (void *)115;
static long (*bpf_get_stack)(void *ctx, void *buf, __u32 size,
                             __u64 flags) = (void *)67;
static long (*bpf_read_branch_records)(void *ctx, void *buf, __u32 size,
                                       __u64 flags) = (void *)119;
static long (*bpf_get_ns_current_pid_tgid)(__u64 dev, __u64 ino,
                                           struct bpf_pidns_info *nsdata,
                                           __u32 size) = (void *)120;
static __u64 (*bpf_get_netns_cookie)(void *ctx) = (void *)122;
static __u64 (*bpf_ktime_get_boot_ns)(void) = (void *)125;
static long (*bpf_copy_from_user)(void *dst, __u32 size,
                                  const void *unsafe_ptr) = (void *)148;
static __u64 (*bpf_get_current_task_btf)(void) = (void *)158;
static __u64 (*bpf_ktime_get_coarse_ns)(void) = (void *)160;
static __u64 (*bpf_get_func_ip)(void *ctx) = (void *)173;
static __u64 (*bpf_get_attach_cookie)(void *ctx) = (void *)174;
static long (*bpf_get_branch_snapshot)(void *entries, __u32 size,
                                       __u64 flags) = (void *)176;
static long (*bpf_get_func_arg)(void *ctx, __u32 n, __u64 *value) = (void *)183;
static long (*bpf_get_func_ret)(void *ctx, __u64 *value) = (void *)184;
static long (*bpf_get_func_arg_cnt)(void *ctx) = (void *)185;
static int (*bpf_get_retval)(void) = (void *)186;
static __u64 (*bpf_xdp_get_buff_len)(void *ctx) = (void *)188;
static long (*bpf_xdp_load_bytes)(void *ctx, __u32 offset, void *buf,
                                  __u32 len) = (void *)189;
static long (*bpf_xdp_store_bytes)(void *ctx, __u32 offset, const void *buf,
                                   __u32 len) = (void *)190;
static void *(*bpf_map_lookup_percpu_elem)(void *map, const void *key,
                                           __u32 cpu) = (void *)195;
static __u64 (*bpf_ktime_get_tai_ns)(void) = (void *)208;
