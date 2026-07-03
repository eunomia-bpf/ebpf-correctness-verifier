#include "common.h"

struct bpf_map_def SEC("maps") counters = {
  .type = BPF_MAP_TYPE_PERF_EVENT_ARRAY,
  .key_size = sizeof(__u32),
  .value_size = sizeof(__u32),
  .max_entries = 4,
};

SEC("tracepoint/syscalls/sys_enter_execve")
int prog(void *ctx) {
  volatile __u64 count = bpf_perf_event_read(&counters, 0);
  return count & 7;
}

char _license[] SEC("license") = "GPL";
