#include "common.h"

struct bpf_map_def SEC("maps") counters = {
  .type = BPF_MAP_TYPE_PERF_EVENT_ARRAY,
  .key_size = sizeof(__u32),
  .value_size = sizeof(__u32),
  .max_entries = 4,
};

SEC("tracepoint/syscalls/sys_enter_execve")
int prog(void *ctx) {
  struct bpf_perf_event_value value = {};
  long ret = bpf_perf_event_read_value(&counters, 0, &value, sizeof(value));
  if (ret)
    return ret;
  return value.counter & (15 - 8);
}

char _license[] SEC("license") = "GPL";
