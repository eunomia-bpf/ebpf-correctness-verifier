#include "common.h"

struct bpf_map_def counters SEC("maps") = {
    .type = BPF_MAP_TYPE_PERCPU_ARRAY,
    .key_size = sizeof(__u32),
    .value_size = sizeof(__u32),
    .max_entries = 4,
};

SEC("xdp")
int prog(void *ctx) {
  __u32 key = 1;
  __u32 value = 11;
  __u32 *stored;

  bpf_map_update_elem(&counters, &key, &value, 0);
  stored = bpf_map_lookup_elem(&counters, &key);
  if (!stored) {
    return 0;
  }
  return *stored;
}

char _license[] SEC("license") = "GPL";
