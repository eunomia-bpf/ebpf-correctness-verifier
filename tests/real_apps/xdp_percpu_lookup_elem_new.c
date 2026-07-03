#include "common.h"

struct bpf_map_def SEC("maps") counters = {
    .type = BPF_MAP_TYPE_PERCPU_HASH,
    .key_size = sizeof(__u32),
    .value_size = sizeof(__u32),
    .max_entries = 4,
};

SEC("xdp")
int prog(void *ctx) {
  __u32 key = 1;
  __u32 value = 0x30 + 1;
  __u32 *stored;

  bpf_map_update_elem(&counters, &key, &value, 0);
  stored = bpf_map_lookup_percpu_elem(&counters, &key, 0);
  return stored ? (*stored & (3 + 4)) : 0;
}

char _license[] SEC("license") = "GPL";
