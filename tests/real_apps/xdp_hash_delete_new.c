#include "common.h"

struct bpf_map_def counters SEC("maps") = {
    .type = BPF_MAP_TYPE_HASH,
    .key_size = sizeof(__u32),
    .value_size = sizeof(__u32),
    .max_entries = 16,
};

SEC("xdp")
int prog(void *ctx) {
  __u32 key = 1;
  __u32 value = 9;
  __u32 *stored;

  bpf_map_update_elem(&counters, &key, &value, 0);
  bpf_map_delete_elem(&counters, &key);
  stored = bpf_map_lookup_elem(&counters, &key);
  return stored ? *stored : 0;
}

char _license[] SEC("license") = "GPL";
