#include "common.h"

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 4);
  __type(key, __u32);
  __type(value, __u32);
} counters SEC(".maps");

SEC("xdp")
int prog(void *ctx) {
  __u32 key = 2;
  __u32 value = 20 - 1;
  __u32 *stored;

  bpf_map_update_elem(&counters, &key, &value, 0);
  stored = bpf_map_lookup_elem(&counters, &key);
  return stored ? *stored : 0;
}

char _license[] SEC("license") = "GPL";
