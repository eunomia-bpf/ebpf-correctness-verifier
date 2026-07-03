#include "common.h"

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
  __uint(max_entries, 16);
  __type(key, __u32);
  __type(value, __u32);
} counters SEC(".maps");

SEC("xdp")
int prog(void *ctx) {
  __u32 key = 0;
  __u32 value = 7;
  __u32 *stored;

  bpf_map_update_elem(&counters, &key, &value, 0);
  stored = bpf_map_lookup_elem(&counters, &key);
  if (!stored) {
    return 0;
  }
  return *stored;
}

char _license[] SEC("license") = "GPL";
