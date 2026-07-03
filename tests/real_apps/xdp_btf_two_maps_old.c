#include "common.h"

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 16);
  __type(key, __u32);
  __type(value, __u32);
} counts SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 16);
  __type(key, __u32);
  __type(value, __u32);
} limits SEC(".maps");

SEC("xdp")
int prog(void *ctx) {
  __u32 key = 0;
  __u32 count = 3;
  __u32 limit = 4;
  __u32 *count_stored;
  __u32 *limit_stored;

  bpf_map_update_elem(&counts, &key, &count, 0);
  bpf_map_update_elem(&limits, &key, &limit, 0);
  count_stored = bpf_map_lookup_elem(&counts, &key);
  limit_stored = bpf_map_lookup_elem(&limits, &key);
  return (count_stored ? *count_stored : 0) + (limit_stored ? *limit_stored : 0);
}

char _license[] SEC("license") = "GPL";
