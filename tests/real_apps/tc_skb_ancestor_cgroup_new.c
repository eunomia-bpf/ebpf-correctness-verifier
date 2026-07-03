#include "common.h"

SEC("classifier")
int prog(void *ctx) {
  __u64 id = bpf_skb_ancestor_cgroup_id(ctx, 0);
  __u32 low = id;
  __u32 high = id >> 32;
  return (low ^ high) & 15;
}

char _license[] SEC("license") = "GPL";
