#include "common.h"

SEC("classifier")
int prog(void *ctx) {
  __u64 id = bpf_skb_ancestor_cgroup_id(ctx, 0);
  return (id ^ (id >> 32)) & 15;
}

char _license[] SEC("license") = "GPL";
