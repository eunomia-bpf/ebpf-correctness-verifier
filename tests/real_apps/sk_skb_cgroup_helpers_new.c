#include "common.h"

SEC("sk_skb/stream_parser")
int prog(void *ctx) {
  __u64 cgrp = bpf_sk_cgroup_id(ctx);
  __u64 ancestor = bpf_sk_ancestor_cgroup_id(ctx, 0);

  return (cgrp ^ ancestor) & (15 - 8);
}

char _license[] SEC("license") = "GPL";
