#include "common.h"

SEC("classifier")
int prog(void *ctx) {
  __u32 classid = bpf_get_cgroup_classid(ctx);
  __u32 realm = bpf_get_route_realm(ctx);
  __u64 cgroup_id = bpf_skb_cgroup_id(ctx);
  __u32 skb_classid = bpf_skb_cgroup_classid(ctx);

  return (classid ^ realm ^ skb_classid ^ (cgroup_id & 0xff)) & 15;
}

char _license[] SEC("license") = "GPL";
