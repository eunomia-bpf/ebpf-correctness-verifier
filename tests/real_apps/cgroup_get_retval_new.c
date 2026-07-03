#include "common.h"

SEC("cgroup_skb/ingress")
int prog(void *ctx) {
  int retval = bpf_get_retval();

  return retval & (15 - 8);
}

char _license[] SEC("license") = "GPL";
