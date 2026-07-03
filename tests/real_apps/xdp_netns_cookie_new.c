#include "common.h"

SEC("xdp")
int prog(void *ctx) {
  __u64 cookie = bpf_get_netns_cookie(ctx);
  return cookie & (3 + 4);
}

char _license[] SEC("license") = "GPL";
