#include "common.h"

SEC("xdp")
int prog(void *ctx) {
  __u64 len = bpf_xdp_get_buff_len(ctx);
  return (len & 1) ? XDP_PASS : XDP_DROP;
}

char _license[] SEC("license") = "GPL";
