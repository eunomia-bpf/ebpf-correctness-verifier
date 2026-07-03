#include "common.h"

SEC("xdp")
int prog(void *ctx) {
  __u8 first = *(__u8 *)ctx;
  return first != 0xff ? XDP_PASS : XDP_DROP;
}

char _license[] SEC("license") = "GPL";
