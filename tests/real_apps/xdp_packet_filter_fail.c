#include "common.h"

SEC("xdp")
int prog(void *ctx) {
  __u8 first = *(__u8 *)ctx;
  return first == 0x7f ? XDP_DROP : XDP_PASS;
}

char _license[] SEC("license") = "GPL";
