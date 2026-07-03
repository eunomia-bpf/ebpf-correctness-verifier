#include "common.h"

SEC("xdp")
int prog(void *ctx) {
  return bpf_get_prandom_u32() & 7;
}

char _license[] SEC("license") = "GPL";
