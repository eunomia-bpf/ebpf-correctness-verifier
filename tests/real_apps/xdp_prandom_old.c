#include "common.h"

SEC("xdp")
int prog(void *ctx) {
  __u32 sample = bpf_get_prandom_u32();
  return sample & 7;
}

char _license[] SEC("license") = "GPL";
