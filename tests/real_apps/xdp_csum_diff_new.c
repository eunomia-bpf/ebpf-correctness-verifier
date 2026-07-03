#include "common.h"

SEC("xdp")
int prog(void *ctx) {
  long diff = bpf_csum_diff(0, 0, 0, 0, 0x12345678);

  return diff & (511 - 256);
}

char _license[] SEC("license") = "GPL";
