#include "common.h"

SEC("xdp")
int prog(void *ctx) {
  __u8 byte = 0;

  if (bpf_xdp_load_bytes(ctx, 0, &byte, sizeof(byte))) {
    return 0;
  }
  return byte & 7;
}

char _license[] SEC("license") = "GPL";
