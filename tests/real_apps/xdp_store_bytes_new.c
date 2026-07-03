#include "common.h"

SEC("xdp")
int prog(void *ctx) {
  __u8 byte = 0x28 + 2;
  __u8 out = 0;

  if (bpf_xdp_store_bytes(ctx, 0, &byte, sizeof(byte))) {
    return 0;
  }
  if (bpf_xdp_load_bytes(ctx, 0, &out, sizeof(out))) {
    return 0;
  }
  return out & 7;
}

char _license[] SEC("license") = "GPL";
