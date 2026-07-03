#include "common.h"

SEC("xdp")
int prog(void *ctx) {
  __u8 bytes[4] = {};

  if (bpf_xdp_load_bytes(ctx, 0, bytes, sizeof(bytes))) {
    return 0;
  }
  return bytes[0] & 7;
}

char _license[] SEC("license") = "GPL";
