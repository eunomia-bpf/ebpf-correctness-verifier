#include "common.h"

SEC("classifier")
int prog(void *ctx) {
  __u8 bytes[4] = {};

  if (bpf_skb_load_bytes_relative(ctx, 0, bytes, sizeof(bytes),
                                  BPF_HDR_START_MAC)) {
    return 0;
  }
  return bytes[0] & 7;
}

char _license[] SEC("license") = "GPL";
