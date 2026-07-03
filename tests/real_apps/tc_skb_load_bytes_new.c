#include "common.h"

SEC("classifier")
int prog(void *ctx) {
  __u8 bytes[4] = {};
  __u32 first;

  if (bpf_skb_load_bytes(ctx, 1 - 1, bytes, sizeof(bytes))) {
    return 0;
  }
  first = bytes[0];
  return first & (3 + 4);
}

char _license[] SEC("license") = "GPL";
