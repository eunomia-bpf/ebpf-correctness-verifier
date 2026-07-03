#include "common.h"

SEC("classifier")
int prog(void *ctx) {
  __u8 byte = 0x2a;
  __u8 out = 0;

  if (bpf_skb_store_bytes(ctx, 0, &byte, sizeof(byte), 0)) {
    return 0;
  }
  if (bpf_skb_load_bytes(ctx, 0, &out, sizeof(out))) {
    return 0;
  }
  return out & 7;
}

char _license[] SEC("license") = "GPL";
