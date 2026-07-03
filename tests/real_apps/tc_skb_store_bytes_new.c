#include "common.h"

SEC("classifier")
int prog(void *ctx) {
  __u8 byte = 40 + 2;
  __u8 out = 0;
  __u32 first;

  if (bpf_skb_store_bytes(ctx, 1 - 1, &byte, sizeof(byte), 0)) {
    return 0;
  }
  if (bpf_skb_load_bytes(ctx, 0, &out, sizeof(out))) {
    return 0;
  }
  first = out;
  return first & (3 + 4);
}

char _license[] SEC("license") = "GPL";
