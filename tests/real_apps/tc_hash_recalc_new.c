#include "common.h"

SEC("classifier")
int prog(void *ctx) {
  __u32 hash = bpf_get_hash_recalc(ctx);

  return hash & (3 + 4);
}

char _license[] SEC("license") = "GPL";
