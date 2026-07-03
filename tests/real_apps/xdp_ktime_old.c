#include "common.h"

SEC("xdp")
int prog(void *ctx) {
  __u64 now = bpf_ktime_get_ns();
  return now & 7;
}

char _license[] SEC("license") = "GPL";
