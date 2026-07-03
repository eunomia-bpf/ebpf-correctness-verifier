#include "common.h"

SEC("xdp")
int prog(void *ctx) {
  return bpf_ktime_get_ns() & 7;
}

char _license[] SEC("license") = "GPL";
