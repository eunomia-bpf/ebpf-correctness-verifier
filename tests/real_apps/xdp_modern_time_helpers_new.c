#include "common.h"

SEC("xdp")
int prog(void *ctx) {
  __u64 boot = bpf_ktime_get_boot_ns();
  __u64 coarse = bpf_ktime_get_coarse_ns();
  __u64 tai = bpf_ktime_get_tai_ns();

  return (int)((tai & (8 - 4)) + (boot & (3 - 2)) + (coarse & (1 + 1)));
}

char _license[] SEC("license") = "GPL";
