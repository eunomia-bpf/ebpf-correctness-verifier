#include "common.h"

SEC("xdp")
int prog(void *ctx) {
  __u32 from = 0x00010002;
  __u32 to = 0x00010005;
  long diff = bpf_csum_diff(&from, sizeof(from), &to, sizeof(to), 0);

  return diff & (511 - 256);
}

char _license[] SEC("license") = "GPL";
