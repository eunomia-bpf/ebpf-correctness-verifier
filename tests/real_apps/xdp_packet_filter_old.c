#include "common.h"

SEC("xdp")
int prog(void *ctx) {
  __u8 *data = (__u8 *)ctx;
  __u8 first = data[0];

  if (first == 0xff) {
    return XDP_DROP;
  }
  return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
