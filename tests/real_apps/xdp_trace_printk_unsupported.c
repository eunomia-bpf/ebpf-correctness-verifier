#include "common.h"

SEC("xdp")
int prog(void *ctx) {
  char fmt[] = "x";
  return bpf_trace_printk(fmt, sizeof(fmt));
}

char _license[] SEC("license") = "GPL";
