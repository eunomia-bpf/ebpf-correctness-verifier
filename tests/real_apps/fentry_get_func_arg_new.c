#include "common.h"

SEC("fentry/do_sys_openat2")
int prog(void *ctx) {
  __u64 arg0 = 0;

  bpf_get_func_arg(ctx, 0, &arg0);
  return arg0 & (15 - 8);
}

char _license[] SEC("license") = "GPL";
