#include "common.h"

SEC("fexit/do_sys_openat2")
int prog(void *ctx) {
  __u64 retval = 0;

  bpf_get_func_ret(ctx, &retval);
  return retval & (15 - 8);
}

char _license[] SEC("license") = "GPL";
