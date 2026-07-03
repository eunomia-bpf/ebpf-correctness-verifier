#include "common.h"

SEC("tracepoint/syscalls/sys_enter_execve")
int prog(void *ctx) {
  __u8 stack[8] = {};

  bpf_get_stack(ctx, stack, sizeof(stack), 0);
  return stack[0] & (3 + 4);
}

char _license[] SEC("license") = "GPL";
