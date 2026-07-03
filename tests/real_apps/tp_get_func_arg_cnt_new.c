#include "common.h"

SEC("tracepoint/syscalls/sys_enter_execve")
int prog(void *ctx) {
  long argc = bpf_get_func_arg_cnt(ctx);

  return argc & (15 - 8);
}

char _license[] SEC("license") = "GPL";
