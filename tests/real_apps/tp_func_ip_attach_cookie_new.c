#include "common.h"

SEC("tracepoint/syscalls/sys_enter_execve")
int prog(void *ctx) {
  __u64 ip = bpf_get_func_ip(ctx);
  __u64 cookie = bpf_get_attach_cookie(ctx);
  return (ip ^ cookie) & (3 + 4);
}

char _license[] SEC("license") = "GPL";
