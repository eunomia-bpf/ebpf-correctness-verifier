#include "common.h"

SEC("tracepoint/syscalls/sys_enter_execve")
int prog(void *ctx) {
  return bpf_get_current_task() & (3 + 4);
}

char _license[] SEC("license") = "GPL";
