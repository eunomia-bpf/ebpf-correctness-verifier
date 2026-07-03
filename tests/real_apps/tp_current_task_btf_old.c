#include "common.h"

SEC("tracepoint/syscalls/sys_enter_execve")
int prog(void *ctx) {
  __u64 task = bpf_get_current_task_btf();
  return task & 7;
}

char _license[] SEC("license") = "GPL";
