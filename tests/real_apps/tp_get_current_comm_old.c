#include "common.h"

SEC("tracepoint/syscalls/sys_enter_execve")
int prog(void *ctx) {
  char comm[16];

  if (bpf_get_current_comm(comm, sizeof(comm))) {
    return 0;
  }
  return comm[0] & 7;
}

char _license[] SEC("license") = "GPL";
