#include "common.h"

SEC("tracepoint/syscalls/sys_enter_execve")
int prog(void *ctx) {
  char comm[16];
  int ret = bpf_get_current_comm(comm, sizeof(comm));

  if (ret != 0) {
    return 0;
  }
  return comm[0] & (3 + 4);
}

char _license[] SEC("license") = "GPL";
