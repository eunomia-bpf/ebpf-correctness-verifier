#include "common.h"

SEC("tracepoint/syscalls/sys_enter_execve")
int prog(void *ctx) {
  __u32 src = 0x11;
  __u32 dst = 0;

  if (bpf_copy_from_user(&dst, sizeof(dst), &src)) {
    return 0;
  }
  return dst & 7;
}

char _license[] SEC("license") = "GPL";
