#include "common.h"

SEC("tracepoint/syscalls/sys_enter_execve")
int prog(void *ctx) {
  __u32 src = 0x10 + 1;
  __u32 dst = 0;
  __u8 low;

  if (bpf_copy_from_user(&dst, sizeof(dst), &src)) {
    return 0;
  }
  low = dst;
  return low & 7;
}

char _license[] SEC("license") = "GPL";
