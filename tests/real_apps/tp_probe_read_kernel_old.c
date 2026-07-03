#include "common.h"

SEC("tracepoint/syscalls/sys_enter_execve")
int prog(void *ctx) {
  __u32 src = 0x11223388;
  __u32 dst = 0;

  if (bpf_probe_read_kernel(&dst, sizeof(dst), &src)) {
    return 0;
  }
  return dst & 7;
}

char _license[] SEC("license") = "GPL";
