#include "common.h"

SEC("tracepoint/syscalls/sys_enter_execve")
int prog(void *ctx) {
  __u32 src = 0x11223380 + 8;
  __u32 dst = 0;
  int ret;

  ret = bpf_probe_read_kernel(&dst, sizeof(dst), &src);
  return ret ? 0 : (dst & (3 + 4));
}

char _license[] SEC("license") = "GPL";
