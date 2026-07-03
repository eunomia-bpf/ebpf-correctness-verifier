#include "common.h"

SEC("tracepoint/syscalls/sys_enter_execve")
int prog(void *ctx) {
  char src[] = "abcdef";
  char a[8] = {};
  char b[8] = {};
  char c[8] = {};

  long ra = bpf_probe_read_str(a, sizeof(a), src);
  long rb = bpf_probe_read_user_str(b, sizeof(b), src);
  long rc = bpf_probe_read_kernel_str(c, sizeof(c), src);
  if (ra < 0 || rb < 0 || rc < 0) {
    return 0;
  }
  return (a[0] ^ b[0] ^ c[0]) & 7;
}

char _license[] SEC("license") = "GPL";
