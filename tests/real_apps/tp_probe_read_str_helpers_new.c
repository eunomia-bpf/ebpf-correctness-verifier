#include "common.h"

SEC("tracepoint/syscalls/sys_enter_execve")
int prog(void *ctx) {
  char src[] = {'a', 'b', 'c', 'd', 'e', 'f', 0};
  char a[8] = {};
  char b[8] = {};
  char c[8] = {};
  long ra;
  long rb;
  long rc;

  ra = bpf_probe_read_str(a, sizeof(a), src);
  rb = bpf_probe_read_user_str(b, sizeof(b), src);
  rc = bpf_probe_read_kernel_str(c, sizeof(c), src);
  if ((ra | rb | rc) < 0) {
    return 0;
  }
  return (((__u32)a[0]) ^ ((__u32)b[0]) ^ ((__u32)c[0])) & (3 + 4);
}

char _license[] SEC("license") = "GPL";
