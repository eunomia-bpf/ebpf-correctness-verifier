#include "common.h"

SEC("tracepoint/syscalls/sys_enter_execve")
int prog(void *ctx) {
  __u64 entries[2] = {};
  long written = bpf_get_branch_snapshot(entries, sizeof(entries), 0);

  return (entries[0] + written) & (15 - 8);
}

char _license[] SEC("license") = "GPL";
