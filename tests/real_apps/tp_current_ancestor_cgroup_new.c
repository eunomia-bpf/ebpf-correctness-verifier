#include "common.h"

SEC("tracepoint/syscalls/sys_enter_execve")
int prog(void *ctx) {
  __u64 cgroup = bpf_get_current_ancestor_cgroup_id(0);
  return cgroup & (3 + 4);
}

char _license[] SEC("license") = "GPL";
