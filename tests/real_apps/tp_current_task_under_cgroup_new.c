#include "common.h"

struct bpf_map_def cgroups SEC("maps") = {
    .type = BPF_MAP_TYPE_CGROUP_ARRAY,
    .key_size = sizeof(__u32),
    .value_size = sizeof(__u32),
    .max_entries = 1,
};

SEC("tracepoint/syscalls/sys_enter_execve")
int tp_current_task_under_cgroup_new(void *ctx) {
  long membership = bpf_current_task_under_cgroup(&cgroups, 0);
  return (membership & 15) & 7;
}
