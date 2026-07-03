#include "common.h"

SEC("xdp")
int prog(void *ctx) {
  __u64 pid = bpf_get_current_pid_tgid();
  __u64 uid = bpf_get_current_uid_gid();
  __u64 cgroup = bpf_get_current_cgroup_id();
  __u32 cpu = bpf_get_smp_processor_id();
  __u32 numa = bpf_get_numa_node_id();

  __u64 identity = (pid ^ uid ^ cgroup) & 7;
  return (int)(identity + (cpu & 3) + (numa & 1));
}
