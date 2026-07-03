#include "common.h"

SEC("tracepoint/syscalls/sys_enter_execve")
int prog(void *ctx) {
  struct bpf_pidns_info ns = {};

  bpf_get_ns_current_pid_tgid(0, 0, &ns, sizeof(ns));
  return (ns.pid & 15) & 7;
}

char _license[] SEC("license") = "GPL";
