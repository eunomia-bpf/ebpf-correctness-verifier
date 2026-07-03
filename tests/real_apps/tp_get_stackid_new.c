#include "common.h"

struct bpf_map_def stacks SEC("maps") = {
    .type = BPF_MAP_TYPE_STACK_TRACE,
    .key_size = sizeof(__u32),
    .value_size = sizeof(__u64),
    .max_entries = 16,
};

SEC("tracepoint/syscalls/sys_enter_execve")
int prog(void *ctx) {
  long id = bpf_get_stackid(ctx, &stacks, 0);

  return id & (3 + 4);
}

char _license[] SEC("license") = "GPL";
