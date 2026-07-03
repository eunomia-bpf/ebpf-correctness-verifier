#include "common.h"

SEC("perf_event")
int prog(void *ctx) {
  __u64 entries[3] = {};
  long written = bpf_read_branch_records(ctx, entries, sizeof(entries), 0);

  return (entries[0] + written) & (15 - 8);
}

char _license[] SEC("license") = "GPL";
