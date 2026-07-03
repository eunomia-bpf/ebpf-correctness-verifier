#include "common.h"

SEC("perf_event")
int prog(void *ctx) {
  struct bpf_perf_event_value value = {};
  long ret = bpf_perf_prog_read_value(ctx, &value, sizeof(value));
  if (ret)
    return ret;
  return value.counter & (15 - 8);
}

char _license[] SEC("license") = "GPL";
