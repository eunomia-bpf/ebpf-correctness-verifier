#include "common.h"

struct bpf_map_def SEC("maps") events = {
  .type = BPF_MAP_TYPE_RINGBUF,
  .max_entries = 4096,
};

SEC("xdp")
int prog(void *ctx) {
  __u64 pending = bpf_ringbuf_query(&events, BPF_RB_AVAIL_DATA);
  return pending & (15 - 8);
}

char _license[] SEC("license") = "GPL";
