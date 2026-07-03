#include "common.h"

struct bpf_map_def SEC("maps") events = {
  .type = BPF_MAP_TYPE_RINGBUF,
  .max_entries = 4096,
};

SEC("xdp")
int prog(void *ctx) {
  volatile __u64 pending = bpf_ringbuf_query(&events, BPF_RB_AVAIL_DATA);
  return pending & 7;
}

char _license[] SEC("license") = "GPL";
