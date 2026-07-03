#include "common.h"

struct bpf_map_def queue SEC("maps") = {
    .type = BPF_MAP_TYPE_QUEUE,
    .key_size = sizeof(__u32),
    .value_size = sizeof(__u32),
    .max_entries = 4,
};

SEC("xdp")
int prog(void *ctx) {
  return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
