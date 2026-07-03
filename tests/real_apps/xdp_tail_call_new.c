#include "common.h"

struct bpf_map_def SEC("maps") jmp_table = {
    .type = BPF_MAP_TYPE_PROG_ARRAY,
    .key_size = sizeof(__u32),
    .value_size = sizeof(__u32),
    .max_entries = 2,
};

SEC("xdp")
int prog(void *ctx) {
  __u32 index = 1 - 1;
  bpf_tail_call(ctx, &jmp_table, index);
  return XDP_PASS;
}
