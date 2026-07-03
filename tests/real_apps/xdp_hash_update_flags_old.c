#include "common.h"

struct bpf_map_def counters SEC("maps") = {
    .type = BPF_MAP_TYPE_HASH,
    .key_size = sizeof(__u32),
    .value_size = sizeof(__u32),
    .max_entries = 16,
};

SEC("xdp")
int prog(void *ctx) {
  __u32 key = 0;
  __u32 first = 0x11;
  __u32 second = 0x22;
  __u32 *stored;

  bpf_map_update_elem(&counters, &key, &first, BPF_ANY);
  bpf_map_update_elem(&counters, &key, &second, BPF_NOEXIST);
  stored = bpf_map_lookup_elem(&counters, &key);
  if (!stored) {
    return 0;
  }
  return *stored & 7;
}

char _license[] SEC("license") = "GPL";
