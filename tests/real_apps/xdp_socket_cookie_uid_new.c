#include "common.h"

SEC("xdp")
int prog(void *ctx) {
  __u64 cookie = bpf_get_socket_cookie(ctx);
  __u32 uid = bpf_get_socket_uid(ctx);
  return (cookie ^ uid) & (3 + 4);
}

char _license[] SEC("license") = "GPL";
