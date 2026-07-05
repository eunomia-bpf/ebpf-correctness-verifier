#include "common.h"

SEC("xdp")
int prog(void *ctx) {
  (void)ctx;
  return bpf_redirect(1, 0);
}
