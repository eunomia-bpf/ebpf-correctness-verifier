#if !ISA_EBPF
#error "lib/ebpf_smt only supports the eBPF ISA"
#endif

#include "../../src/isa/ebpf/inst_var.h"
#include "../../src/isa/ebpf/inst.h"
#include "../../src/isa/ebpf/canonicalize.h"
