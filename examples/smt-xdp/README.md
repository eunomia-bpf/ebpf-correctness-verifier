# SMT XDP Equivalence Example

This example runs the public `ebpf-tv check` CLI over two clang-produced XDP
objects. The objects are patched to contain different eBPF bytecode:

- old: `r0 = 1; exit`
- new: `r0 = 0; r0 += 1; exit`

The bytecode is not identical, so the default identity backend would return
`UNKNOWN`. With the SMT backend, `ebpf-tv` extracts the XDP section, generates the
SMT packet input description from the section name, and proves the programs
equivalent.

Build the SMT backend and run the example:

```bash
make test-example-smt-xdp
```

The example demonstrates the equivalence-only path. It does not run a safety
verifier; load-time and deployment safety checks are expected to happen outside
`ebpf-tv`.

By default the script runs `python3 -m ebpf_tv` from the current checkout. Set
`EBPF_TV=/path/to/ebpf-tv` to exercise an installed CLI instead.
