# Reproduction Notes

These notes describe the current maintained reproduction path.

## SMT Backend

Build and run the backend against the distribution Z3 package:

```bash
make test-smt-smoke
```

Build and run the same backend against the pinned upstream Z3 release:

```bash
make test-smt-z3-release
```

The upstream release smoke downloads the official Z3 binary release, verifies
its sha256, builds the backend against that release's headers and shared
library, runs CTest, and checks the wrapper's `--version` output.

## Public Example

Run the checked XDP example:

```bash
make test-example-smt-xdp
```

The example compares two non-identical XDP instruction sequences and proves
that they return the same value within the modeled semantics.

## Real-Application Corpus

Compile and check the maintained C eBPF corpus:

```bash
make test-corpus
```

The corpus compiles source files under `tests/real_apps` with `clang -target bpf`
and runs the public `ebpf-tv check` CLI on the generated objects. It covers XDP
packet reads, legacy and BTF map metadata extraction, hash map
lookup/update/delete paths, legacy and BTF LRU hash map lookup/update paths,
legacy and BTF array map lookup/update paths, per-CPU hash/LRU hash/array map
current-CPU-view lookup/update paths, `map_lookup_percpu_elem` CPU-0 lookup,
read-only symbolic scalar helpers such as `get_prandom_u32`, `ktime_get_ns`,
modern ktime helpers, pid/tgid, uid/gid, CPU, NUMA, cgroup id, and current-task
helpers, `get_netns_cookie`, TC/skb metadata helpers, `get_socket_cookie`,
`get_socket_uid`, socket cgroup helpers, `xdp_get_buff_len`, `get_func_ip`,
`get_attach_cookie`,
`get_func_arg` / `get_func_ret` / `get_func_arg_cnt` original-context tracing
lookups,
`get_retval` cgroup return-value reads,
`skb_load_bytes` and `skb_load_bytes_relative` bounded packet copies,
`skb_store_bytes` bounded packet writes, `xdp_load_bytes` bounded packet copies,
`xdp_store_bytes` bounded packet writes,
`skb_ancestor_cgroup_id` and `get_current_ancestor_cgroup_id` level-0 lookups,
`get_current_comm` static 1..16-byte buffer writes, bounded `probe_read`,
`probe_read_user`, `probe_read_kernel`, and `copy_from_user` copies over
modeled memory, bounded `probe_read_str`, `get_stack`, and
`get_branch_snapshot` symbolic writes, `read_branch_records` single-entry
symbolic branch-record writes, `get_ns_current_pid_tgid` symbolic pid/tgid
writes, `get_stackid` symbolic ids over stack-trace maps, cgroup membership
symbolic results over cgroup-array maps, `tail_call` dispatch exits over prog
arrays, `ringbuf_query` symbolic snapshots over ringbuf maps,
`perf_event_read` symbolic counters over perf-event arrays,
`perf_event_read_value` / `perf_prog_read_value` fixed 24-byte symbolic value
writes, `csum_diff`
zero-length seed identity plus 4-byte modeled-memory diffs, concrete
counterexamples, and
conservative `UNKNOWN` for unsupported
helpers or map types such as
`trace_printk`, `bpf_redirect`, and queue maps.

## Coverage

Install the test extra and run Python CLI coverage:

```bash
python3 -m pip install -e '.[test]'
make test-python-coverage
```

Coverage output is written under `build/python-coverage`.
