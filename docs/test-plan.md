# Test Plan

The test plan tracks the maintained equivalence gate, not historical backend
experiments.

## Default Gate

```bash
make test
```

Runs:

- Python CLI/unit tests;
- package install smoke;
- public SMT XDP example;
- compiled real-application corpus.

## Backend Gates

```bash
make test-smt-smoke
make test-smt-z3-release
```

`test-smt-smoke` builds `ebpf_smt_inst_codegen_test` and `smt_ebpf_equiv`, then
runs CTest. CTest covers:

- instruction/codegen SMT smoke tests;
- raw `.ins` equivalence pass/fail cases;
- map update/lookup pass/fail cases;
- packet byte read pass/fail cases;
- ELF-section extraction through `ebpf-tv check`;
- legacy map metadata extraction;
- libbpf-style BTF map metadata extraction;
- unsupported map-type conservatism;
- malformed BTF metadata conservatism;
- section-prefix program-type prechecks;
- explicit program-description compatibility checks.
- compiled real-application corpus covering packet reads, legacy and BTF hash,
  LRU hash, array, and per-CPU map update/lookup paths, map delete, symbolic
  scalar helpers including modern ktime helpers, `map_lookup_percpu_elem` CPU-0
  lookup, `get_current_task`, `get_current_task_btf`,
  `get_netns_cookie`, TC/skb metadata helpers, `get_socket_cookie`,
  `get_socket_uid`, socket cgroup helpers, `xdp_get_buff_len`,
  `get_func_ip`, `get_attach_cookie`,
  `get_func_arg` / `get_func_ret` / `get_func_arg_cnt` original-context
  tracing lookups,
  `get_retval` cgroup return-value reads,
  `skb_load_bytes` and `skb_load_bytes_relative` bounded packet copies,
  `skb_store_bytes` bounded packet writes, `xdp_load_bytes` bounded packet
  copies, `xdp_store_bytes` bounded packet writes,
  `skb_ancestor_cgroup_id` and `get_current_ancestor_cgroup_id` level-0
  lookups, `get_current_comm`,
  bounded `probe_read` and `copy_from_user` copies, bounded `probe_read_str`
  and `get_stack` symbolic writes, `get_ns_current_pid_tgid` symbolic
  pid/tgid writes, `get_stackid` symbolic ids over stack-trace maps,
  `tail_call` dispatch exits over prog arrays,
  `ringbuf_query` symbolic snapshots over ringbuf maps,
  `perf_event_read` symbolic counters over perf-event arrays,
  `perf_event_read_value` / `perf_prog_read_value` fixed 24-byte symbolic
  value writes, concrete
  counterexamples, and unsupported-helper or unsupported-map `UNKNOWN`.

`test-smt-z3-release` repeats the backend gate against the pinned upstream Z3
release used by CI.

`test-corpus` runs only the compiled real-application corpus after building the
SMT backend.

## Coverage Gate

```bash
make test-python-coverage
```

Runs the Python unit tests under `coverage.py`, including subprocess CLI
invocations, and emits:

- terminal coverage report with an 80% floor;
- HTML report under `build/python-coverage/html`;
- Cobertura XML under `build/python-coverage/coverage.xml`.

## CLI Coverage

`tests/test_cli.py` covers:

- `PASS`, `FAIL`, and `UNKNOWN` aggregation;
- missing objcopy or SMT tools;
- identity and SMT backend behavior;
- optional `--rule-command` pass/fail/unknown handling;
- built-in SMT backend metadata generation and guards;
- `doctor`, `selftest`, and `capabilities` output;
- public help hiding removed compatibility aliases and removed backend names.

`tests/real_app_corpus.py` compiles real C eBPF programs and validates:

- equivalent packet classifier rewrites;
- packet classifier counterexamples;
- hash map update/lookup rewrites;
- LRU hash map update/lookup rewrites;
- legacy and BTF array map update/lookup rewrites;
- per-CPU hash, LRU hash, and array map current-CPU-view rewrites;
- `map_lookup_percpu_elem` CPU-0 per-CPU map rewrites;
- hash map delete rewrites;
- `get_prandom_u32` equivalence;
- `ktime_get_ns` equivalence;
- modern ktime helper equivalence for boot, coarse, and TAI clocks;
- read-only scalar helper equivalence for CPU, NUMA, pid/tgid, uid/gid, and
  cgroup id returns;
- `get_netns_cookie` original-context symbolic scalar equivalence;
- `get_hash_recalc` original-skb-context symbolic scalar equivalence;
- `skb_load_bytes` original-skb-context bounded packet-copy equivalence;
- `skb_load_bytes_relative` original-skb-context MAC-start bounded packet-copy
  equivalence;
- `skb_store_bytes` original-skb-context bounded packet-write equivalence;
- `xdp_load_bytes` original-XDP-context bounded packet-copy equivalence;
- `xdp_store_bytes` original-XDP-context bounded packet-write equivalence;
- TC/skb metadata helper original-skb-context symbolic scalar equivalence;
- `skb_ancestor_cgroup_id` original-skb-context level-0 symbolic scalar
  equivalence;
- `sk_cgroup_id` and `sk_ancestor_cgroup_id` original-socket-context symbolic
  scalar equivalence;
- `get_socket_cookie` and `get_socket_uid` original-context symbolic scalar
  equivalence;
- `xdp_get_buff_len` original-XDP-context symbolic scalar equivalence;
- `get_func_ip`, `get_attach_cookie`, and `get_func_arg_cnt`
  original-context symbolic scalar equivalence;
- `get_func_arg` original-context argument-0 symbolic copy equivalence;
- `get_func_ret` original-context symbolic return-value copy equivalence;
- `get_retval` cgroup symbolic scalar equivalence;
- `get_current_task` symbolic pointer equivalence;
- `get_current_task_btf` symbolic pointer equivalence;
- `get_current_ancestor_cgroup_id` level-0 symbolic scalar equivalence;
- `get_current_comm` static 1..16-byte buffer equivalence;
- `probe_read`, `probe_read_user`, and `probe_read_kernel`
  modeled-memory copy equivalence;
- `copy_from_user` modeled-memory copy equivalence;
- `probe_read_str`, `probe_read_user_str`, and `probe_read_kernel_str`
  bounded symbolic string-copy equivalence;
- `get_stack` original-context bounded symbolic stack-copy equivalence;
- `get_branch_snapshot` bounded symbolic branch-entry copy equivalence;
- `read_branch_records` original-context single-entry symbolic branch-record
  copy equivalence;
- `get_ns_current_pid_tgid` zero-namespace symbolic pid/tgid copy equivalence;
- `get_stackid` original-context stack-trace-map symbolic id equivalence;
- cgroup membership helper cgroup-array symbolic membership equivalence;
- `tail_call` prog-array dispatch equivalence;
- `ringbuf_query` ringbuf-map symbolic-snapshot equivalence;
- `perf_event_read` perf-event-array symbolic-counter equivalence;
- `perf_event_read_value` perf-event-array fixed
  `bpf_perf_event_value` symbolic-copy equivalence;
- `perf_prog_read_value` original-ctx fixed `bpf_perf_event_value`
  symbolic-copy equivalence;
- `csum_diff` zero-length seed identity and 4-byte modeled-memory diff
  equivalence;
- unsupported helper conservatism for `trace_printk` and `bpf_redirect`;
- unsupported map-type conservatism for queue maps.

## Known Gaps

The current test suite does not prove support for:

- BTF map forms beyond libbpf `__uint`/`__type` metadata;
- map types beyond hash, array, LRU hash, per-CPU hash/array/LRU hash maps,
  stack-trace maps used by `get_stackid`, cgroup arrays used by cgroup
  membership helpers, prog arrays used by `tail_call`, ringbuf maps used by
  `ringbuf_query`, and perf-event arrays used by `perf_event_read` /
  `perf_event_read_value`;
- hash `max_entries` capacity, LRU eviction policy, per-CPU cross-CPU copies,
  `map_lookup_percpu_elem` CPU values other than 0, and dynamic or unsupported
  `map_update_elem` flags;
- CO-RE relocation modeling;
- loader-derived context metadata beyond section-prefix inference;
- kernel verifier load gate;
- `BPF_PROG_RUN` differential execution;
- helper side effects beyond map writes, `tail_call` dispatch exits,
  `get_current_comm`, bounded
  `probe_read`/`copy_from_user` copies,
  `skb_load_bytes`/`skb_load_bytes_relative`/`xdp_load_bytes` packet copies,
  `skb_store_bytes`/`xdp_store_bytes` packet writes, and bounded
  `probe_read_str`/`get_stack`/`get_branch_snapshot`/`read_branch_records`/
  `get_ns_current_pid_tgid` symbolic writes plus `get_func_arg` argument
  writes and `get_func_ret` return-value writes,
  `get_stackid` symbolic ids, cgroup membership symbolic results,
  `ringbuf_query` symbolic snapshots,
  `perf_event_read` symbolic counters,
  `perf_event_read_value` / `perf_prog_read_value` symbolic value writes, and
  `csum_diff` zero-length plus 4-byte modeled-memory diff;
- helper coverage beyond map lookup/update/delete, `tail_call` prog-array
  dispatch exits, bounded
  `probe_read`/`copy_from_user`/`probe_read_str`/`get_stack` copies,
  `get_branch_snapshot`/`read_branch_records`/`get_ns_current_pid_tgid`
  symbolic writes,
  `get_func_arg` argument writes, `get_func_ret` return-value writes,
  `get_stackid` stack-trace-map ids, cgroup membership cgroup-array results,
  `ringbuf_query` ringbuf snapshots,
  `perf_event_read` perf-event-array counters,
  `perf_event_read_value` / `perf_prog_read_value` symbolic value writes,
  `csum_diff` zero-length plus 4-byte modeled-memory diff,
  `skb_load_bytes`/`skb_load_bytes_relative`/`xdp_load_bytes` packet copies,
  `skb_store_bytes`/`xdp_store_bytes` packet writes, and symbolic scalar
  helpers;
- helper-specific monotonic, range, and stability constraints for symbolic
  scalar helpers;
- `bpf_get_netns_cookie` arguments other than the original context;
- `bpf_get_hash_recalc` arguments other than the original skb context;
- `bpf_skb_load_bytes` modified skb contexts, dynamic offsets or lengths,
  lengths outside 1..16 bytes, and out-of-modeled-packet ranges;
- `bpf_skb_load_bytes_relative` modified skb contexts, dynamic offsets or
  lengths, lengths outside 1..16 bytes, start headers other than
  `BPF_HDR_START_MAC`, and out-of-modeled-packet ranges;
- `bpf_skb_store_bytes` modified skb contexts, dynamic offsets or lengths,
  lengths outside 1..16 bytes, nonzero flags, out-of-modeled-packet ranges,
  source pointers outside modeled memory, and skb metadata/checksum side
  effects;
- `bpf_xdp_load_bytes` modified XDP contexts, dynamic offsets or lengths,
  lengths outside 1..16 bytes, and out-of-modeled-packet ranges;
- `bpf_xdp_store_bytes` modified XDP contexts, dynamic offsets or lengths,
  lengths outside 1..16 bytes, out-of-modeled-packet ranges, and source
  pointers outside modeled memory;
- TC/skb metadata helper arguments other than the original skb context;
- `bpf_skb_ancestor_cgroup_id` arguments other than the original skb context
  or ancestor levels other than 0;
- `bpf_sk_cgroup_id` arguments other than the original socket context;
- `bpf_sk_ancestor_cgroup_id` arguments other than the original socket context
  or ancestor levels other than 0;
- `bpf_get_socket_cookie` and `bpf_get_socket_uid` arguments other than the
  original context;
- `bpf_xdp_get_buff_len` arguments other than the original XDP context;
- `xdp_get_buff_len` packet-length range and `data`/`data_end` relation
  constraints;
- `bpf_get_func_ip`, `bpf_get_attach_cookie`, and `bpf_get_func_arg_cnt`
  arguments other than the original context;
- `bpf_get_func_arg` arguments other than the original context, argument
  indices other than constant 0, destination pointers outside modeled memory,
  exact argument values, exact return/error coupling, and fentry/fexit attach
  metadata;
- `bpf_get_func_ret` arguments other than the original context, destination
  pointers outside modeled memory, exact return/error coupling, and
  fentry/fexit attach metadata;
- `bpf_get_retval` exact signed 32-bit range, stability across repeated calls,
  and `bpf_set_retval` side effects;
- `bpf_get_current_ancestor_cgroup_id` levels other than 0;
- task pointer lifetime, type, BTF task type, and dereference constraints for
  `get_current_task` and `get_current_task_btf`;
- `bpf_get_current_comm` dynamic sizes or static sizes outside 1..16 bytes;
- `bpf_probe_read` sizes other than 4 bytes and source pointers outside modeled
  memory;
- `bpf_copy_from_user` sizes other than 4 bytes and source pointers outside
  modeled memory;
- `bpf_probe_read_str` source bytes, NUL-termination, exact return length/error
  coupling, and sizes outside 1..16 bytes;
- `bpf_get_stack` arguments other than the original context, flags other than
  0, stack bytes, exact return length/error coupling, and sizes outside 1..16
  bytes;
- `bpf_get_branch_snapshot` flags other than 0, exact branch records, hardware
  availability, exact return length/error coupling, and sizes outside 1..16
  bytes;
- `bpf_read_branch_records` arguments other than the original perf event
  context, flags other than 0, exact branch records, hardware availability,
  size-query flags, exact return length/error coupling, and sizes other than
  one 24-byte entry;
- `bpf_get_ns_current_pid_tgid` `dev`/`ino` values other than static 0, sizes
  other than static 8-byte `bpf_pidns_info`, destination pointers outside
  modeled memory, exact pid/tgid ranges, namespace lookup failures, and exact
  return/error coupling;
- `bpf_get_stackid` arguments other than the original context, map types other
  than `BPF_MAP_TYPE_STACK_TRACE`, flags other than 0, stack trace contents,
  and exact return id/error coupling;
- `bpf_skb_under_cgroup` arguments other than the original skb context, map
  types other than `BPF_MAP_TYPE_CGROUP_ARRAY`, dynamic or out-of-bounds
  indexes, cgroup membership state, and exact return/error coupling;
- `bpf_current_task_under_cgroup` map types other than
  `BPF_MAP_TYPE_CGROUP_ARRAY`, dynamic or out-of-bounds indexes, cgroup
  membership state, and exact return/error coupling;
- `bpf_tail_call` arguments other than the original context, map types other
  than `BPF_MAP_TYPE_PROG_ARRAY`, dynamic or out-of-bounds indexes, callee
  execution, target program slot availability, failed-call continuation, and
  tail-call depth limits;
- `bpf_ringbuf_query` flags outside
  `BPF_RB_AVAIL_DATA`/`BPF_RB_RING_SIZE`/`BPF_RB_CONS_POS`/`BPF_RB_PROD_POS`,
  exact snapshot values, producer/consumer ordering, and ringbuf
  output/reserve/submit/discard side effects;
- `bpf_perf_event_read` map types other than
  `BPF_MAP_TYPE_PERF_EVENT_ARRAY`, flags outside in-bounds indices or
  `BPF_F_CURRENT_CPU`, exact counter values, and ABI error/counter coupling;
- `bpf_perf_event_read_value` map types other than
  `BPF_MAP_TYPE_PERF_EVENT_ARRAY`, flags outside in-bounds indices or
  `BPF_F_CURRENT_CPU`, sizes other than static 24-byte
  `bpf_perf_event_value`, destination pointers outside modeled memory, exact
  counter/enabled/running values, and ABI error coupling;
- `bpf_perf_prog_read_value` arguments other than the original perf event
  context, sizes other than static 24-byte `bpf_perf_event_value`,
  destination pointers outside modeled memory, exact counter/enabled/running
  values, and ABI error coupling;
- `bpf_csum_diff` sizes other than static 0 or 4 bytes, dynamic
  `from_size`/`to_size`, wider checksum arithmetic, folding/carry details, and
  source pointers outside modeled memory;
- exact array update errno values;
- mutable global equivalence;
- ringbuf output/reserve/submit/discard and `perf_event_output` side effects;
- atomicity-preservation structural checks;
- counterexample minimization.
