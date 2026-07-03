# Backend Contract

`ebpf-tv` is a conservative equivalence checker. Backends may be incomplete, but
they must never turn missing evidence into `PASS`.

## Result Values

All stages use:

```text
PASS    proof or check succeeded
FAIL    concrete rejection or counterexample
UNKNOWN unsupported model, missing dependency, timeout, or insufficient metadata
```

Overall result precedence is:

```text
FAIL > UNKNOWN > PASS
```

The pass rule is:

```text
PASS =
  equivalence(old, new) PASS
  AND all configured rule commands PASS
```

Safety verification is not part of this contract. It must be handled before or
after `ebpf-tv` by the caller's own load, verifier, or deployment workflow.

## Equivalence Backends

The default `identity` backend is deliberately conservative:

- byte-identical objects return `PASS`;
- non-identical objects return `UNKNOWN`.

The SMT backend is selected with one of:

```bash
--equiv-backend smt
--equiv-backend builtin
--equiv-backend experimental-smt
```

The backend wrapper is configured with:

```bash
--smt-equiv build/smt_ebpf_equiv
```

It uses normalized exit codes:

```text
0 -> PASS
1 -> FAIL
2 -> UNKNOWN
```

## Custom Rules

`--rule-command` adds an optional post-equivalence check. The command runs only
after the equivalence stage has returned `PASS`.

Available placeholders:

```text
{old}
{new}
{section}
{old_section}
{new_section}
{function}
```

Rule commands use the same exit-code mapping as the SMT wrapper:

```text
0 -> PASS
1 -> FAIL
2 -> UNKNOWN
```

Other non-zero exit codes are treated as `UNKNOWN` because the checker cannot
distinguish an infrastructure error from an unsupported rule case.

## Metadata

The SMT backend extracts the requested ELF section with `llvm-objcopy` or
`objcopy`, then checks raw eBPF instructions with a shared old/new environment.

Supported metadata paths:

- explicit `--smt-map` and `--smt-desc`;
- explicit `--smt-old-desc` and `--smt-new-desc`, which must match byte-for-byte;
- generated empty map metadata when no map metadata is present;
- legacy `SEC("maps")` `struct bpf_map_def` extraction for matching
  `BPF_MAP_TYPE_HASH`, `BPF_MAP_TYPE_ARRAY`, `BPF_MAP_TYPE_PROG_ARRAY`,
  `BPF_MAP_TYPE_LRU_HASH`, `BPF_MAP_TYPE_PERCPU_HASH`, `BPF_MAP_TYPE_PERCPU_ARRAY`,
  `BPF_MAP_TYPE_LRU_PERCPU_HASH`, `BPF_MAP_TYPE_CGROUP_ARRAY`,
  `BPF_MAP_TYPE_RINGBUF`, and `BPF_MAP_TYPE_PERF_EVENT_ARRAY` maps;
- libbpf-style BTF `SEC(".maps")` metadata extraction for `__uint` and `__type`
  map attributes on hash, array, LRU hash, perf-event array, prog-array,
  stack-trace, ringbuf, and per-CPU variants; ringbuf maps may omit key/value
  metadata;
- `R_BPF_64_64` ELF relocation patching for map references. Single-map
  relocations can be unnamed; multi-map BTF relocations must carry symbol names
  that map to extracted BTF metadata;
- generated `.desc` metadata from `--smt-input-type` and
  `--smt-max-pkt-size`;
- XDP section-prefix inference to packet input;
- TC classifier section-prefix inference to skb input.

Unsupported or malformed metadata must return `UNKNOWN`, not `PASS`. Map types
outside hash, array, LRU hash, their per-CPU variants, stack-trace maps used by
`bpf_get_stackid`, cgroup arrays used by cgroup membership helpers, prog
arrays used by `bpf_tail_call`, ringbuf maps used by `bpf_ringbuf_query`, and
perf-event arrays used by `bpf_perf_event_read` /
`bpf_perf_event_read_value`, plus BTF map forms outside the maintained libbpf
`__uint`/`__type` subset, remain unsupported.

## Helper And Map Coverage

The current modeled helper set is:

- `bpf_map_lookup_elem`;
- `bpf_map_update_elem`;
- `bpf_map_delete_elem`;
- `bpf_map_lookup_percpu_elem` for statically visible CPU 0 on per-CPU maps;
- `bpf_get_prandom_u32`;
- `bpf_ktime_get_ns`;
- `bpf_ktime_get_boot_ns`;
- `bpf_ktime_get_coarse_ns`;
- `bpf_ktime_get_tai_ns`;
- `bpf_get_smp_processor_id`;
- `bpf_get_current_pid_tgid`;
- `bpf_get_current_uid_gid`;
- `bpf_get_current_comm` for statically visible 1..16-byte buffers;
- `bpf_get_current_task` as a symbolic 64-bit task pointer return;
- `bpf_get_current_task_btf` as a symbolic 64-bit task pointer return;
- `bpf_probe_read`, `bpf_probe_read_user`, and `bpf_probe_read_kernel` for
  statically visible 4-byte copies between modeled memory regions;
- `bpf_copy_from_user` for statically visible 4-byte copies between modeled
  memory regions;
- `bpf_probe_read_str`, `bpf_probe_read_user_str`, and
  `bpf_probe_read_kernel_str` for statically visible 1..16-byte symbolic writes
  into modeled destination memory;
- `bpf_get_stack` for original context arguments, flags 0, and statically
  visible 1..16-byte symbolic writes into modeled destination memory;
- `bpf_get_branch_snapshot` for flags 0 and statically visible 1..16-byte
  symbolic branch-entry writes into modeled destination memory;
- `bpf_read_branch_records` for original perf-event context arguments, flags
  0, and one statically visible 24-byte symbolic branch-entry write into
  modeled destination memory;
- `bpf_get_ns_current_pid_tgid` for statically visible `dev=0`, `ino=0`, and
  8-byte `struct bpf_pidns_info` writes into modeled destination memory;
- `bpf_get_stackid` for original context arguments, statically visible
  `BPF_MAP_TYPE_STACK_TRACE` maps, and flags 0;
- `bpf_skb_under_cgroup` for original skb context arguments, statically
  visible `BPF_MAP_TYPE_CGROUP_ARRAY` maps, and statically visible in-bounds
  indexes;
- `bpf_current_task_under_cgroup` for statically visible
  `BPF_MAP_TYPE_CGROUP_ARRAY` maps and statically visible in-bounds indexes;
- `bpf_tail_call` for original context arguments, statically visible
  `BPF_MAP_TYPE_PROG_ARRAY` maps, and statically visible in-bounds indexes;
- `bpf_ringbuf_query` for statically visible `BPF_MAP_TYPE_RINGBUF` maps and
  constant `BPF_RB_AVAIL_DATA`, `BPF_RB_RING_SIZE`, `BPF_RB_CONS_POS`, or
  `BPF_RB_PROD_POS` flags;
- `bpf_perf_event_read` for statically visible
  `BPF_MAP_TYPE_PERF_EVENT_ARRAY` maps and constant in-bounds index or
  `BPF_F_CURRENT_CPU` flags;
- `bpf_perf_event_read_value` for statically visible
  `BPF_MAP_TYPE_PERF_EVENT_ARRAY` maps, constant in-bounds index or
  `BPF_F_CURRENT_CPU` flags, and statically visible 24-byte
  `struct bpf_perf_event_value` writes into modeled destination memory;
- `bpf_perf_prog_read_value` for original perf-event context arguments and
  statically visible 24-byte `struct bpf_perf_event_value` writes into modeled
  destination memory;
- `bpf_csum_diff` for statically visible 0-byte buffers and statically visible
  4-byte buffers over modeled memory;
- `bpf_skb_load_bytes` for original skb context arguments, statically visible
  packet offsets, and statically visible 1..16-byte in-packet copies;
- `bpf_skb_load_bytes_relative` for original skb context arguments,
  `BPF_HDR_START_MAC`, statically visible packet offsets, and statically
  visible 1..16-byte in-packet copies;
- `bpf_skb_store_bytes` for original skb context arguments, statically visible
  packet offsets, statically visible 1..16-byte in-packet writes from modeled
  source memory, and flags 0;
- `bpf_xdp_load_bytes` for original XDP context arguments, statically visible
  packet offsets, and statically visible 1..16-byte in-packet copies;
- `bpf_xdp_store_bytes` for original XDP context arguments, statically visible
  packet offsets, and statically visible 1..16-byte in-packet writes from
  modeled source memory;
- `bpf_get_numa_node_id`;
- `bpf_get_current_cgroup_id`;
- `bpf_get_cgroup_classid` for original skb context arguments;
- `bpf_get_route_realm` for original skb context arguments;
- `bpf_get_netns_cookie` for original context arguments;
- `bpf_get_hash_recalc` for original skb context arguments;
- `bpf_get_socket_cookie` for original context arguments;
- `bpf_get_socket_uid` for original context arguments;
- `bpf_xdp_get_buff_len` for original XDP context arguments;
- `bpf_skb_cgroup_id` for original skb context arguments;
- `bpf_skb_ancestor_cgroup_id` for original skb context arguments and
  statically visible ancestor level 0;
- `bpf_skb_cgroup_classid` for original skb context arguments;
- `bpf_sk_cgroup_id` for original socket context arguments;
- `bpf_sk_ancestor_cgroup_id` for original socket context arguments and
  statically visible ancestor level 0;
- `bpf_get_func_ip` for original tracing context arguments;
- `bpf_get_attach_cookie` for original tracing context arguments;
- `bpf_get_func_arg` for original tracing context arguments, statically
  visible argument index 0, and modeled 8-byte destinations;
- `bpf_get_func_ret` for original tracing context arguments and modeled
  8-byte destinations;
- `bpf_get_func_arg_cnt` for original tracing context arguments;
- `bpf_get_current_ancestor_cgroup_id` for statically visible ancestor level 0;
- `bpf_get_retval` as a symbolic cgroup return value;
- `bpf_jiffies64`.

Read-only scalar helpers are modeled as fresh symbolic scalar returns shared
across the two programs by call sequence: 32-bit helpers are zero-extended into
`R0`, while 64-bit helpers produce full-width symbolic values. The model
intentionally does not yet encode helper-specific monotonic ordering,
clock-domain, stability, or range constraints.

`bpf_map_lookup_percpu_elem` is modeled only when the map metadata identifies a
per-CPU map and the CPU argument is a statically visible constant 0. The helper
then reuses the current-CPU map value view. Non-per-CPU maps and other CPU
values remain unsupported and must return `UNKNOWN`.

`bpf_get_current_comm` is modeled as a memory-writing helper for statically
visible buffer sizes from 1 through `TASK_COMM_LEN` (16). The raw loader
requires `R2` to be a constant in that range at the helper call. The helper
returns 0 and writes that many symbolic bytes, shared across old and new
programs by call sequence, into the `R1` buffer. Dynamic sizes and static sizes
outside 1..16 remain unsupported and must return `UNKNOWN`.

`bpf_get_current_task` and `bpf_get_current_task_btf` return symbolic 64-bit
task pointers shared across old and new programs by call sequence. The model
does not yet encode task lifetime, BTF task type, or dereference semantics;
programs that dereference the returned pointer require separate modeled memory
support.

`bpf_get_netns_cookie`, `bpf_get_socket_cookie`, `bpf_get_func_ip`,
`bpf_get_attach_cookie`, `bpf_get_func_arg_cnt`, and `bpf_xdp_get_buff_len`
are modeled as symbolic 64-bit scalars only when `R1` is the original program
context argument.
`bpf_xdp_get_buff_len` does not yet constrain the return against packet
`data`/`data_end` bounds. `bpf_get_socket_uid` uses the same context
restriction with a zero-extended symbolic 32-bit return.
`bpf_get_hash_recalc`, `bpf_get_cgroup_classid`, `bpf_get_route_realm`, and
`bpf_skb_cgroup_classid` follow the same restriction for the original skb
context with zero-extended symbolic 32-bit returns. `bpf_skb_cgroup_id` uses
the original skb context restriction with a symbolic 64-bit return.
`bpf_get_func_arg` is modeled only when `R1` is the original tracing context
argument, `R2` is statically visible constant 0, and `R3` points to modeled
memory. The helper writes one symbolic 64-bit traced-function argument value,
shared across old and new programs by call sequence, to `R3` and returns 0.
Dynamic or nonzero argument indices, destination pointers outside modeled
memory, exact argument values, exact return/error coupling, and fentry/fexit
attach metadata remain unsupported and must return `UNKNOWN`.
`bpf_get_func_ret` is modeled only when `R1` is the original tracing context
argument and `R2` points to modeled memory. The helper writes one symbolic
64-bit traced-function return value, shared across old and new programs by
call sequence, to `R2` and returns 0. Destination pointers outside modeled
memory, exact return/error coupling, and fentry/fexit attach metadata remain
unsupported and must return `UNKNOWN`.
`bpf_get_retval` returns a symbolic cgroup return value shared across old and
new programs by call sequence. The model intentionally does not encode the
exact signed 32-bit range, stability across repeated calls, or
`bpf_set_retval` side effects; programs that call `bpf_set_retval` remain
unsupported and must return `UNKNOWN`.
`bpf_skb_ancestor_cgroup_id` is modeled only when `R1` is the original skb
context argument and `R2` is a statically visible constant 0; modified context
arguments or other ancestor levels remain unsupported and must return
`UNKNOWN`.
`bpf_sk_cgroup_id` follows the original socket context restriction with a
symbolic 64-bit return. `bpf_sk_ancestor_cgroup_id` additionally requires
`R2` to be a statically visible constant 0. Modified socket contexts, other
ancestor levels, exact socket/cgroup membership, and hierarchy semantics remain
unsupported and must return `UNKNOWN`.

`bpf_get_current_ancestor_cgroup_id` is modeled as a symbolic 64-bit scalar
only when `R1` is a statically visible constant 0. Other ancestor levels remain
unsupported and must return `UNKNOWN`.

`bpf_probe_read`, `bpf_probe_read_user`, and `bpf_probe_read_kernel` are modeled
as success-only bounded memory-copy helpers. The raw loader requires `R2` to be
a statically visible constant 4. The SMT model copies bytes from the `R3` source
pointer to the `R1` destination pointer when both resolve to modeled memory.
Other sizes and unmodeled unsafe kernel/user pointers remain unsupported and
must return `UNKNOWN`.

`bpf_copy_from_user` is modeled as a success-only bounded memory-copy helper.
The raw loader requires `R2` to be a statically visible constant 4. The SMT
model copies bytes from the `R3` unsafe user pointer to the `R1` destination
pointer when both resolve to modeled memory. Other sizes and user pointers
outside modeled memory remain unsupported and must return `UNKNOWN`.

`bpf_probe_read_str`, `bpf_probe_read_user_str`, and
`bpf_probe_read_kernel_str` are modeled for statically visible destination
sizes from 1 through 16. The SMT model writes that many symbolic bytes, shared
across old and new programs by call sequence, into the `R1` destination buffer
and returns a shared symbolic signed 64-bit value. It intentionally does not
yet encode source string bytes, NUL termination, or the exact relation between
return length, error values, and written bytes. Dynamic sizes and static sizes
outside 1..16 remain unsupported and must return `UNKNOWN`.

`bpf_get_stack` is modeled for the original context argument, flags 0, and
statically visible destination sizes from 1 through 16. The raw loader requires
`R1` to be the original context, `R3` to be a constant in that size range, and
`R4` to be constant 0. The SMT model writes that many symbolic bytes, shared
across old and new programs by call sequence, into the `R2` destination buffer
and returns a shared symbolic signed 64-bit value. It intentionally does not
yet encode stack bytes, nonzero flags, or the exact relation between return
length, error values, and written bytes. Modified contexts, dynamic sizes,
static sizes outside 1..16, and nonzero flags remain unsupported and must
return `UNKNOWN`.

`bpf_get_branch_snapshot` is modeled for flags 0 and statically visible
destination sizes from 1 through 16. The raw loader requires `R2` to be a
constant in that size range and `R3` to be constant 0. The SMT model writes
that many symbolic bytes, shared across old and new programs by call sequence,
into the `R1` destination buffer and returns a shared symbolic signed 64-bit
value. It intentionally does not encode exact branch records, hardware
availability, or the exact relation between return length, error values, and
written bytes. Dynamic sizes, static sizes outside 1..16, and nonzero flags
remain unsupported and must return `UNKNOWN`.

`bpf_read_branch_records` is modeled for original perf-event context
arguments, flags 0, and a destination size of exactly 24 bytes, matching one
`struct perf_branch_entry` in the local UAPI layout. The raw loader requires
`R1` to remain the original context, `R3` to be constant 24, and `R4` to be
constant 0. The SMT model writes one symbolic branch record, shared across old
and new programs by call sequence, into the `R2` destination buffer and returns
a shared symbolic signed 64-bit value. It intentionally does not encode exact
branch records, record counts beyond one entry, hardware availability,
size-query flags, or the exact relation between return length, error values,
and written bytes. Modified contexts, dynamic sizes, static sizes other than
24, and nonzero flags remain unsupported and must return `UNKNOWN`.

`bpf_get_ns_current_pid_tgid` is modeled only for the current-task namespace
lookup subset where `R1` (`dev`) and `R2` (`ino`) are statically visible
constant 0 and `R4` (`size`) is exactly 8 bytes. The raw loader rejects other
values before SMT construction. The SMT model writes symbolic `pid` and `tgid`
`u32` fields, shared across old and new programs by call sequence, into the
`R3` `struct bpf_pidns_info` destination and returns 0. Nonzero namespace
identifiers, dynamic arguments, destination pointers outside modeled memory,
exact pid/tgid ranges, namespace lookup failures, and exact return/error
coupling remain unsupported and must return `UNKNOWN`.

`bpf_get_stackid` is modeled for the original context argument, statically
visible `BPF_MAP_TYPE_STACK_TRACE` maps, and flags 0. The raw loader requires
`R1` to be the original context, `R2` to be a constant stack-trace map id, and
`R3` to be constant 0. The SMT model returns a shared symbolic signed 64-bit
stack id or error value by call sequence. It intentionally does not encode
stack trace contents, nonzero flags, or the exact relation between helper
inputs, stack id allocation, and error values. Modified contexts, dynamic map
arguments, non-stack-trace maps, and nonzero flags remain unsupported and must
return `UNKNOWN`. Stack-trace maps are not generic key/value maps in this
backend; `map_lookup_elem`, `map_update_elem`, and `map_delete_elem` on them
must return `UNKNOWN`.

`bpf_skb_under_cgroup` is modeled only when `R1` is the original skb context,
`R2` is a statically visible `BPF_MAP_TYPE_CGROUP_ARRAY` map, and `R3` is a
statically visible index below the map's `max_entries`.
`bpf_current_task_under_cgroup` is modeled only when `R1` is a statically
visible `BPF_MAP_TYPE_CGROUP_ARRAY` map and `R2` is a statically visible
in-bounds index. The SMT model returns a shared symbolic signed 64-bit
membership/error value by call sequence. It intentionally does not encode
cgroup hierarchy state, map contents, dynamic indexes, or the ABI coupling
between membership values and negative errors. Modified skb contexts, dynamic
map arguments, non-cgroup-array maps, dynamic indexes, and out-of-bounds
indexes remain unsupported and must return `UNKNOWN`. Cgroup-array maps are not
generic key/value maps in this backend; `map_lookup_elem`, `map_update_elem`,
and `map_delete_elem` on them must return `UNKNOWN`.

`bpf_tail_call` is modeled only when `R1` is the original context, `R2` is a
statically visible `BPF_MAP_TYPE_PROG_ARRAY` map, and `R3` is a statically
visible index below the map's `max_entries`. The SMT model treats the call as
an observable successful tail-call dispatch exit and compares the context, map,
and index arguments across the old and new programs. It intentionally does not
execute the callee program, inspect whether the target slot is populated, model
failed-call continuation, or enforce tail-call depth limits. Modified contexts,
dynamic map arguments, non-prog-array maps, dynamic indexes, and out-of-bounds
indexes remain unsupported and must return `UNKNOWN`. Prog-array maps are not
generic key/value maps in this backend; `map_lookup_elem`, `map_update_elem`,
and `map_delete_elem` on them must return `UNKNOWN`.

`bpf_ringbuf_query` is modeled only when `R1` is a statically visible
`BPF_MAP_TYPE_RINGBUF` map and `R2` is a statically visible query flag in the
maintained `BPF_RB_*` set. The SMT model returns a shared symbolic 64-bit
snapshot by call sequence. It intentionally does not encode exact ring
occupancy, ring size, producer/consumer positions, ordering, invalid flag
behavior, or output/reserve/submit/discard side effects. Non-ringbuf maps,
dynamic map arguments, dynamic flags, and flags outside the maintained set
remain unsupported and must return `UNKNOWN`. Ringbuf maps are not generic
key/value maps in this backend; `map_lookup_elem`, `map_update_elem`, and
`map_delete_elem` on them must return `UNKNOWN`.

`bpf_perf_event_read` is modeled only when `R1` is a statically visible
`BPF_MAP_TYPE_PERF_EVENT_ARRAY` map and `R2` is a statically visible flag value
that is either `BPF_F_CURRENT_CPU` or an index below the map's `max_entries`.
The SMT model returns a shared symbolic 64-bit counter/error value by call
sequence. It intentionally does not encode exact counter values, perf event
file descriptors, CPU topology, or the ABI coupling between counter values and
negative errors. Non-perf-event maps, dynamic map arguments, dynamic flags,
out-of-bounds indices, and `bpf_perf_event_output` side effects remain
unsupported and must return `UNKNOWN`.

`bpf_perf_event_read_value` is modeled only when `R1` is a statically visible
`BPF_MAP_TYPE_PERF_EVENT_ARRAY` map, `R2` is `BPF_F_CURRENT_CPU` or an
in-bounds index below the map's `max_entries`, and `R4` is the constant size
24. The helper writes symbolic `counter`, `enabled`, and `running` `u64`
fields into the modeled destination memory at `R3` and returns 0.
`bpf_perf_prog_read_value` is modeled only when `R1` is the original perf-event
context and `R3` is the constant size 24; it writes the same symbolic
`struct bpf_perf_event_value` at `R2` and returns 0. Exact field values,
negative-error coupling, dynamic sizes or flags, modified perf contexts, and
destination pointers outside modeled memory remain unsupported and must return
`UNKNOWN`. Perf-event array maps are not generic key/value maps in this
backend; `map_lookup_elem`, `map_update_elem`, and `map_delete_elem` on them
must return `UNKNOWN`.

`bpf_csum_diff` is modeled for statically visible 0-byte buffers and statically
visible 4-byte buffers over modeled memory. The raw loader requires `R2`
(`from_size`) and `R4` (`to_size`) to be statically visible 0 or 4. The
zero-length case returns the low 32 bits of `R5` (`seed`) zero-extended into
`R0` and performs no memory access through `R1` or `R3`. For each 4-byte side,
the SMT model reads one modeled u32 from `R1` (`from`) or `R3` (`to`) and folds
the low and high 16-bit halves into the verifier's conservative checksum-diff
sum, using the bitwise inverse for `from`. Other buffer sizes, dynamic sizes,
wider checksum arithmetic, folding/carry details, and unmodeled source pointers
remain unsupported and must return `UNKNOWN`.

`bpf_skb_load_bytes` is modeled as a success-only packet copy helper for the
original skb context argument. The raw loader requires `R2` packet offset and
`R4` length to be statically visible, the length to be 1..16 bytes, and the
copied range to fit within the modeled packet size. The SMT model copies bytes
from the packet input into the `R3` destination buffer and returns 0. Modified
skb contexts, dynamic offsets or lengths, larger copies, and ranges outside the
modeled packet remain unsupported and must return `UNKNOWN`.

`bpf_skb_load_bytes_relative` is modeled as a success-only packet copy helper
for the original skb context argument and `BPF_HDR_START_MAC`. The raw loader
requires `R2` packet offset, `R4` length, and `R5` start header to be
statically visible, the length to be 1..16 bytes, the start header to be
`BPF_HDR_START_MAC`, and the copied range to fit within the modeled packet
size. The SMT model then uses the same modeled skb packet bytes as
`bpf_skb_load_bytes`. `BPF_HDR_START_NET`, modified skb contexts, dynamic
offsets or lengths, larger copies, and ranges outside the modeled packet remain
unsupported and must return `UNKNOWN`.

`bpf_skb_store_bytes` is modeled as a success-only packet write helper for the
original skb context argument. The raw loader requires `R2` packet offset, `R4`
length, and `R5` flags to be statically visible, the length to be 1..16 bytes,
flags to be 0, and the written range to fit within the modeled packet size. The
SMT model copies bytes from the modeled `R3` source pointer into the skb
payload and returns 0. Modified skb contexts, dynamic offsets or lengths,
nonzero flags, larger writes, source pointers outside modeled memory, ranges
outside the modeled packet, and checksum/hash metadata side effects remain
unsupported and must return `UNKNOWN`.

`bpf_xdp_load_bytes` is modeled as a success-only packet copy helper for the
original XDP context argument. The raw loader requires `R2` packet offset and
`R4` length to be statically visible, the length to be 1..16 bytes, and the
copied range to fit within the modeled packet size. The SMT model copies bytes
from the packet input into the `R3` destination buffer and returns 0. Modified
XDP contexts, dynamic offsets or lengths, larger copies, and ranges outside the
modeled packet remain unsupported and must return `UNKNOWN`.

`bpf_xdp_store_bytes` is modeled as a success-only packet write helper for the
original XDP context argument. The raw loader requires `R2` packet offset and
`R4` length to be statically visible, the length to be 1..16 bytes, and the
written range to fit within the modeled packet size. The SMT model copies bytes
from the modeled `R3` source pointer into the packet input and returns 0.
Modified XDP contexts, dynamic offsets or lengths, larger writes, source
pointers outside modeled memory, and ranges outside the modeled packet remain
unsupported and must return `UNKNOWN`.

Calls to helpers outside the modeled set must return `UNKNOWN`. They must not be
treated as no-ops or unconstrained success.

The current map model supports hash maps as generic key/value maps over explicit
`.maps` metadata, legacy `SEC("maps")` `struct bpf_map_def` extraction, or the
supported libbpf-style BTF map metadata subset. LRU hash maps use the same
hash-compatible model; LRU eviction, capacity pressure, and dynamic or
unsupported update flags remain outside the precise modeled slice.
`bpf_map_update_elem` models statically visible `BPF_ANY`, `BPF_NOEXIST`, and
`BPF_EXIST` flags for hash-compatible maps. Array maps are modeled as `u32`-key
fixed-slot maps: lookup observes `max_entries` bounds, update writes the fixed
slot for `BPF_ANY`/`BPF_EXIST`, rejects `BPF_NOEXIST` without mutation, fails
out of bounds, and delete fails without mutating the map. Exact array update
errno values remain outside the precise modeled slice. Per-CPU hash, LRU hash,
and array maps are modeled as the current
CPU's value copy using the corresponding hash-compatible or array-compatible
model; cross-CPU value copies and CPU range constraints remain outside the
precise modeled slice. Stack-trace maps are accepted as metadata for
`bpf_get_stackid` only; ordinary key/value map helpers on stack-trace maps
remain unsupported and must return `UNKNOWN`. Cgroup-array maps are accepted as
metadata for `bpf_skb_under_cgroup` and `bpf_current_task_under_cgroup` only;
ordinary key/value map helpers on cgroup-array maps remain unsupported and
must return `UNKNOWN`. Prog-array maps are accepted as metadata for
`bpf_tail_call` dispatch decisions only; ordinary key/value map helpers and
callee execution remain unsupported and must return `UNKNOWN`. Ringbuf maps
are accepted as metadata for `bpf_ringbuf_query` only; ordinary key/value map
helpers and ringbuf output/reserve/submit/discard helpers remain unsupported
and must return `UNKNOWN`. Perf-event array maps are accepted as metadata for
`bpf_perf_event_read` and `bpf_perf_event_read_value` only; ordinary key/value
map helpers and `bpf_perf_event_output` remain unsupported and must return
`UNKNOWN`.

## Stage Naming

Stable stage families:

```text
input_*
extract_*
smt_*
equivalence
rule_*
doctor_*
```

Stage reasons should be specific enough for CI and agents to distinguish:

- missing input or tool;
- section extraction failure;
- program-type mismatch;
- metadata mismatch;
- unsupported BTF/CO-RE metadata;
- equivalence counterexample;
- custom rule rejection or unsupported rule result.

## Raw Wrapper

`smt_ebpf_equiv` accepts raw instruction and metadata files:

```bash
build/smt_ebpf_equiv \
  --old old.ins \
  --new new.ins \
  --map program.maps \
  --desc program.desc
```

It emits JSON on stdout and backend logs on stderr. The wrapper must not require
a source-tree root argument.
