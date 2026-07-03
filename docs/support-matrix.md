# Support Matrix

This matrix is the public contract for the currently modeled eBPF semantic
slice. Anything outside this table should return `UNKNOWN`, not `PASS`.

## Program Inputs

| Input kind | Status | Notes |
| --- | --- | --- |
| constant scalar input | Modeled | Used for unknown sections and raw `.ins` smoke tests. |
| packet pointer input | Modeled | Inferred for XDP sections or selected with `--smt-input-type pkt`. |
| packet pointer pair / skb modes | Partial | `skb` is inferred for TC classifier sections and can also be selected with `--smt-input-type skb`; real coverage is still narrow. |
| loader-derived context structs | Not modeled | CO-RE/BTF context reconstruction is a known gap. |

## Map Metadata

| Metadata source | Status | Notes |
| --- | --- | --- |
| explicit `.maps` file | Modeled | Selected with `--smt-map`. |
| legacy `SEC("maps") struct bpf_map_def` | Modeled subset | Auto-extracted when both objects provide matching `BPF_MAP_TYPE_HASH`, `BPF_MAP_TYPE_ARRAY`, `BPF_MAP_TYPE_PROG_ARRAY`, `BPF_MAP_TYPE_LRU_HASH`, `BPF_MAP_TYPE_STACK_TRACE`, `BPF_MAP_TYPE_CGROUP_ARRAY`, `BPF_MAP_TYPE_RINGBUF`, `BPF_MAP_TYPE_PERF_EVENT_ARRAY`, or per-CPU hash/array/LRU variants. Single-map `R_BPF_64_64` relocations are patched into map-id pseudo instructions. |
| libbpf-style BTF `SEC(".maps")` maps | Modeled subset | Auto-extracts `__uint(type)`, `__uint(max_entries)`, optional `__uint(map_flags)`, optional `__uint(key_size)`, optional `__uint(value_size)`, `__type(key)`, and `__type(value)` for hash, array, LRU hash, perf-event array, prog-array, stack-trace, cgroup-array, and per-CPU variants; ringbuf maps may omit key/value metadata. Symbol-named multi-map relocations are patched by map name. |
| other BTF map forms | Unknown | Map-in-map and non-standard metadata encodings remain unsupported. |
| other map types | Unknown | Queue, stack, map-in-map, LPM trie, and storage maps are not modeled as generic key/value maps. |

The current SMT model treats hash maps as generic key/value maps. LRU hash maps
use the same hash-compatible model; LRU eviction, capacity pressure, and dynamic
or unsupported update flags remain precision gaps. `map_update_elem` supports
statically visible `BPF_ANY`, `BPF_NOEXIST`, and `BPF_EXIST` flags for
hash-compatible maps. Per-CPU hash and LRU hash maps use the same
hash-compatible model for the current CPU's value copy; cross-CPU copies and
CPU range constraints remain precision gaps. Array maps use `u32` keys and fixed value slots:
in-bounds lookup returns the slot address, out-of-bounds lookup returns `NULL`,
in-bounds update writes that slot, and delete fails without mutating the map.
Per-CPU array maps use the same fixed-slot model for the current CPU's value
copy. `map_lookup_percpu_elem` is modeled only for statically visible CPU 0 on
per-CPU map types, where it uses the current-CPU value view; non-per-CPU maps
and other CPU values return `UNKNOWN`. Exact array update failure errno values
remain a precision gap. Stack-trace maps are accepted only as metadata for
`get_stackid`; ordinary map lookup, update, and delete helpers on stack-trace
maps return `UNKNOWN`. Ringbuf maps are accepted only as metadata for
`ringbuf_query`; ordinary map lookup, update, delete, output, reserve, submit,
discard, and dynptr/user-ringbuf operations remain outside the modeled slice
and return `UNKNOWN`. Perf-event array maps are accepted only as metadata for
`perf_event_read` and `perf_event_read_value`; ordinary map
lookup/update/delete and `perf_event_output` remain outside the modeled slice
and return `UNKNOWN`.
Cgroup-array maps are accepted only as metadata for `skb_under_cgroup` and
`current_task_under_cgroup`; ordinary map lookup, update, and delete helpers on
cgroup-array maps return `UNKNOWN`.
Prog-array maps are accepted only as metadata for `tail_call`; ordinary map
lookup, update, and delete helpers on prog-array maps return `UNKNOWN`.
Other map types are rejected during automatic metadata extraction rather than
silently modeled as ordinary maps.

## Helpers

| Helper | Status | Coverage |
| --- | --- | --- |
| `map_lookup_elem` | Modeled | raw smoke, ELF integration, real-app corpus |
| `map_update_elem` | Modeled | raw smoke, ELF integration, real-app corpus |
| `map_delete_elem` | Modeled | raw smoke, real-app corpus |
| `map_lookup_percpu_elem` | Modeled subset | raw smoke, real-app corpus |
| `get_prandom_u32` | Modeled | raw smoke, real-app corpus |
| `ktime_get_ns` | Modeled as symbolic scalar | raw smoke, real-app corpus |
| `ktime_get_boot_ns` | Modeled as symbolic scalar | raw smoke, real-app corpus |
| `ktime_get_coarse_ns` | Modeled as symbolic scalar | raw smoke, real-app corpus |
| `ktime_get_tai_ns` | Modeled as symbolic scalar | raw smoke, real-app corpus |
| `get_smp_processor_id` | Modeled as symbolic scalar | raw smoke, real-app corpus |
| `get_current_pid_tgid` | Modeled as symbolic scalar | raw smoke, real-app corpus |
| `get_current_uid_gid` | Modeled as symbolic scalar | raw smoke, real-app corpus |
| `get_current_comm` | Modeled subset | raw smoke, tracepoint real-app corpus |
| `get_current_task` | Modeled as symbolic task pointer | raw smoke, tracepoint real-app corpus |
| `get_current_task_btf` | Modeled as symbolic task pointer | raw smoke, tracepoint real-app corpus |
| `probe_read`, `probe_read_user`, `probe_read_kernel` | Modeled subset | raw smoke, tracepoint real-app corpus |
| `copy_from_user` | Modeled subset | raw smoke, tracepoint real-app corpus |
| `probe_read_str`, `probe_read_user_str`, `probe_read_kernel_str` | Modeled subset | raw smoke, tracepoint real-app corpus |
| `get_stack` | Modeled subset | raw smoke, tracepoint real-app corpus |
| `get_branch_snapshot` | Modeled subset | raw smoke, tracepoint real-app corpus |
| `read_branch_records` | Modeled subset | raw smoke, perf_event real-app corpus |
| `get_ns_current_pid_tgid` | Modeled subset | raw smoke, tracepoint real-app corpus |
| `get_stackid` | Modeled subset | raw smoke, tracepoint real-app corpus |
| `skb_under_cgroup` | Modeled subset | raw smoke, TC classifier real-app corpus |
| `current_task_under_cgroup` | Modeled subset | raw smoke, tracepoint real-app corpus |
| `tail_call` | Modeled subset | raw smoke, XDP real-app corpus |
| `ringbuf_query` | Modeled subset | raw smoke, XDP real-app corpus |
| `perf_event_read` | Modeled subset | raw smoke, tracepoint real-app corpus |
| `perf_event_read_value` | Modeled subset | raw smoke, tracepoint real-app corpus |
| `perf_prog_read_value` | Modeled subset | raw smoke, perf_event real-app corpus |
| `csum_diff` | Modeled subset | raw smoke, XDP real-app corpus |
| `skb_load_bytes` | Modeled subset | raw smoke, TC classifier real-app corpus |
| `skb_load_bytes_relative` | Modeled subset | raw smoke, TC classifier real-app corpus |
| `skb_store_bytes` | Modeled subset | raw smoke, TC classifier real-app corpus |
| `xdp_load_bytes` | Modeled subset | raw smoke, XDP real-app corpus |
| `xdp_store_bytes` | Modeled subset | raw smoke, XDP real-app corpus |
| `get_numa_node_id` | Modeled as symbolic scalar | raw smoke, real-app corpus |
| `get_current_cgroup_id` | Modeled as symbolic scalar | raw smoke, real-app corpus |
| `get_cgroup_classid` | Modeled subset | raw smoke, TC classifier real-app corpus |
| `get_route_realm` | Modeled subset | raw smoke, TC classifier real-app corpus |
| `get_netns_cookie` | Modeled subset | raw smoke, XDP real-app corpus |
| `get_hash_recalc` | Modeled subset | raw smoke, TC classifier real-app corpus |
| `get_socket_cookie` | Modeled subset | raw smoke, XDP real-app corpus |
| `get_socket_uid` | Modeled subset | raw smoke, XDP real-app corpus |
| `xdp_get_buff_len` | Modeled subset | raw smoke, XDP real-app corpus |
| `skb_cgroup_id` | Modeled subset | raw smoke, TC classifier real-app corpus |
| `skb_ancestor_cgroup_id` | Modeled subset | raw smoke, TC classifier real-app corpus |
| `skb_cgroup_classid` | Modeled subset | raw smoke, TC classifier real-app corpus |
| `sk_cgroup_id` | Modeled subset | raw smoke, sk_skb real-app corpus |
| `sk_ancestor_cgroup_id` | Modeled subset | raw smoke, sk_skb real-app corpus |
| `get_func_ip` | Modeled subset | raw smoke, tracepoint real-app corpus |
| `get_attach_cookie` | Modeled subset | raw smoke, tracepoint real-app corpus |
| `get_func_arg` | Modeled subset | raw smoke, fentry real-app corpus |
| `get_func_ret` | Modeled subset | raw smoke, fexit real-app corpus |
| `get_func_arg_cnt` | Modeled subset | raw smoke, tracepoint real-app corpus |
| `get_current_ancestor_cgroup_id` | Modeled subset | raw smoke, tracepoint real-app corpus |
| `get_retval` | Modeled subset | raw smoke, cgroup real-app corpus |
| `jiffies64` | Modeled as symbolic scalar | raw smoke |
| all other helpers | Unknown | must be added with semantics and tests before returning `PASS` |

Read-only scalar helpers are modeled as fresh symbolic scalar returns shared
across the old and new programs by call sequence. The current model does not
yet encode helper-specific monotonic ordering, clock domains, stability across
multiple calls, or range constraints, so those remain known precision gaps.
`get_current_task` and `get_current_task_btf` follow the same call-sequence
model for the returned task pointer value; task lifetime, BTF task type, and
dereference constraints remain outside the modeled slice.
`get_netns_cookie`, `get_socket_cookie`, `get_socket_uid`, `get_hash_recalc`,
`get_cgroup_classid`, `get_route_realm`, `xdp_get_buff_len`, `skb_cgroup_id`,
`skb_cgroup_classid`, `get_func_ip`, `get_attach_cookie`, and
`get_func_arg_cnt` are modeled only when the helper receives the original
program context argument; modified or otherwise untracked context arguments
remain unsupported and return `UNKNOWN`.
`get_func_arg` is modeled only when the helper receives the original tracing
context argument, the argument index is statically visible constant 0, and the
destination points to modeled memory. The helper writes an 8-byte symbolic
traced-function argument value shared across old and new programs by call
sequence and returns 0. Modified contexts, dynamic or nonzero argument indices,
destination pointers outside modeled memory, exact argument values, exact
return/error coupling, and fentry/fexit attach metadata remain outside the
modeled slice.
`get_func_ret` is modeled only when the helper receives the original tracing
context argument and writes an 8-byte symbolic traced-function return value to
modeled destination memory while returning 0. Modified contexts, destination
pointers outside modeled memory, exact return/error coupling, and fentry/fexit
attach metadata remain outside the modeled slice.
`get_retval` is modeled as a symbolic cgroup return value shared across old and
new programs by call sequence. The exact signed 32-bit range, stability across
multiple calls, and `set_retval` side effects remain outside the modeled slice.
`xdp_get_buff_len` currently returns an unconstrained symbolic 64-bit scalar
and does not encode packet-length or `data`/`data_end` relations.
`skb_ancestor_cgroup_id` additionally requires a statically visible
`ancestor_level` 0; other levels return `UNKNOWN`.
`sk_cgroup_id` is modeled for original socket context arguments as a symbolic
64-bit cgroup id shared across old and new programs by call sequence.
`sk_ancestor_cgroup_id` additionally requires a statically visible
`ancestor_level` 0. Modified socket contexts and other ancestor levels return
`UNKNOWN`; exact socket/cgroup membership and hierarchy semantics are not
modeled.
`get_current_ancestor_cgroup_id` is modeled only for statically visible
`ancestor_level` 0; other levels remain unsupported and return `UNKNOWN`.
`get_current_comm` is modeled for statically visible buffer sizes from 1
through `TASK_COMM_LEN` (16): the helper writes that many symbolic bytes shared
across old and new programs by call sequence.
`probe_read`, `probe_read_user`, and `probe_read_kernel` are modeled for
statically visible 4-byte copies when both the source and destination pointers
resolve to modeled memory. The helper copies bytes from the source to the
destination and returns 0. Other sizes and unmodeled unsafe kernel/user
pointers remain unsupported and return `UNKNOWN`.
`copy_from_user` is modeled for statically visible 4-byte copies when both the
source and destination pointers resolve to modeled memory. The helper copies
bytes from the unsafe user pointer to the destination and returns 0. Other sizes
and user pointers outside modeled memory remain unsupported and return
`UNKNOWN`.
`probe_read_str`, `probe_read_user_str`, and `probe_read_kernel_str` are
modeled for statically visible 1..16-byte destination buffers as symbolic
writes with a symbolic signed 64-bit return shared across old and new programs
by call sequence. Source string contents, NUL termination, and the exact
return-length/error relation remain outside the modeled slice.
`get_stack` is modeled for original context arguments, flags 0, and statically
visible 1..16-byte destination buffers as symbolic writes with a symbolic
signed 64-bit return shared across old and new programs by call sequence.
Exact stack bytes, nonzero flags, modified context arguments, and the exact
return-length/error relation remain outside the modeled slice.
`get_branch_snapshot` is modeled for flags 0 and statically visible
1..16-byte destination buffers as symbolic branch-entry writes with a symbolic
signed 64-bit return shared across old and new programs by call sequence.
Exact branch records, hardware availability, nonzero flags, and the exact
return-length/error relation remain outside the modeled slice.
`read_branch_records` is modeled for original perf-event context arguments,
flags 0, and statically visible 24-byte destination buffers as a single
symbolic `struct perf_branch_entry` write with a symbolic signed 64-bit return
shared across old and new programs by call sequence. Exact branch records,
record counts beyond one entry, hardware availability, size-query flags,
modified context arguments, and the exact return-length/error relation remain
outside the modeled slice.
`get_ns_current_pid_tgid` is modeled only for statically visible `dev=0`,
`ino=0`, and 8-byte `struct bpf_pidns_info` destinations. The helper writes
symbolic `pid` and `tgid` `u32` fields shared across old and new programs by
call sequence and returns 0. Nonzero namespace identifiers, dynamic arguments,
destination pointers outside modeled memory, exact pid/tgid ranges, namespace
lookup failures, and exact return/error coupling remain outside the modeled
slice.
`get_stackid` is modeled for original context arguments, statically visible
`BPF_MAP_TYPE_STACK_TRACE` maps, and flags 0 as a symbolic signed 64-bit return
shared across old and new programs by call sequence. Stack trace contents,
nonzero flags, modified context arguments, non-stack-trace maps, and exact
return id/error coupling remain outside the modeled slice.
`skb_under_cgroup` is modeled for original skb context arguments, statically
visible `BPF_MAP_TYPE_CGROUP_ARRAY` maps, and statically visible in-bounds
indexes. `current_task_under_cgroup` is modeled for statically visible
`BPF_MAP_TYPE_CGROUP_ARRAY` maps and statically visible in-bounds indexes. Both
helpers return a symbolic signed 64-bit membership/error value shared across
old and new programs by call sequence; exact cgroup membership state, map
contents, dynamic indexes, and exact return/error coupling remain outside the
modeled slice.
`tail_call` is modeled for original context arguments, statically visible
`BPF_MAP_TYPE_PROG_ARRAY` maps, and statically visible in-bounds indexes as an
observable successful dispatch exit. Callee execution, target program slot
availability, failed-call continuation, dynamic indexes, out-of-bounds indexes,
non-prog-array maps, modified context arguments, and tail-call depth limits
remain outside the modeled slice.
`ringbuf_query` is modeled for statically visible `BPF_MAP_TYPE_RINGBUF` maps
and constant query flags `BPF_RB_AVAIL_DATA`, `BPF_RB_RING_SIZE`,
`BPF_RB_CONS_POS`, or `BPF_RB_PROD_POS` as a symbolic 64-bit snapshot shared
across old and new programs by call sequence. Exact snapshot values,
producer/consumer ordering, invalid flags, non-ringbuf maps, and ringbuf
output/reserve/submit/discard side effects remain unsupported and return
`UNKNOWN`.
`perf_event_read` is modeled for statically visible
`BPF_MAP_TYPE_PERF_EVENT_ARRAY` maps and constant flags that are either an
in-bounds map index or `BPF_F_CURRENT_CPU`. It returns a symbolic 64-bit
counter/error value shared across old and new programs by call sequence. Exact
counter values, ABI error/counter coupling, dynamic flags, non-perf-event maps,
and `perf_event_output` side effects remain unsupported and return `UNKNOWN`.
`perf_event_read_value` is modeled for statically visible
`BPF_MAP_TYPE_PERF_EVENT_ARRAY` maps, constant in-bounds index or
`BPF_F_CURRENT_CPU` flags, and statically visible 24-byte
`struct bpf_perf_event_value` destination buffers. It writes symbolic
`counter`, `enabled`, and `running` fields shared across old and new programs
by call sequence and returns 0. `perf_prog_read_value` is modeled for original
perf-event context arguments and the same fixed 24-byte destination. Exact
counter/enabled/running values, ABI error coupling, dynamic sizes or flags,
modified perf contexts, destination pointers outside modeled memory, and
`perf_event_output` side effects remain unsupported and return `UNKNOWN`.
`csum_diff` is modeled for statically visible 0-byte buffers and statically
visible 4-byte buffers in modeled memory. The zero-length case returns the low
32 bits of `seed` zero-extended into `R0`; the 4-byte case reads one modeled
u32 from each nonzero `from`/`to` side and applies the verifier's conservative
checksum-diff model. Other buffer sizes, dynamic sizes, wider checksum
arithmetic, folding/carry details, and unmodeled source pointers remain
unsupported and return `UNKNOWN`.
`skb_load_bytes` is modeled for original skb context arguments with statically
visible packet offsets and 1..16-byte lengths that stay within the modeled
packet. The helper copies packet bytes into the destination buffer and returns
0; modified skb contexts, dynamic arguments, larger copies, and out-of-range
packet copies remain unsupported and return `UNKNOWN`.
`skb_load_bytes_relative` is modeled for original skb context arguments with
`BPF_HDR_START_MAC`, statically visible packet offsets, and 1..16-byte lengths
that stay within the modeled packet. Other `start_header` values, modified skb
contexts, dynamic arguments, larger copies, and out-of-range packet copies
remain unsupported and return `UNKNOWN`.
`skb_store_bytes` is modeled for original skb context arguments with statically
visible packet offsets, 1..16-byte lengths that stay within the modeled packet,
modeled source pointers, and flags 0. The helper writes packet bytes and
returns 0; modified skb contexts, dynamic arguments, nonzero flags, larger or
out-of-range writes, and skb metadata/checksum side effects remain unsupported
and return `UNKNOWN`.
`xdp_load_bytes` is modeled for original XDP context arguments with statically
visible packet offsets and 1..16-byte lengths that stay within the modeled
packet. The helper copies packet bytes into the destination buffer and returns
0; modified XDP contexts, dynamic arguments, larger copies, and out-of-range
packet copies remain unsupported and return `UNKNOWN`.
`xdp_store_bytes` is modeled for original XDP context arguments with statically
visible packet offsets, 1..16-byte lengths that stay within the modeled packet,
and modeled source pointers. The helper writes packet bytes and returns 0;
modified XDP contexts, dynamic arguments, larger or out-of-range writes, and
source pointers outside modeled memory remain unsupported and return `UNKNOWN`.

Unsupported helper calls must not be abstracted as unconstrained success. The
SMT wrapper reports them as `UNKNOWN` so callers can route those programs to a
different checker or keep the transformation out of automated deploy.

## Real-Application Corpus

Run:

```bash
make test-corpus
```

The corpus compiles C eBPF programs under `tests/real_apps` and checks the
resulting object files through the public CLI. It is intentionally source-based:
it catches regressions in clang code generation, ELF section extraction, map
metadata extraction, helper modeling, and CLI result handling.
