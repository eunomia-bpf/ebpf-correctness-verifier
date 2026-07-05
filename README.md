# eBPF Correctness Verifier

`ebpf-tv` is a userspace equivalence checker for eBPF program transformations.
It compares an old object and a transformed object and reports whether the two
programs are equivalent within the modeled eBPF semantics.

The core gate is:

```text
old object + transformed object
        |
        v
equivalence model
        |
        v
PASS / FAIL / UNKNOWN
```

`ebpf-tv` does not prove program safety. Load-time safety, verifier acceptance,
and deployment policy checks are expected to run outside this repository.

## Quick Start

Install the CLI in a local virtual environment:

```bash
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -e .
ebpf-tv --help
```

Run the default local test suite:

```bash
make test
```

Inspect the supported dependency and backend slice:

```bash
ebpf-tv capabilities
```

Check two object files with the conservative identity mode:

```bash
ebpf-tv check old.bpf.o new.bpf.o --section xdp
```

Enable the SMT/Z3 equivalence model for non-identical bytecode:

```bash
ebpf-tv check old.bpf.o new.bpf.o \
  --section xdp \
  --equiv-backend smt \
  --smt-equiv build/smt_ebpf_equiv
```

`builtin` and `experimental-smt` are accepted aliases for the same SMT backend.
The default `identity` backend only accepts byte-identical objects and returns
`UNKNOWN` for non-identical objects.

Optional project-specific checks can be added after equivalence succeeds:

```bash
ebpf-tv check old.bpf.o new.bpf.o \
  --section xdp \
  --equiv-backend smt \
  --smt-equiv build/smt_ebpf_equiv \
  --rule-command 'my-rule --old {old} --new {new} --section {section}'
```

Rule commands use exit code `0` for `PASS`, `1` for `FAIL`, and `2` for
`UNKNOWN`.

## Result Model

`ebpf-tv` returns JSON by default:

```json
{
  "result": "UNKNOWN",
  "stages": [
    {
      "name": "equivalence",
      "reason": "non_identical_requires_equivalence_backend",
      "result": "UNKNOWN"
    }
  ]
}
```

The result values are:

- `PASS`: equivalence passed and every configured rule command passed.
- `FAIL`: a stage found malformed input, incompatible metadata, or a semantic
  counterexample.
- `UNKNOWN`: the requested proof is outside the supported model, timed out, or
  lacks required metadata.

`UNKNOWN` is a rejection for automated merge or deploy. It is still useful
feedback for agents because it distinguishes unsupported modeling from a
concrete counterexample.

The pass rule is:

```text
PASS =
  equivalence(old, new) PASS
  AND all configured rule commands PASS
```

## Diagnostics

Use `doctor` to check local tool wiring without running a proof:

```bash
ebpf-tv doctor --smt-equiv build/smt_ebpf_equiv
```

Build and test the SMT backend:

```bash
make test-smt-smoke
make test-corpus
make test-example-smt-xdp
```

Run Python coverage, including CLI subprocess tests:

```bash
python3 -m pip install -e '.[test]'
make test-python-coverage
```

## Backend Contract

Backend integrations must preserve the same conservative contract:

- missing optional tools or unsupported metadata return `UNKNOWN`, not `PASS`;
- malformed input returns `FAIL` or `UNKNOWN` with a stage-specific reason;
- equivalence tools use exit code `0` for `PASS`, `1` for `FAIL`, and `2` for
  `UNKNOWN`;
- backends must report enough structured stage data for an agent or CI system to
  distinguish equivalence failures from unsupported cases.

See [Backend contract](docs/backend-contract.md) for the stable interface and
[Backend developer notes](docs/backend-dev.md) for implementation provenance and
maintenance details. See [Support matrix](docs/support-matrix.md) for the
currently modeled helper and map surface.

## System Dependencies

On Ubuntu 24.04, the default test path uses:

```bash
sudo apt-get install -y --no-install-recommends \
  clang \
  cmake \
  g++ \
  libz3-dev \
  llvm \
  python3 \
  python3-pip \
  python3-setuptools \
  python3-venv \
  python3-wheel
```

`make test-smt-z3-release` also needs `curl` and `unzip` to download and verify
the pinned upstream Z3 release used by CI.

## Status

The repository contains a runnable `ebpf-tv` CLI, a conservative equivalence
contract, a first-party eBPF SMT backend, and unit/ELF-section integration
tests. It also includes a compiled real-application corpus covering packet
reads, legacy and BTF map update/lookup/delete paths, legacy and BTF LRU hash
map update/lookup, legacy and BTF array map update/lookup, per-CPU map
current-CPU-view update/lookup, `map_lookup_percpu_elem` CPU-0 lookups,
symbolic random helpers, symbolic time-like scalar helpers including modern
ktime helpers, current-task pointer reads including `get_current_task_btf`,
`get_netns_cookie`, TC/skb metadata helpers, `get_socket_cookie`,
`get_socket_uid`, socket cgroup helpers, `xdp_get_buff_len`, `get_func_ip`,
`get_attach_cookie`,
`get_func_arg` / `get_func_ret` / `get_func_arg_cnt` original-context tracing
lookups,
`get_retval` cgroup return-value reads,
`skb_load_bytes` and `skb_load_bytes_relative` bounded packet copies,
`skb_store_bytes` bounded packet writes, `xdp_load_bytes` bounded packet copies,
`xdp_store_bytes` bounded packet writes,
`skb_ancestor_cgroup_id` and `get_current_ancestor_cgroup_id` level-0 lookups,
`get_current_comm`, bounded `probe_read` and `copy_from_user` copies over
modeled memory, bounded `probe_read_str`, `get_stack`, and
`get_branch_snapshot` symbolic writes, `read_branch_records` single-entry
symbolic branch-record writes, `get_ns_current_pid_tgid` symbolic pid/tgid
writes, `get_stackid` symbolic ids over stack-trace maps, cgroup membership
symbolic results over cgroup-array maps, `tail_call` dispatch exits over prog
arrays, `ringbuf_query` symbolic snapshots over ringbuf maps,
`perf_event_read` symbolic counters over perf-event arrays,
`perf_event_read_value` / `perf_prog_read_value` fixed 24-byte symbolic value
writes, `csum_diff`
zero-length seed identity plus 4-byte modeled-memory diffs, and other
read-only scalar helpers, plus
unsupported-helper and unsupported-map `UNKNOWN` behavior, including
unsupported `bpf_redirect`.
It is not yet a complete CO-RE-aware object equivalence checker or a complete
model of every eBPF helper.

## Acknowledgements

The built-in SMT backend is based on code and tests extracted from the K2 eBPF
superoptimizer project (`smartnic/superopt`) and retains its MIT license notice
under `lib/ebpf_smt/LICENSE.origin`.
