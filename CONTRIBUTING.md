# Contributing

`ebpf-tv` is intentionally a small equivalence checker. Changes should preserve
that shape: keep project-owned code focused on the CLI contract, diagnostics,
tests, documentation, and the maintained SMT/Z3 backend.

## Development Setup

Build the C++ CLI and SMT backend:

```bash
cmake -S . -B build
cmake --build build --target ebpf-tv smt_ebpf_equiv -j
build/ebpf-tv --help
```

On Ubuntu 24.04, install the same host tools used by CI:

```bash
sudo apt-get install -y --no-install-recommends \
  clang \
  cmake \
  g++ \
  libz3-dev \
  llvm
```

Build and smoke-test the first-party SMT backend against the system Z3:

```bash
make test-smt-smoke
```

Run the C++ CLI smoke tests:

```bash
make test-cli
```

Run the compiled C eBPF corpus:

```bash
make test-corpus
```

Inspect local dependency wiring:

```bash
build/ebpf-tv doctor --smt-equiv build/smt_ebpf_equiv
```

## Design Rules

- This repository proves equivalence within the modeled eBPF semantics; it does
  not prove safety.
- Do not implement a second symbolic executor, abstract interpreter, verifier,
  or solver in this repository.
- Keep safety verification outside this repository's pass rule.
- Keep Z3 external by default. Use system `libz3-dev` plus
  `make test-smt-z3-release` for the pinned upstream release check.
- Keep the SMT backend first-party under `lib/ebpf_smt`; do not add default
  vendored copies or submodules for backend research artifacts.
- Unsupported metadata, helpers, program types, or backend errors must return
  `UNKNOWN`, not `PASS`.
- Add CLI-visible behavior through the existing tri-state `StageResult` /
  `ValidationResult` JSON model.

## Test Expectations

Run the default gate before sending changes:

```bash
make test
```

Run the upstream Z3 release gate when touching CMake, solver linkage, SMT
metadata, or equivalence-wrapper behavior:

```bash
make test-smt-z3-release
```

Run `make test-corpus` when touching helper semantics, map metadata extraction,
ELF section extraction, packet-input modeling, or real application fixtures.
Run `make test-cli` and `make test-smt-smoke` when changing CLI orchestration or
result formatting.

For user-visible behavior, update the relevant docs:

- `README.md` for commands users should discover quickly.
- `docs/backend-contract.md` for backend semantics and result meanings.
- `docs/test-plan.md` for test coverage claims.
- `docs/dependency-policy.md` for dependency ownership or pinning changes.
- `docs/support-matrix.md` for helper, map, and input-model support changes.

## Adding Backend Coverage

Prefer small fixtures that prove one behavior at a time:

- one supported non-identical `PASS` case for a modeled transformation;
- one supported `FAIL` case when the model can produce a counterexample;
- one conservative `UNKNOWN` case for unsupported metadata or semantics.

Keep fixtures host-stable and CI-friendly. If a test requires network access,
large upstream builds, or fragile external state, make it an opt-in gate instead
of adding it to the default `make test` path.
