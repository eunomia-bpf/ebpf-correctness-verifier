# Dependency Policy

Last checked: 2026-07-01.

This project should stay a thin equivalence checker over maintained local code
and small backend adapters. Default dependencies must be reproducible from a
fresh checkout without hiding source-level ownership.

## Current Policy

| Dependency | Policy | Default path | Reason |
| --- | --- | --- | --- |
| eBPF SMT backend | First-party source | `lib/ebpf_smt`, `build/smt_ebpf_equiv` | The project owns the wrapper, build, metadata handling, tests, and supported semantic slice. |
| eBPF TV CLI | First-party C++ source | `tools/ebpf_tv.cc`, `build/ebpf-tv` | The public command-line contract is maintained in this repository and built directly by CMake. |
| Z3 | System package plus pinned upstream-release smoke | `libz3-dev`, found by CMake; `make test-smt-z3-release` | Z3 is a solver library, not project-owned source. System packages keep the default checkout small; the release smoke checks compatibility with the pinned upstream binary. |

## Rules

Do not add default vendored copies or submodules for safety verifiers,
optimizers, or research artifacts. Extract only the source this repository
actively maintains, preserve license notices, and keep implementation provenance
in [Backend developer notes](backend-dev.md).

Do not vendor Z3. If exact solver reproducibility is needed, prefer a container,
Nix/devcontainer profile, or CI image pin over solver source in this repository.

The maintained local checks are:

```bash
make test-cli               # C++ CLI smoke and result-model checks
make test-smt-smoke          # distribution libz3-dev
make test-smt-z3-release    # pinned upstream Z3 release zip
make test-corpus            # compiled C eBPF corpus
```

Local tool wiring can be inspected without running a proof:

```bash
build/ebpf-tv doctor --smt-equiv build/smt_ebpf_equiv
```

Missing optional tools return `UNKNOWN`, not `PASS`.

## Artifact Reproduction

The upstream Z3 smoke downloads the official `z3-4.16.0` Linux binary release,
verifies its sha256, builds the SMT backend against that release's headers and
library, runs CTest, and checks `smt_ebpf_equiv --version`.
