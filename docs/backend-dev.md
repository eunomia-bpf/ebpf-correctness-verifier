# Backend Developer Notes

This document is for maintainers of the built-in SMT backend. User-facing docs
should describe the backend as `smt`, `builtin`, or `experimental-smt`.

## Provenance

The backend started as a selective extraction from an origin research prototype:

```text
origin project: eBPF SMT verifier prototype
origin commit: f50ee1f
license: MIT
```

The extracted files are maintained as first-party project code under
`lib/ebpf_smt`, with the original MIT license notice retained in
`lib/ebpf_smt/LICENSE.origin`.

## Extracted Scope

The first-party backend keeps only the pieces needed for eBPF bytecode
equivalence:

- eBPF instruction definitions and canonicalization;
- symbolic instruction and memory variables;
- CFG, SMT program generation, validator, and Z3 glue;
- selected instruction-codegen smoke tests;
- a project-owned raw `.ins` / `.maps` / `.desc` loader.

The old benchmark loader carried many optimizer examples and `bm_opti*` program
variants. Those were not migrated. The new loader in
`lib/ebpf_smt/src/raw_program_loader.cc` only reads raw bytecode and metadata and
initializes the symbolic verifier state.

## Deleted Scope

Do not reintroduce these parts into the default tree:

- search, proposal, MCMC, or optimization drivers;
- toy ISA support;
- measurement scripts and benchmark runners;
- full upstream artifact wrappers;
- a vendored or submodule copy of the origin repository.

If a future experiment needs any of those pieces, keep it outside the default
source tree or behind an explicit artifact profile.

## Build Targets

The maintained CMake targets are:

```text
ebpf_smt_inst_codegen_test
smt_ebpf_equiv
```

The CLI invokes `smt_ebpf_equiv` through `--smt-equiv`. The raw wrapper exits
with:

```text
0 -> PASS
1 -> FAIL
2 -> UNKNOWN
```

`--equiv-backend smt`, `--equiv-backend builtin`, and
`--equiv-backend experimental-smt` select the same backend.

## Maintenance Rules

- Keep public docs, CLI help, tests, and examples on SMT naming.
- Keep implementation provenance generic outside the README acknowledgement and
  required license notices.
- Prefer shrinking the extracted C++ code when verifier behavior and tests remain
  unchanged.
- Return `UNKNOWN`, not `PASS`, for unsupported helpers, metadata, or object
  layouts.
