# MVP Architecture

`ebpf-tv` is an equivalence checker for transformed eBPF object files. The MVP
keeps one narrow responsibility:

```text
old object + new object
        |
        v
extract selected eBPF section
        |
        v
build shared modeled environment
        |
        v
check equivalence
        |
        v
PASS / FAIL / UNKNOWN
```

Safety verification is intentionally outside the project. Callers should run
their load-time verifier and deployment policy checks before or after invoking
`ebpf-tv`.

## Public Surface

The CLI has three supported surfaces:

- `check`: compare two object files.
- `doctor`: inspect local SMT, Z3, and objcopy wiring.
- `capabilities`: print the supported semantic slice and known gaps.

The maintained equivalence modes are:

- `identity`: byte-identical objects pass; non-identical objects are unknown.
- `smt`: extract the selected eBPF section and check modeled semantic
  equivalence with the SMT/Z3 backend.

`--rule-command` can attach project-specific post-equivalence checks. These
commands are not equivalence backends; they run only after equivalence passes.

## Result Contract

Every stage returns one of:

```text
PASS
FAIL
UNKNOWN
```

Result precedence is:

```text
FAIL > UNKNOWN > PASS
```

The pass rule is:

```text
equivalence(old, new) PASS
AND all configured rule commands PASS
```

Unsupported metadata, missing tools, timeouts, and unmodeled semantics must
return `UNKNOWN`, not `PASS`.

## SMT Flow

The SMT path performs:

1. input object existence checks;
2. optional section program-type compatibility checks;
3. legacy map metadata extraction or supported libbpf-style BTF map extraction;
4. generated or explicit shared `.maps` and `.desc` metadata;
5. ELF section extraction through `llvm-objcopy` or `objcopy`;
6. raw instruction equivalence through `smt_ebpf_equiv`.

The backend currently models the maintained subset documented in
`ebpf-tv capabilities`. Known gaps are part of the contract and should remain
visible to users.

## Non-Goals

The MVP does not:

- prove load-time safety;
- run kernel loading or `BPF_PROG_RUN`;
- orchestrate an optimizer or migration agent;
- synthesize programs;
- compare source-level C or Rust semantics;
- model all CO-RE/BTF metadata;
- guarantee equivalence for helpers and side effects outside the documented
  backend slice.

## Maintenance Direction

Prefer shrinking interfaces over adding backend choices. New functionality should
either extend the modeled SMT slice with tests or attach as an explicit
`--rule-command` for project-local policy. Public docs, examples, and tests
should describe `ebpf-tv` as an equivalence checker, not as a safety verifier or
optimizer frontend.
