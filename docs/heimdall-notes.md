# Heimdall Notes

The Heimdall paper is useful background for eBPF bytecode equivalence, but
`ebpf-tv` deliberately keeps a narrower scope.

## What We Reuse Conceptually

Heimdall checks translated eBPF programs at the bytecode level, rather than
trying to reconcile source-level C and Rust semantics. That matches this
project's direction:

- compile or otherwise produce old/new eBPF objects outside `ebpf-tv`;
- select the eBPF section to compare;
- model the shared input environment;
- ask an SMT solver whether any modeled input can distinguish old from new.

This avoids language-specific source semantics and gives the checker a stable
object-level contract.

## What We Do Not Reuse

Heimdall is an end-to-end migration pipeline. It includes translation, repair,
static policy checks, symbolic execution, counterexample feedback, and
evaluation harnesses. `ebpf-tv` is not that pipeline.

For this repository:

- safety is outside the pass rule;
- translation and optimizer search are outside the pass rule;
- counterexample-guided repair is outside the pass rule;
- the CLI reports `PASS`, `FAIL`, or `UNKNOWN` for the requested equivalence
  check and optional post-equivalence rules.

## Equivalence Boundary

The checker proves only:

```text
old and new are equivalent within the modeled eBPF semantics
```

That is weaker than whole-system correctness. It does not imply that either
program is safe to load, accepted on a target kernel, or correct with respect to
an application-level policy.

## Design Implications

The useful architectural lessons are:

- keep bytecode extraction and metadata construction explicit;
- use a shared old/new symbolic environment;
- make unsupported metadata visible as `UNKNOWN`;
- preserve concrete counterexamples as structured output when the backend can
  produce them;
- keep safety and policy checks composable instead of baking them into the
  equivalence result.

These notes should remain background context. The authoritative user contract is
`README.md` and `docs/backend-contract.md`.
