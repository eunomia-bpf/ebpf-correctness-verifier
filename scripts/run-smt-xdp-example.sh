#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SMT_EQUIV="${SMT_EQUIV:-$ROOT/build/smt_ebpf_equiv}"
CLANG="${CLANG:-clang}"
OBJCOPY="${OBJCOPY:-llvm-objcopy}"

if [ ! -x "$SMT_EQUIV" ]; then
  echo "missing $SMT_EQUIV; run make test-smt-smoke first" >&2
  exit 2
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

cat >"$tmp/base.c" <<'EOF'
#define SEC(NAME) __attribute__((section(NAME), used))
SEC("xdp") int prog(void *ctx) { return 1; }
char _license[] SEC("license") = "GPL";
EOF

"$CLANG" -target bpf -O2 -g0 -c "$tmp/base.c" -o "$tmp/base.o"

printf '\xB7\x00\x00\x00\x01\x00\x00\x00\x95\x00\x00\x00\x00\x00\x00\x00' \
  >"$tmp/old.ins"
printf '\xB7\x00\x00\x00\x00\x00\x00\x00\x07\x00\x00\x00\x01\x00\x00\x00\x95\x00\x00\x00\x00\x00\x00\x00' \
  >"$tmp/new.ins"

"$OBJCOPY" --update-section=xdp="$tmp/old.ins" "$tmp/base.o" "$tmp/old.o"
"$OBJCOPY" --update-section=xdp="$tmp/new.ins" "$tmp/base.o" "$tmp/new.o"

if [ -n "${EBPF_TV:-}" ]; then
  cli=("$EBPF_TV")
else
  cli=("$ROOT/build/ebpf-tv")
fi

"${cli[@]}" check "$tmp/old.o" "$tmp/new.o" \
  --section xdp \
  --equiv-backend smt \
  --smt-equiv "$SMT_EQUIV" \
  --objcopy-bin "$OBJCOPY" \
  --timeout 120 \
  >"$tmp/result.json"

grep -q '"result": "PASS"' "$tmp/result.json"
grep -q '"reason": "smt_equivalence_pass"' "$tmp/result.json"
grep -q '"reason": "generated_smt_environment"' "$tmp/result.json"

cat "$tmp/result.json"
