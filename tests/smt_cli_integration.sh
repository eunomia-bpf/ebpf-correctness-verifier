#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: smt_cli_integration.sh SMT_EQUIV EBPF_TV REPO_ROOT" >&2
  exit 2
fi

SMT_EQUIV="$1"
EBPF_TV="$2"
REPO_ROOT="$3"
CLANG="${CLANG:-clang}"
OBJCOPY="${OBJCOPY:-llvm-objcopy}"

if ! command -v "$CLANG" >/dev/null 2>&1 || ! command -v "$OBJCOPY" >/dev/null 2>&1; then
  echo "SKIP: clang or llvm-objcopy is unavailable"
  exit 0
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

cat >"$tmp/base.c" <<'EOF'
#define SEC(NAME) __attribute__((section(NAME), used))
SEC("xdp") int prog(void *ctx) { return 1; }
char _license[] SEC("license") = "GPL";
EOF

if ! "$CLANG" -target bpf -O2 -g0 -c "$tmp/base.c" -o "$tmp/base.o" \
  >"$tmp/clang.out" 2>"$tmp/clang.err"; then
  echo "SKIP: clang cannot compile -target bpf on this host"
  cat "$tmp/clang.err"
  exit 0
fi

printf '\xB7\x00\x00\x00\x01\x00\x00\x00\x95\x00\x00\x00\x00\x00\x00\x00' \
  >"$tmp/old.ins"
printf '\xB7\x00\x00\x00\x00\x00\x00\x00\x07\x00\x00\x00\x01\x00\x00\x00\x95\x00\x00\x00\x00\x00\x00\x00' \
  >"$tmp/new.ins"

"$OBJCOPY" --update-section=xdp="$tmp/old.ins" "$tmp/base.o" "$tmp/old.o"
"$OBJCOPY" --update-section=xdp="$tmp/new.ins" "$tmp/base.o" "$tmp/new.o"

"$EBPF_TV" check "$tmp/old.o" "$tmp/new.o" \
  --section xdp \
  --equiv-backend smt \
  --smt-equiv "$SMT_EQUIV" \
  --objcopy-bin "$OBJCOPY" \
  --timeout 120 \
  >"$tmp/rewrite.json"
grep -q '"result": "PASS"' "$tmp/rewrite.json"
grep -q '"reason": "smt_equivalence_pass"' "$tmp/rewrite.json"
grep -q '"reason": "generated_smt_environment"' "$tmp/rewrite.json"

printf '\x01\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x20\x00\x00\x00\x00\x00\x00\x00' \
  >"$tmp/legacy-map.bin"
"$OBJCOPY" --add-section=maps="$tmp/legacy-map.bin" "$tmp/old.o" "$tmp/old-map.o"
"$OBJCOPY" --add-section=maps="$tmp/legacy-map.bin" "$tmp/new.o" "$tmp/new-map.o"
"$EBPF_TV" check "$tmp/old-map.o" "$tmp/new-map.o" \
  --section xdp \
  --equiv-backend smt \
  --smt-equiv "$SMT_EQUIV" \
  --objcopy-bin "$OBJCOPY" \
  --timeout 120 \
  >"$tmp/legacy-map.json"
grep -q '"reason": "legacy_maps_extracted"' "$tmp/legacy-map.json"
grep -q '"result": "PASS"' "$tmp/legacy-map.json"

cat >"$tmp/old.desc" <<'EOF'
{ pgm_input_type = 1, }
{ max_pkt_sz = 64, }
EOF
cat >"$tmp/new.desc" <<'EOF'
{ pgm_input_type = 0, }
{ max_pkt_sz = 0, }
EOF
set +e
"$EBPF_TV" check "$tmp/old.o" "$tmp/new.o" \
  --section xdp \
  --equiv-backend smt \
  --smt-equiv "$SMT_EQUIV" \
  --smt-old-desc "$tmp/old.desc" \
  --smt-new-desc "$tmp/new.desc" \
  >"$tmp/desc-mismatch.json"
rc=$?
set -e
[ "$rc" -eq 1 ]
grep -q '"result": "FAIL"' "$tmp/desc-mismatch.json"
grep -q '"reason": "program_description_mismatch"' "$tmp/desc-mismatch.json"

set +e
"$EBPF_TV" check "$tmp/old.o" "$tmp/new.o" \
  --old-section xdp \
  --new-section tracepoint/syscalls/sys_enter_openat \
  --equiv-backend smt \
  --smt-equiv "$SMT_EQUIV" \
  >"$tmp/section-mismatch.json"
rc=$?
set -e
[ "$rc" -eq 1 ]
grep -q '"result": "FAIL"' "$tmp/section-mismatch.json"
grep -q '"reason": "program_type_mismatch"' "$tmp/section-mismatch.json"

"$EBPF_TV" doctor \
  --objcopy-bin "$OBJCOPY" \
  --smt-equiv "$SMT_EQUIV" \
  >"$tmp/doctor.json"
grep -q '"result": "PASS"' "$tmp/doctor.json"
grep -q '"reason": "smt_equiv_version"' "$tmp/doctor.json"

SMT_EQUIV="$SMT_EQUIV" EBPF_TV="$EBPF_TV" \
  "$REPO_ROOT/scripts/run-smt-xdp-example.sh" >/dev/null
