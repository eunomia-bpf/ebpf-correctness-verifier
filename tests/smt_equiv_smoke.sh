#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: smt_equiv_smoke.sh SMT_EQUIV EBPF_TV" >&2
  exit 2
fi

SMT_EQUIV="$1"
EBPF_TV="$2"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

"$SMT_EQUIV" --version >"$tmp/version.json"
grep -q '"backend": "smt"' "$tmp/version.json"
grep -q '"wrapper": "smt_ebpf_equiv"' "$tmp/version.json"
grep -q '"origin_commit": "f50ee1f"' "$tmp/version.json"
grep -q '"mode": "in-process-system-library"' "$tmp/version.json"

printf '\xB7\x00\x00\x00\x00\x00\x00\x00\x95\x00\x00\x00\x00\x00\x00\x00' \
  >"$tmp/ret0.ins"
printf '\xB7\x00\x00\x00\x00\x00\x00\x00\x95\x00\x00\x00\x00\x00\x00\x00' \
  >"$tmp/ret0-copy.ins"
printf '\xB7\x00\x00\x00\x01\x00\x00\x00\x95\x00\x00\x00\x00\x00\x00\x00' \
  >"$tmp/ret1.ins"
touch "$tmp/empty.maps"
cat >"$tmp/constant.desc" <<'EOF'
{ pgm_input_type = 0, }
{ max_pkt_sz = 0, }
EOF

"$SMT_EQUIV" --old "$tmp/ret0.ins" --new "$tmp/ret0-copy.ins" \
  --map "$tmp/empty.maps" --desc "$tmp/constant.desc" >"$tmp/pass.json"
grep -q '"result": "PASS"' "$tmp/pass.json"

set +e
"$SMT_EQUIV" --old "$tmp/ret0.ins" --new "$tmp/ret1.ins" \
  --map "$tmp/empty.maps" --desc "$tmp/constant.desc" >"$tmp/fail.json"
rc=$?
set -e
[ "$rc" -eq 1 ]
grep -q '"result": "FAIL"' "$tmp/fail.json"

set +e
"$EBPF_TV" selftest --smt-equiv "$SMT_EQUIV" >"$tmp/selftest.json"
rc=$?
set -e
[ "$rc" -eq 1 ]
grep -q '"reason": "smt_inst_codegen_test_not_configured"' "$tmp/selftest.json"
grep -q '"reason": "smt_equiv_pass_fail_smoke"' "$tmp/selftest.json"
