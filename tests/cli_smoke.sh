#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "usage: cli_smoke.sh EBPF_TV" >&2
  exit 2
fi

EBPF_TV="$1"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

"$EBPF_TV" capabilities >"$tmp/capabilities.json"
grep -q '"version": "0.1.0"' "$tmp/capabilities.json"
grep -q '"smt"' "$tmp/capabilities.json"

"$EBPF_TV" capabilities --output text >"$tmp/capabilities.txt"
grep -q 'ebpf-tv 0.1.0' "$tmp/capabilities.txt"
grep -q 'SMT=first_party' "$tmp/capabilities.txt"

printf same >"$tmp/same.o"
"$EBPF_TV" check "$tmp/same.o" "$tmp/same.o" --section xdp >"$tmp/pass.json"
grep -q '"result": "PASS"' "$tmp/pass.json"
grep -q '"reason": "byte_identical"' "$tmp/pass.json"

printf old >"$tmp/old.o"
printf new >"$tmp/new.o"
set +e
"$EBPF_TV" check "$tmp/old.o" "$tmp/new.o" --section xdp >"$tmp/unknown.json"
rc=$?
set -e
[ "$rc" -eq 1 ]
grep -q '"result": "UNKNOWN"' "$tmp/unknown.json"
grep -q 'non_identical_requires_equivalence_backend' "$tmp/unknown.json"

set +e
"$EBPF_TV" check "$tmp/old.o" "$tmp/new.o" --old-section xdp \
  >"$tmp/missing-section.out" 2>"$tmp/missing-section.err"
rc=$?
set -e
[ "$rc" -eq 2 ]
grep -q -- '--section is required unless both --old-section and --new-section are provided' \
  "$tmp/missing-section.err"

cat >"$tmp/rule-pass" <<'SH'
#!/usr/bin/env sh
exit 0
SH
cat >"$tmp/rule-fail" <<'SH'
#!/usr/bin/env sh
exit 1
SH
cat >"$tmp/rule-unknown" <<'SH'
#!/usr/bin/env sh
exit 2
SH
chmod +x "$tmp/rule-pass" "$tmp/rule-fail" "$tmp/rule-unknown"

"$EBPF_TV" check "$tmp/same.o" "$tmp/same.o" --section xdp \
  --rule-command "$tmp/rule-pass" >"$tmp/rule-pass.json"
grep -q '"reason": "rule_pass"' "$tmp/rule-pass.json"

set +e
"$EBPF_TV" check "$tmp/same.o" "$tmp/same.o" --section xdp \
  --rule-command "$tmp/rule-fail" >"$tmp/rule-fail.json"
rc=$?
set -e
[ "$rc" -eq 1 ]
grep -q '"result": "FAIL"' "$tmp/rule-fail.json"
grep -q '"reason": "rule_fail"' "$tmp/rule-fail.json"

set +e
"$EBPF_TV" check "$tmp/same.o" "$tmp/same.o" --section xdp \
  --rule-command "$tmp/rule-unknown" >"$tmp/rule-unknown.json"
rc=$?
set -e
[ "$rc" -eq 1 ]
grep -q '"result": "UNKNOWN"' "$tmp/rule-unknown.json"
grep -q '"reason": "rule_unknown"' "$tmp/rule-unknown.json"

set +e
"$EBPF_TV" doctor --objcopy-bin "$tmp/missing" --smt-equiv "$tmp/missing" \
  >"$tmp/doctor.json"
rc=$?
set -e
[ "$rc" -eq 1 ]
grep -q '"reason": "objcopy_not_found"' "$tmp/doctor.json"
grep -q '"reason": "smt_equiv_not_found"' "$tmp/doctor.json"

"$EBPF_TV" check --help >"$tmp/help.txt"
for forbidden in prevail external equiv-command --k2 K2 superopt; do
  if grep -q -- "$forbidden" "$tmp/help.txt"; then
    echo "help output contains removed surface: $forbidden" >&2
    exit 1
  fi
done
