#!/usr/bin/env bash
# Self-test for run-proofs.sh: copies the runner into a temporary
# scripts/proofs layout and proves PASS/SKIP/FAIL classification without
# Docker, network, or touching live/proofs.
#
# Written for bash >= 3.2 (macOS default): avoids arrays and other bash 4+
# features.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/run-proofs-test.XXXXXX")"
trap 'rm -rf "${WORK:?}"' EXIT

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

mkdir -p "$WORK/scripts" "$WORK/proofs"
cp "$SCRIPT_DIR/run-proofs.sh" "$WORK/scripts/run-proofs.sh"

# Early SKIP then final PASS, exit 0: must count as passed.
cat > "$WORK/proofs/skip-then-pass.sh" <<'EOF'
#!/usr/bin/env bash
printf 'SKIP: warming up (not final)\n'
printf 'PASS: fixture skip-then-pass\n'
exit 0
EOF

# Early PASS then final SKIP, exit 0: must count as skipped.
cat > "$WORK/proofs/pass-then-skip.sh" <<'EOF'
#!/usr/bin/env bash
printf 'PASS: intermediate (not final)\n'
printf 'SKIP: fixture pass-then-skip\n'
exit 0
EOF

# Final PASS output but nonzero exit: must always count as failed.
cat > "$WORK/proofs/fail-after-pass.sh" <<'EOF'
#!/usr/bin/env bash
printf 'PASS: fixture fail-after-pass looks fine\n'
exit 7
EOF

bash "$WORK/scripts/run-proofs.sh" >"$WORK/stdout" 2>"$WORK/stderr"
rc=$?
(( rc == 1 )) || fail "expected runner exit 1 with a failing proof, got $rc"

grep -qx '  PASS skip-then-pass' "$WORK/stdout" || fail "skip-then-pass was not tallied PASS"
! grep -qx '  SKIP skip-then-pass' "$WORK/stdout" || fail "skip-then-pass was tallied SKIP"
grep -qx '  SKIP pass-then-skip' "$WORK/stdout" || fail "pass-then-skip was not tallied SKIP"
! grep -qx '  PASS pass-then-skip' "$WORK/stdout" || fail "pass-then-skip was tallied PASS"
grep -qx '  FAIL fail-after-pass' "$WORK/stdout" || fail "fail-after-pass was not tallied FAIL"
! grep -qx '  PASS fail-after-pass' "$WORK/stdout" || fail "fail-after-pass was tallied PASS"
grep -qx 'PROOFS FAILED: 1 failed, 1 passed, 1 skipped' "$WORK/stderr" || fail "unexpected failure summary"
grep -qx 'SKIP: warming up (not final)' "$WORK/stdout" || fail "proof output was not preserved"
grep -qx 'FAIL: fail-after-pass' "$WORK/stderr" || fail "missing FAIL line for fail-after-pass"

# Without the failing proof the runner must exit 0 and summarize PASS/SKIP.
rm -f "$WORK/proofs/fail-after-pass.sh"
bash "$WORK/scripts/run-proofs.sh" >"$WORK/stdout-ok" 2>"$WORK/stderr-ok"
rc=$?
(( rc == 0 )) || fail "expected runner exit 0 without failures, got $rc"
grep -qx '  PASS skip-then-pass' "$WORK/stdout-ok" || fail "skip-then-pass was not tallied PASS in clean run"
grep -qx '  SKIP pass-then-skip' "$WORK/stdout-ok" || fail "pass-then-skip was not tallied SKIP in clean run"
grep -qx 'PROOFS COMPLETED: 1 passed, 1 skipped' "$WORK/stdout-ok" || fail "unexpected success summary"

printf 'run-proofs self-test: PASS\n'
