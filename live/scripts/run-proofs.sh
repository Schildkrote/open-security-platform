#!/usr/bin/env bash
# Run every proof under live/proofs/ in order. Exits non-zero if any proof
# fails and prints a final tally. Each proof prints PASS on success; an
# explicit opt-in proof may print SKIP and exit 0 (recorded as skipped, never
# passed). The Ollama proof is skipped unless OSP_LIVE_OLLAMA=1 is set.
#
# Written for bash >= 3.2 (macOS default): avoids `"${arr[@]}"` on possibly
# empty arrays under `set -u`, which errors before bash 4.4.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROOFS_DIR="$SCRIPT_DIR/../proofs"

failed=""
failed_count=0
passed=""
passed_count=0
skipped=""
skipped_count=0

for script in "$PROOFS_DIR"/*.sh; do
  name="$(basename "$script" .sh)"
  echo
  echo "############ PROOF: $name ############"
  out="$(bash "$script")"
  rc=$?
  if [[ -n "$out" ]]; then
    printf '%s\n' "$out"
  fi
  # Classify a successful proof by its FINAL PASS:/SKIP: status line, not the
  # mere presence of any SKIP line. A proof may print SKIP early and then PASS.
  last_status="$(printf '%s\n' "$out" | grep -E '^(PASS|SKIP):' | tail -n 1 || true)"
  if (( rc == 0 )) && [[ "$last_status" == SKIP:* ]]; then
    skipped="$skipped $name"
    skipped_count=$((skipped_count + 1))
    echo "SKIP: $name"
  elif (( rc == 0 )); then
    passed="$passed $name"
    passed_count=$((passed_count + 1))
  else
    failed="$failed $name"
    failed_count=$((failed_count + 1))
    echo "FAIL: $name" >&2
  fi
done

echo
echo "===== proof tally ====="
for p in $passed; do echo "  PASS $p"; done
for s in $skipped; do echo "  SKIP $s"; done
for f in $failed; do echo "  FAIL $f"; done

if (( failed_count > 0 )); then
  echo "PROOFS FAILED: $failed_count failed, $passed_count passed, $skipped_count skipped" >&2
  exit 1
fi
if (( skipped_count > 0 )); then
  echo "PROOFS COMPLETED: $passed_count passed, $skipped_count skipped"
else
  echo "ALL PROOFS PASSED ($passed_count)"
fi
