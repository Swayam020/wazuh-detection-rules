#!/usr/bin/env bash
# Replay the regression cases against the historical rule versions in history/, then against today's rules/.
# Each old version is expected to FAIL its regression case; the script exits non-zero only if the current rules fail.
# usage: tests/history.sh
set -uo pipefail
cd "$(dirname "$0")/.."
run() {  # $1 = label, $2 = rules file ("" = current rules/), $3.. = case names
  local label=$1 file=$2; shift 2
  local dir=rules cases=""
  if [[ -n "$file" ]]; then dir=$(mktemp -d); cp "$file" "$dir/old-$(basename "$file")"; fi
  for c in "$@"; do cases+="tests/cases/$c.json "; done
  echo "##### $label"
  RULES_DIR=$dir CASES=$cases tests/run.sh | grep -E '^(PASS|FAIL)'
  local rc=${PIPESTATUS[0]}
  if [[ -n "$file" ]]; then rm -rf "$dir"; fi
  return "$rc"
}
SHADOW=(4688-shadowing-explorer-encoded-powershell 4688-real-msiexec-embedding)
run "4688 rules until 2 Jul 2026"  history/2026-07-02-windows-4688.xml "${SHADOW[@]}" || true
run "4688 rules as of 6 Jul 2026"  history/2026-07-06-windows-4688.xml "${SHADOW[@]}" || true
run "registry rules as of 13 Jul 2026" history/2026-07-13-windows-registry.xml fim-run-key-mtime-only fim-run-key-value-added || true
run "current rules/" "" "${SHADOW[@]}" fim-run-key-mtime-only fim-run-key-value-added
