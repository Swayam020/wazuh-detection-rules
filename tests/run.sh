#!/usr/bin/env bash
# Load rules/*.xml into a throwaway Wazuh manager container, check syntax, replay every test case.
# usage: tests/run.sh            (uses docker if its daemon answers, else podman)
#   RULES_DIR=dir   load rules from dir instead of rules/ (used by tests/history.sh)
#   CASES="a.json b.json"   run only these cases
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE="${WAZUH_IMAGE:-docker.io/wazuh/wazuh-manager:4.14.4}"
if docker info >/dev/null 2>&1; then E=docker; else E=podman; fi
C="wz-rules-test-$$"
OSSEC=/var/ossec
cleanup() { $E rm -f "$C" >/dev/null 2>&1 || true; rm -rf "$work"; }
work=$(mktemp -d); trap cleanup EXIT

# 1. throwaway copy of rules/ with bridge ids appended to if_sid lists that name a bridged parent
mkdir -p "$work/rules"
cp tests/bridge.xml "$work/rules/1000-test-bridge.xml"
cp tests/precedence.xml "$work/rules/1001-test-precedence.xml"
shopt -s nullglob
for f in "${RULES_DIR:-rules}"/*.xml; do cp "$f" "$work/rules/"; done
while IFS=$'\t' read -r parent bridge; do
  [[ -z "$parent" || "$parent" == \#* ]] && continue
  for f in "$work"/rules/[a-z]*.xml; do
    sed -Ei "s#<if_sid>([^<]*\b${parent}\b[^<]*)</if_sid>#<if_sid>\1, ${bridge}</if_sid>#" "$f"
  done
done < tests/bridges.tsv

# 2. boot the manager and load the rules
$E run -d --name "$C" "$IMAGE" >/dev/null
for _ in $(seq 1 60); do $E exec "$C" test -S $OSSEC/queue/sockets/logtest 2>/dev/null && break; sleep 2; done
$E exec "$C" rm -f $OSSEC/etc/rules/local_rules.xml
for f in "$work"/rules/*.xml; do $E cp "$f" "$C:$OSSEC/etc/rules/"; done
$E exec "$C" chown -R wazuh:wazuh $OSSEC/etc/rules
$E cp tests/logtest.py "$C:/tmp/logtest.py"
echo "== wazuh-analysisd -t"
$E exec "$C" $OSSEC/bin/wazuh-analysisd -t || { echo "FAIL: rule syntax"; exit 1; }
$E exec "$C" $OSSEC/bin/wazuh-control restart >/dev/null 2>&1
for _ in $(seq 1 60); do $E exec "$C" test -S $OSSEC/queue/sockets/logtest 2>/dev/null && break; sleep 2; done

# 3. replay every case: tests/cases/*.json = {event, log_format, location, expect_rule, expect_level, note}
pass=0; fail=0
for c in ${CASES:-tests/cases/*.json}; do
  ev=$(jq -r .event "$c"); fmt=$(jq -r '.log_format // "syslog"' "$c"); loc=$(jq -r '.location // "stdin"' "$c")
  want_id=$(jq -r .expect_rule "$c"); want_lvl=$(jq -r .expect_level "$c")
  $E cp "tests/$ev" "$C:/tmp/event"
  got=$($E exec "$C" $OSSEC/framework/python/bin/python3 /tmp/logtest.py "$fmt" "$loc" /tmp/event)
  got_id=$(jq -r .id <<<"$got"); got_lvl=$(jq -r .level <<<"$got")
  if [[ "$got_id" == "$want_id" && "$got_lvl" == "$want_lvl" ]]; then
    pass=$((pass+1)); echo "PASS $(basename "$c" .json): rule $got_id level $got_lvl"
  else
    fail=$((fail+1)); echo "FAIL $(basename "$c" .json): want $want_id/L$want_lvl, got $got_id/L$got_lvl ($(jq -r .description <<<"$got"))"
  fi
done
echo "== $pass passed, $fail failed"
[[ $fail -eq 0 ]]
