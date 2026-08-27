#!/usr/bin/env bash
# Driver for NeuralWatch: start/stop agent+dashboard, smoke-test the API,
# and screenshot the dashboard. Run from the neuralwatch repo root.
#
# Usage:
#   .claude/skills/run-neuralwatch/driver.sh start       # launch agent (8000) + dashboard (5173)
#   .claude/skills/run-neuralwatch/driver.sh smoke        # curl every dashboard API route
#   .claude/skills/run-neuralwatch/driver.sh screenshot   # headless-chromium screenshot -> /tmp/neuralwatch-dashboard.png
#   .claude/skills/run-neuralwatch/driver.sh deny-cycle   # prove the approve/deny flow, then revert the DB row it touched
#   .claude/skills/run-neuralwatch/driver.sh stop         # kill both by port
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."   # -> repo root (neuralwatch/)

AGENT_PORT=8000
DASH_PORT=5173
LOG_DIR=/tmp/neuralwatch-driver
mkdir -p "$LOG_DIR"

start() {
  ( cd agent && source venv/bin/activate && \
    nohup uvicorn main:app --host 0.0.0.0 --port "$AGENT_PORT" > "$LOG_DIR/agent.log" 2>&1 & )
  ( cd dashboard && nohup npm run dev > "$LOG_DIR/dashboard.log" 2>&1 & )
  echo "waiting for agent on :$AGENT_PORT ..."
  timeout 30 bash -c "until curl -sf http://localhost:$AGENT_PORT/api/health >/dev/null; do sleep 1; done"
  echo "waiting for dashboard on :$DASH_PORT ..."
  timeout 30 bash -c "until curl -sf http://localhost:$DASH_PORT/ >/dev/null; do sleep 1; done"
  echo "up. logs: $LOG_DIR/{agent,dashboard}.log"
}

stop() {
  lsof -ti:$AGENT_PORT -sTCP:LISTEN | xargs -r kill
  lsof -ti:$DASH_PORT -sTCP:LISTEN | xargs -r kill
  echo "stopped."
}

smoke() {
  for ep in /api/health /api/alerts /api/pending /api/stats /api/top-noisy /api/wazuh-agents /api/host-status-events; do
    code=$(curl -s -o /dev/null -w "%{http_code}" "http://localhost:$AGENT_PORT$ep")
    echo "$ep -> $code"
    [ "$code" = "200" ] || { echo "FAIL: $ep"; exit 1; }
  done
}

screenshot() {
  out="${1:-/tmp/neuralwatch-dashboard.png}"
  # The page itself loads in ~2s (verified via --enable-logging=stderr), but
  # this container's Chromium blocks its own exit on GCM registration
  # retries (DEPRECATED_ENDPOINT, exponential backoff) regardless of
  # --disable-background-networking/--disable-sync — those flags do NOT
  # suppress it in this build. Real observed latency is ~80-90s, not the
  # ~5s --virtual-time-budget implies. 100s timeout is the actual fix.
  timeout 100 chromium --headless=new --disable-gpu --no-sandbox --disable-dev-shm-usage \
    --window-size=1400,900 --screenshot="$out" \
    --virtual-time-budget=5000 "http://localhost:$DASH_PORT/" >/dev/null 2>&1
  echo "screenshot: $out"
}

# Denies the oldest pending event via the real API, confirms the pending
# count drops, then reverts human_decision directly in SQLite so the
# real approval queue is left untouched. Proves the approve/deny flow
# without permanently mutating production triage data.
#
# Safety: a real Wazuh alert sits in `pending`. If this dies between the
# deny POST and the SQLite revert (Ctrl-C, crash, network blip) that
# alert stays silently marked "denied" forever — a real security event
# gets suppressed with no trace. The trap below runs the revert on ANY
# exit path (success, error, signal), not just the happy path.
deny_cycle() {
  eid=$(curl -s "http://localhost:$AGENT_PORT/api/pending" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d[0]['id']) if d else exit(1)") \
    || { echo "no pending events to test against — skip deny-cycle"; return 0; }
  before=$(curl -s "http://localhost:$AGENT_PORT/api/pending" | python3 -c "import json,sys; print(len(json.load(sys.stdin)))")

  trap 'sqlite3 agent/neuralwatch.db "UPDATE events SET human_decision=NULL WHERE id='"$eid"';"' EXIT

  curl -sf -X POST "http://localhost:$AGENT_PORT/api/deny/$eid" >/dev/null
  after=$(curl -s "http://localhost:$AGENT_PORT/api/pending" | python3 -c "import json,sys; print(len(json.load(sys.stdin)))")
  echo "event $eid denied: pending $before -> $after"

  trap - EXIT
  sqlite3 agent/neuralwatch.db "UPDATE events SET human_decision=NULL WHERE id=$eid;"
  restored=$(curl -s "http://localhost:$AGENT_PORT/api/pending" | python3 -c "import json,sys; print(len(json.load(sys.stdin)))")
  echo "reverted: pending -> $restored"
  [ "$restored" = "$before" ] || { echo "REVERT FAILED — event $eid still denied, fix manually: sqlite3 agent/neuralwatch.db \"UPDATE events SET human_decision=NULL WHERE id=$eid;\""; exit 1; }
}

case "${1:-}" in
  start) start ;;
  stop) stop ;;
  smoke) smoke ;;
  screenshot) screenshot "${2:-}" ;;
  deny-cycle) deny_cycle ;;
  *) echo "usage: $0 {start|stop|smoke|screenshot [path]|deny-cycle}"; exit 1 ;;
esac
