#!/usr/bin/env bash
#
# e2e.sh: Playwright end-to-end tests for NeuralWatch, driven in a real browser.
#
# Default (isolated) mode boots a SEPARATE copy of the stack just for the run:
#   agent     :8110  temp SQLite DB seeded by e2e/seed.py, push mode (no Wazuh
#                    poller), Wazuh URLs pointed at a dead port, Discord blanked,
#                    autonomy off + dry run forced on
#   dashboard :5180  proxies /api to :8110
# Your real agent/neuralwatch.db, the :8000/:5173 stack, Wazuh and Discord are
# never touched. Everything is torn down on exit, Ctrl-C included.
#
#   scripts/e2e.sh                      full suite, headless
#   scripts/e2e.sh --headed             watch the browser drive the dashboard live
#   scripts/e2e.sh --ui                 Playwright UI mode (time-travel, watch, re-run)
#   scripts/e2e.sh --no-model           skip Ollama: alerts go to "triage failed" fast
#   scripts/e2e.sh --live               read-only checks against the running :8000/:5173
#   scripts/e2e.sh --live --loop 60     re-run the read-only checks every 60s (monitor)
#   scripts/e2e.sh -g "approval"        anything unrecognised goes to `playwright test`
#
# Report: e2e/playwright-report/index.html (open with: cd e2e && npx playwright show-report)

set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
E2E="$ROOT/e2e"

MODE=isolated; NO_MODEL=0; LOOP=0; PW_ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --live)     MODE=live ;;
    --no-model) NO_MODEL=1 ;;
    --loop)     LOOP="${2:?--loop needs seconds}"; shift ;;
    -h|--help)  sed -n '2,24p' "$0"; exit 0 ;;
    *)          PW_ARGS+=("$1") ;;
  esac
  shift
done

GN=$'\033[1;32m'; RD=$'\033[1;31m'; CY=$'\033[1;36m'; R=$'\033[0m'
info() { printf '%s•%s %s\n' "$CY" "$R" "$*"; }
ok()   { printf '%s✓%s %s\n' "$GN" "$R" "$*"; }
die()  { printf '%s✗%s %s\n' "$RD" "$R" "$*" >&2; exit 1; }

port_busy() { lsof -ti:"$1" -sTCP:LISTEN >/dev/null 2>&1; }
wait_http() {
  for ((i=0; i<${3:-40}; i++)); do curl -sf --max-time 2 "$1" >/dev/null 2>&1 && return 0; sleep 1; done
  return 1
}

# ── one-time deps ────────────────────────────────────────────────────────
[ -d "$E2E/node_modules/@playwright/test" ] || { info "installing Playwright…"; (cd "$E2E" && npm install) || die "npm install failed"; }
if ! ls "$HOME/.cache/ms-playwright" 2>/dev/null | grep -q chromium; then
  info "downloading Playwright Chromium…"
  (cd "$E2E" && npx playwright install chromium) || die "browser download failed"
fi

PIDS=(); TMP=""
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
  # Vite and uvicorn spawn children; sweep the test ports too.
  for port in "${AGENT_PORT:-}" "${DASH_PORT:-}"; do
    [ -n "$port" ] && lsof -ti:"$port" -sTCP:LISTEN 2>/dev/null | xargs -r kill 2>/dev/null
  done
  [ -n "$TMP" ] && [ -d "$TMP" ] && rm -rf "$TMP"
}

start_isolated() {
  AGENT_PORT="${E2E_AGENT_PORT:-8110}"; DASH_PORT="${E2E_DASH_PORT:-5180}"
  port_busy "$AGENT_PORT" && die "port $AGENT_PORT busy (set E2E_AGENT_PORT)"
  port_busy "$DASH_PORT"  && die "port $DASH_PORT busy (set E2E_DASH_PORT)"
  [ -x "$ROOT/agent/venv/bin/uvicorn" ] || die "agent venv missing (see README)"
  [ -d "$ROOT/dashboard/node_modules" ] || die "dashboard deps missing: cd dashboard && npm install"

  TMP="$(mktemp -d -t neuralwatch-e2e-XXXXXX)"
  RUN_ID="$(date +%H%M%S)-$$"

  # Env vars beat agent/.env in pydantic-settings, so these override the real
  # credentials there without editing the file.
  export DB_PATH="$TMP/e2e.db"
  export NEURALWATCH_FETCH_MODE=push
  export WEBHOOK_TOKEN="e2e-$RANDOM$RANDOM"
  export WAZUH_INDEXER_URL="https://127.0.0.1:9" WAZUH_API_URL="https://127.0.0.1:9"
  export WAZUH_USER="" WAZUH_PASS="" WAZUH_API_USER="" WAZUH_API_PASS=""
  export DISCORD_BOT_TOKEN="" DISCORD_CHANNEL_ID="" DISCORD_WEBHOOK_URL="" DISCORD_ALERT_WEBHOOK_URL=""
  export NEURALWATCH_MODE=manual AUTONOMOUS_ACTIONS=false AUTONOMOUS_DRY_RUN=true
  export ENABLE_SECOND_PASS=false
  export DASHBOARD_ORIGINS="http://localhost:$DASH_PORT,http://127.0.0.1:$DASH_PORT"
  [ "$NO_MODEL" = 1 ] && export OLLAMA_URL="http://127.0.0.1:9"

  info "seeding throwaway DB at $DB_PATH"
  NW_SEED="$(cd "$ROOT/agent" && venv/bin/python "$E2E/seed.py" "$RUN_ID")" || die "seed failed"
  export NW_SEED NW_RUN_ID="$RUN_ID"

  info "starting isolated agent on :$AGENT_PORT"
  (cd "$ROOT/agent" && exec venv/bin/uvicorn main:app --host 127.0.0.1 --port "$AGENT_PORT" >"$TMP/agent.log" 2>&1) &
  PIDS+=($!)
  info "starting isolated dashboard on :$DASH_PORT"
  (cd "$ROOT/dashboard" && NW_API_TARGET="http://127.0.0.1:$AGENT_PORT" \
     exec npx vite --port "$DASH_PORT" --strictPort >"$TMP/dashboard.log" 2>&1) &
  PIDS+=($!)

  wait_http "http://127.0.0.1:$AGENT_PORT/api/health" 40 || { tail -n 20 "$TMP/agent.log"; die "agent did not start"; }
  wait_http "http://localhost:$DASH_PORT/" 40 || { tail -n 20 "$TMP/dashboard.log"; die "dashboard did not start"; }
  ok "isolated stack up (logs in $TMP until exit)"

  export NW_MODE=isolated NW_API_URL="http://127.0.0.1:$AGENT_PORT" NW_BASE_URL="http://localhost:$DASH_PORT"
  if [ "$NO_MODEL" = 1 ]; then
    info "model disabled: realtime test expects 'triage failed'"
  elif curl -sf --max-time 3 "${OLLAMA_URL:-http://localhost:11434}/api/tags" >/dev/null; then
    info "Ollama reachable: realtime test waits for a real verdict (can take minutes on CPU)"
  else
    info "Ollama not reachable: realtime test will see 'triage failed'"
  fi
}

run_once() {
  (cd "$E2E" && npx playwright test "${PW_ARGS[@]}")
}

if [ "$MODE" = live ]; then
  export NW_MODE=live
  export NW_API_URL="${NW_API_URL:-http://localhost:${AGENT_PORT:-8000}}"
  export NW_BASE_URL="${NW_BASE_URL:-http://localhost:${DASH_PORT:-5173}}"
  wait_http "$NW_API_URL/api/health" 3 || die "no agent at $NW_API_URL (./run.sh start)"
  wait_http "$NW_BASE_URL/" 3 || die "no dashboard at $NW_BASE_URL (./run.sh start)"
  info "live mode: read-only (@readonly) checks against $NW_BASE_URL"
  if [ "$LOOP" -gt 0 ]; then
    n=0
    while true; do
      n=$((n+1)); printf '\n%s── run %d · %s ──%s\n' "$CY" "$n" "$(date +%T)" "$R"
      run_once && ok "run $n passed" || printf '%s✗ run %d FAILED%s\n' "$RD" "$n" "$R"
      sleep "$LOOP"
    done
  fi
  run_once; exit $?
fi

[ "$LOOP" -gt 0 ] && die "--loop is for --live; isolated runs rebuild the stack each time"
trap cleanup EXIT
trap 'exit 130' INT TERM
start_isolated
run_once; rc=$?
[ $rc -eq 0 ] && ok "all e2e tests passed" || printf '%s✗ e2e failed (rc=%d), agent log tail:%s\n' "$RD" "$rc" "$R"
[ $rc -ne 0 ] && tail -n 25 "$TMP/agent.log"
exit $rc
