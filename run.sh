#!/usr/bin/env bash
#
# run.sh — one command to bring NeuralWatch up or down.
#
# Starts, in order: Ollama (the model server), the FastAPI agent (which also
# creates the SQLite DB on first run), and the Vite dashboard. The SQLite
# database needs no separate server — the agent initialises it automatically.
#
#   ./run.sh start      # bring everything up, wait until each answers
#   ./run.sh stop       # stop the agent + dashboard (leaves Ollama running)
#   ./run.sh stop --all  # also stop Ollama
#   ./run.sh restart    # stop then start
#   ./run.sh status     # what is up, on which port
#   ./run.sh logs [agent|dashboard|ollama]   # tail a log
#
# Override ports/model via the environment or agent/.env:
#   AGENT_PORT (8000)  DASH_PORT (5173)  OLLAMA_MODEL (neuralwatch-triage)

set -uo pipefail
cd "$(dirname "$0")" || exit 1

AGENT_PORT="${AGENT_PORT:-8000}"
DASH_PORT="${DASH_PORT:-5173}"
OLLAMA_URL="${OLLAMA_URL:-http://localhost:11434}"
OLLAMA_MODEL="${OLLAMA_MODEL:-$(grep -E '^OLLAMA_MODEL=' agent/.env 2>/dev/null | cut -d= -f2 | tr -d ' ' || true)}"
OLLAMA_MODEL="${OLLAMA_MODEL:-neuralwatch-triage}"
LOG_DIR="${LOG_DIR:-/tmp/neuralwatch-run}"
mkdir -p "$LOG_DIR"

GN=$'\033[1;32m'; YL=$'\033[1;33m'; RD=$'\033[1;31m'; CY=$'\033[1;36m'; DIM=$'\033[2m'; R=$'\033[0m'
ok()   { printf '%s✓%s %s\n' "$GN" "$R" "$*"; }
warn() { printf '%s!%s %s\n' "$YL" "$R" "$*"; }
err()  { printf '%s✗%s %s\n' "$RD" "$R" "$*"; }
info() { printf '%s•%s %s\n' "$CY" "$R" "$*"; }

port_pids() { lsof -ti:"$1" -sTCP:LISTEN 2>/dev/null; }
wait_http() { # wait_http URL seconds label
  local url=$1 secs=$2 label=$3
  for ((i=0; i<secs; i++)); do curl -sf --max-time 3 "$url" >/dev/null 2>&1 && return 0; sleep 1; done
  err "$label did not answer at $url within ${secs}s (see $LOG_DIR)"; return 1
}

start_ollama() {
  if curl -sf --max-time 3 "$OLLAMA_URL/api/tags" >/dev/null 2>&1; then
    ok "Ollama already serving at $OLLAMA_URL"
  else
    if ! command -v ollama >/dev/null 2>&1; then err "ollama not installed — see scripts/setup_model.sh"; return 1; fi
    info "starting Ollama…"
    nohup ollama serve >"$LOG_DIR/ollama.log" 2>&1 &
    wait_http "$OLLAMA_URL/api/tags" 30 "Ollama" || return 1
    ok "Ollama up"
  fi
  # Confirm the triage model is present; warm it so the first real alert
  # isn't the one that pays the cold-load cost.
  if ollama list 2>/dev/null | grep -q "^${OLLAMA_MODEL}"; then
    ok "model '$OLLAMA_MODEL' present"
    info "warming the model…"
    curl -sf --max-time 120 "$OLLAMA_URL/api/generate" \
      -d "{\"model\":\"$OLLAMA_MODEL\",\"prompt\":\"ok\",\"stream\":false}" >/dev/null 2>&1 \
      && ok "model warm" || warn "warm-up skipped (model will load on first alert)"
  else
    warn "model '$OLLAMA_MODEL' not found — run: cd scripts && ./setup_model.sh"
  fi
}

start_agent() {
  if [ -n "$(port_pids "$AGENT_PORT")" ]; then warn "agent already on :$AGENT_PORT"; return 0; fi
  [ -x agent/venv/bin/uvicorn ] || { err "agent venv missing — cd agent && python3 -m venv venv && venv/bin/pip install -r requirements.txt"; return 1; }
  info "starting agent on :$AGENT_PORT (SQLite DB auto-initialises)…"
  ( cd agent && nohup venv/bin/uvicorn main:app --host 0.0.0.0 --port "$AGENT_PORT" >"$LOG_DIR/agent.log" 2>&1 & )
  wait_http "http://localhost:$AGENT_PORT/api/health" 40 "agent" || { tail -n 15 "$LOG_DIR/agent.log"; return 1; }
  ok "agent up — http://localhost:$AGENT_PORT"
}

start_dashboard() {
  if [ -n "$(port_pids "$DASH_PORT")" ]; then warn "dashboard already on :$DASH_PORT"; return 0; fi
  [ -d dashboard/node_modules ] || { err "dashboard deps missing — cd dashboard && npm install"; return 1; }
  info "starting dashboard on :$DASH_PORT…"
  ( cd dashboard && nohup npm run dev >"$LOG_DIR/dashboard.log" 2>&1 & )
  wait_http "http://localhost:$DASH_PORT/" 40 "dashboard" || { tail -n 15 "$LOG_DIR/dashboard.log"; return 1; }
  ok "dashboard up — http://localhost:$DASH_PORT"
}

cmd_start() {
  printf '%s== NeuralWatch: starting ==%s\n' "$CY" "$R"
  start_ollama
  start_agent || return 1
  start_dashboard || return 1
  printf '\n'; ok "all up — open http://localhost:$DASH_PORT"
  info "logs: $LOG_DIR   ·   stop with ./run.sh stop"
}

cmd_stop() {
  info "stopping agent + dashboard…"
  for p in "$AGENT_PORT" "$DASH_PORT"; do
    pids=$(port_pids "$p"); [ -n "$pids" ] && kill $pids 2>/dev/null && ok "stopped :$p" || true
  done
  if [ "${1:-}" = "--all" ]; then
    info "stopping Ollama (service or process)…"
    systemctl is-active --quiet ollama 2>/dev/null && { sudo systemctl stop ollama && ok "ollama service stopped"; } \
      || { pkill -f "ollama serve" 2>/dev/null && ok "ollama serve stopped" || warn "no user-owned ollama to stop (it may run as the 'ollama' service user — use: sudo systemctl stop ollama)"; }
  else
    info "left Ollama running (use 'stop --all' to stop it too)"
  fi
}

cmd_status() {
  printf '%s== NeuralWatch status ==%s\n' "$CY" "$R"
  curl -sf --max-time 3 "$OLLAMA_URL/api/tags" >/dev/null 2>&1 && ok "Ollama serving ($OLLAMA_URL)" || err "Ollama down"
  if h=$(curl -sf --max-time 3 "http://localhost:$AGENT_PORT/api/health" 2>/dev/null); then
    conn=$(printf '%s' "$h" | python3 -c 'import json,sys;print(json.load(sys.stdin).get("wazuh_connected"))' 2>/dev/null)
    ok "agent up :$AGENT_PORT (wazuh_connected=$conn)"
  else err "agent down :$AGENT_PORT"; fi
  curl -sf --max-time 3 "http://localhost:$DASH_PORT/" >/dev/null 2>&1 && ok "dashboard up :$DASH_PORT" || err "dashboard down :$DASH_PORT"
}

cmd_logs() {
  case "${1:-agent}" in
    agent)     tail -n 60 -f "$LOG_DIR/agent.log" ;;
    dashboard) tail -n 60 -f "$LOG_DIR/dashboard.log" ;;
    ollama)
      # A systemd-managed Ollama logs to the journal, not to $LOG_DIR.
      if [ -f "$LOG_DIR/ollama.log" ]; then tail -n 60 -f "$LOG_DIR/ollama.log"
      elif systemctl is-active --quiet ollama 2>/dev/null; then journalctl -u ollama -n 60 -f --no-pager
      else err "no ollama log: not started by run.sh and no active ollama service"; fi ;;
    *) err "unknown log '$1' (agent|dashboard|ollama)" ;;
  esac
}

case "${1:-start}" in
  start)   cmd_start ;;
  stop)    cmd_stop "${2:-}" ;;
  restart) cmd_stop "${2:-}"; sleep 2; cmd_start ;;
  status)  cmd_status ;;
  logs)    cmd_logs "${2:-}" ;;
  *) echo "usage: ./run.sh {start|stop [--all]|restart|status|logs [agent|dashboard|ollama]}" ;;
esac
