#!/usr/bin/env bash
#
# demo_run.sh — narrated, audience-facing demo driver for NeuralWatch.
#
# This is the script you run in front of people. It prints a plain-English
# banner before every step saying what it is about to do and why, so the room
# can follow along without reading code. It walks the full story:
#
#   Act 0  Preflight   — Tailscale link, Wazuh reachability, agent arm-state
#   Act 1  Baseline    — how many events / pending / blocks before we attack
#   Act 2  Live attack — fire real traffic at the monitored host, watch Wazuh
#                        alerts surface in NeuralWatch in near real-time
#   Act 3  Verdicts    — three synthetic alerts through the real pipeline:
#                        external attacker -> block recommended
#                        protected IP      -> safety rail refuses
#                        benign login      -> no action
#   Act 4  Snapshot    — final counts + a dashboard screenshot
#
# It changes nothing destructive: autonomy stays however you set it, dry-run
# governs whether any Wazuh call is real, and the attack source is always a
# host you control.
#
# Usage:
#   TARGET=100.69.1.3 ./scripts/demo_run.sh              # presenter paces with Enter
#   TARGET=100.69.1.3 AUTO=1 PAUSE=4 ./scripts/demo_run.sh   # hands-free, 4s between acts
#   TARGET=100.69.1.3 ATTACK_IN_DOCKER=1 ./scripts/demo_run.sh  # run the attack from a container
#
# Env:
#   TARGET            host running the Wazuh agent (required for Act 2)
#   AGENT=host:port   NeuralWatch API            (default localhost:8000)
#   AUTO=1            don't wait for Enter; sleep PAUSE seconds between acts
#   PAUSE=secs        auto-advance delay          (default 3)
#   ATTACK_IN_DOCKER  1 = run demo_attack.sh inside a throwaway container
#   DB=path           agent SQLite db for live counts (default agent/neuralwatch.db)
#   NO_SHOT=1         skip the dashboard screenshot

set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

TARGET="${TARGET:-}"
AGENT="${AGENT:-localhost:8000}"
API="http://$AGENT"
AUTO="${AUTO:-}"
PAUSE="${PAUSE:-3}"
DB="${DB:-agent/neuralwatch.db}"
ATTACK_IN_DOCKER="${ATTACK_IN_DOCKER:-}"
NO_SHOT="${NO_SHOT:-}"

B=$'\033[1m'; DIM=$'\033[2m'; R=$'\033[0m'
CY=$'\033[1;36m'; GN=$'\033[1;32m'; YL=$'\033[1;33m'; RD=$'\033[1;31m'; MG=$'\033[1;35m'

banner() { # banner COLOR "ACT" "headline"
  local c=$1; shift
  printf '\n%s╭────────────────────────────────────────────────────────────╮%s\n' "$c" "$R"
  printf '%s│%s %s%-58s%s %s│%s\n' "$c" "$R" "$B" "$1" "$R" "$c" "$R"
  [ -n "${2:-}" ] && printf '%s│%s %-58s %s│%s\n' "$c" "$R" "$2" "$c" "$R"
  printf '%s╰────────────────────────────────────────────────────────────╯%s\n' "$c" "$R"
}
say()  { printf '   %s%s%s\n' "$DIM" "$*" "$R"; }
good() { printf '   %s✓%s %s\n' "$GN" "$R" "$*"; }
warn() { printf '   %s!%s %s\n' "$YL" "$R" "$*"; }
step() { # pause between acts unless AUTO
  if [ -n "$AUTO" ]; then sleep "$PAUSE"; else
    printf '\n   %s▶ press Enter to continue…%s' "$MG" "$R"; read -r _ </dev/tty 2>/dev/null || sleep "$PAUSE"
  fi
}
api()  { curl -s --max-time 10 -H "Origin: http://localhost:5173" "$@"; }
have() { command -v "$1" >/dev/null 2>&1; }
count() { sqlite3 -noheader "$DB" "$1" 2>/dev/null || echo "?"; }

# ── Act 0: preflight ─────────────────────────────────────────────────────────
banner "$CY" "ACT 0 — PREFLIGHT" "Is everything we are about to use actually up?"
say "NeuralWatch sits between Wazuh and a local LLM. Before the demo we confirm"
say "the network link, the Wazuh box, and what authority the agent currently has."

if have tailscale; then
  if tailscale status >/dev/null 2>&1; then good "Tailscale up — this host: $(tailscale ip -4 2>/dev/null | head -1)"
  else warn "Tailscale not connected — run: sudo tailscale up"; fi
fi
if [ -n "$TARGET" ]; then
  if ping -c1 -W2 "$TARGET" >/dev/null 2>&1; then good "Wazuh host $TARGET reachable"
  else warn "Wazuh host $TARGET did not answer ping"; fi
fi
if h=$(api "$API/api/health"); then
  conn=$(printf '%s' "$h" | python3 -c 'import json,sys;print(json.load(sys.stdin).get("wazuh_connected"))' 2>/dev/null)
  good "NeuralWatch API answering — wazuh_connected=$conn"
else
  warn "NeuralWatch API not answering at $API — start it first (driver.sh start)"
fi
if c=$(api "$API/api/control"); then
  printf '%s' "$c" | python3 -c '
import json,sys; d=json.load(sys.stdin)
print("   mode=%s  autonomy=%s  dry_run=%s" % (d.get("mode"), d.get("autonomy_enabled"), d.get("dry_run")))
print("   -> dry_run=True means NO real firewall call leaves the box; verdicts are still recorded.")
' 2>/dev/null
fi
step

# ── Act 1: baseline ──────────────────────────────────────────────────────────
banner "$CY" "ACT 1 — BASELINE" "What does the system look like before we attack?"
ev0=$(count "SELECT COUNT(*) FROM events;")
pend0=$(count "SELECT COUNT(*) FROM events WHERE gate_decision='pending_approval' AND human_decision IS NULL;")
act0=$(count "SELECT COUNT(*) FROM actions;")
say "These are the numbers on the dashboard right now. Watch them move."
good "events=$ev0   pending-approval=$pend0   ledger-actions=$act0"
step

# ── Act 2: live attack ───────────────────────────────────────────────────────
banner "$RD" "ACT 2 — LIVE ATTACK" "Real traffic at the monitored host; Wazuh raises alerts."
if [ -z "$TARGET" ]; then
  warn "TARGET not set — skipping the live attack. Re-run with TARGET=<agent-host-ip>."
else
  say "We now hit $TARGET with SSH brute-force attempts and a web path scan."
  say "Its Wazuh agent logs them, the manager raises alerts, and NeuralWatch's"
  say "poller pulls them NEWEST-FIRST so a live attack is triaged before backlog."
  base=$(count "SELECT COALESCE(MAX(id),0) FROM events;")
  say "attack starting at $(date +%H:%M:%S) (current max event id = $base)"
  if [ -n "$ATTACK_IN_DOCKER" ] && have docker; then
    say "running the attack from a throwaway Alpine container…"
    docker run --rm --network host -e TARGET="$TARGET" -e BRUTE_COUNT=10 -e WEB_COUNT=12 -e PACE=0.2 \
      -v "$PWD/scripts:/s:ro" alpine sh -c \
      'apk add --no-cache bash openssh-client curl nmap >/dev/null 2>&1; bash /s/demo_attack.sh ssh web' 2>&1 | sed 's/^/   /'
  else
    TARGET="$TARGET" BRUTE_COUNT=10 WEB_COUNT=12 PACE=0.2 ./scripts/demo_attack.sh ssh web 2>&1 | sed 's/^/   /'
  fi
  printf '\n'; say "watching NeuralWatch triage the new alerts (newest-first)…"
  for i in $(seq 1 18); do
    n=$(count "SELECT COUNT(*) FROM events WHERE id>$base;")
    if [ "${n:-0}" -gt 0 ] 2>/dev/null; then
      good "$(date +%H:%M:%S) — $n new event(s) triaged since the attack"
      sqlite3 -header -column "$DB" \
        "SELECT id, rule_id, rule_level lvl, severity sev, action, round(confidence,2) conf, gate_decision gate, src_ip \
         FROM events WHERE id>$base ORDER BY id DESC LIMIT 5;" 2>/dev/null | sed 's/^/   /'
      [ "$n" -ge 2 ] && break
    else say "$(date +%H:%M:%S) — waiting for the first verdict (CPU model, ~30-60s)…"; fi
    sleep 7
  done
fi
step

# ── Act 3: verdicts through the real pipeline ────────────────────────────────
banner "$MG" "ACT 3 — VERDICTS & SAFETY RAILS" "Three alerts, three different outcomes."
say "Live rules depend on Wazuh config, so to show the decision logic cleanly we"
say "push three synthetic alerts through the SAME pipeline (model + gate + rails)."
jqf='import json,sys
d=json.load(sys.stdin); e=d.get("event") or {}; a=d.get("actions") or []
print("   verdict : severity=%s  action=%s  confidence=%s" % (e.get("severity"),e.get("action"),e.get("confidence")))
r=(e.get("reasoning") or "").strip().replace("\n"," ")
if r: print("   model   : %s" % r[:150])
print("   gate    : %s — %s" % (e.get("gate_decision"), e.get("gate_reason")))
for x in a: print("   rail    : %s/%s target=%s — %s" % (x.get("actor"),x.get("status"),x.get("target"),x.get("detail")))'

scenario() { # scenario "headline" json
  printf '\n   %s%s%s\n' "$B" "$1" "$R"
  api -X POST "$API/api/test-alert" -H 'Content-Type: application/json' -d "$2" | python3 -c "$jqf" \
    || warn "no response (model busy or API down)"
}
scenario "3a. SSH brute force from EXTERNAL 203.0.113.50 (level 10) → expect: block recommended" \
  '{"rule_id":"5712","rule_level":10,"description":"sshd: Multiple authentication failures","groups":["authentication_failed","sshd"],"agent_id":"001","agent_name":"omarchy","src_ip":"203.0.113.50","full_log":"Failed password for invalid user admin from 203.0.113.50 port 51920 ssh2"}'
scenario "3b. Same attack from PROTECTED 100.69.1.2 (our Tailscale range) → expect: rail REFUSES the block" \
  '{"rule_id":"5712","rule_level":10,"description":"sshd: Multiple authentication failures","groups":["authentication_failed","sshd"],"agent_id":"001","agent_name":"omarchy","src_ip":"100.69.1.2","full_log":"Failed password for invalid user root from 100.69.1.2 port 40022 ssh2"}'
scenario "3c. Successful login, level 3 → expect: no action" \
  '{"rule_id":"5715","rule_level":3,"description":"sshd: authentication success","groups":["authentication_success","sshd"],"agent_id":"001","agent_name":"omarchy","src_ip":"100.69.1.2","full_log":"Accepted password for deva from 100.69.1.2 port 51002 ssh2"}'
step

# ── Act 4: final snapshot ────────────────────────────────────────────────────
banner "$GN" "ACT 4 — SNAPSHOT" "Where did the numbers land, and a picture of the console."
ev1=$(count "SELECT COUNT(*) FROM events;")
pend1=$(count "SELECT COUNT(*) FROM events WHERE gate_decision='pending_approval' AND human_decision IS NULL;")
act1=$(count "SELECT COUNT(*) FROM actions;")
good "events:  $ev0 → $ev1"
good "pending: $pend0 → $pend1"
good "actions: $act0 → $act1"
if [ -z "$NO_SHOT" ] && [ -x .claude/skills/run-neuralwatch/driver.sh ]; then
  say "capturing a dashboard screenshot (headless Chromium, ~90s on this box)…"
  .claude/skills/run-neuralwatch/driver.sh screenshot /tmp/neuralwatch-demo.png >/dev/null 2>&1 \
    && good "screenshot saved: /tmp/neuralwatch-demo.png" || warn "screenshot step skipped/failed"
fi
banner "$GN" "DEMO COMPLETE" "Open http://localhost:5173 to walk the panels."
