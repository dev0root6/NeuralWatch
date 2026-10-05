#!/usr/bin/env bash
#
# demo_attack.sh — drive real, benign-but-alarming traffic at a host that runs
# a Wazuh agent, so Wazuh raises genuine alerts and NeuralWatch triages them
# live. Built for demos: each attack type is a toggle, pacing is adjustable,
# and nothing here is destructive — it only makes noise the agent will log.
#
# This is for YOUR OWN monitored host. Point TARGET at a box you control and
# whose Wazuh agent is enrolled to your manager. Do not run it at anything else.
#
# What fires what (stock Wazuh rulesets):
#   ssh    -> 5710 (invalid user), 5712/5763 (brute force)      [needs sshd + agent on auth log]
#   web    -> 31101/31151/31104 (errors, scan, web attack)      [needs a web server + agent on access log]
#   scan   -> 40601-range / firewall drops IF the target logs   [see caveat below]
#   benign -> 5715 (successful login), normal 200s              [proves the agent does NOT over-react]
#
# Usage:
#   TARGET=100.69.1.42 ./demo_attack.sh              # run every attack once, in demo order
#   TARGET=100.69.1.42 ./demo_attack.sh ssh web      # only the named phases
#   TARGET=100.69.1.42 WEB_PORT=8080 ./demo_attack.sh web
#
# Run it from your attacker machine, or inside a throwaway container that has
# reach to TARGET, e.g.:
#   docker run --rm -it --network host -e TARGET=100.69.1.42 \
#     -v "$PWD/scripts:/s" alpine sh -c 'apk add --no-cache bash openssh-client curl nmap sshpass && /s/demo_attack.sh'
#
# Tools used: ssh (or sshpass), curl, nmap. The script skips any phase whose
# tool is missing and tells you, rather than failing the whole run.

set -uo pipefail

TARGET="${TARGET:-}"
SSH_PORT="${SSH_PORT:-22}"
WEB_PORT="${WEB_PORT:-80}"
WEB_SCHEME="${WEB_SCHEME:-http}"
BRUTE_COUNT="${BRUTE_COUNT:-15}"   # auth failures; Wazuh brute-force rules trip around 8
WEB_COUNT="${WEB_COUNT:-25}"       # number of probe requests
PACE="${PACE:-0.3}"                # seconds between requests; raise it to narrate
BENIGN_USER="${BENIGN_USER:-}"     # a REAL login for the benign phase (user:password), optional
VALID_SSH_KEY="${VALID_SSH_KEY:-}" # or a key path for the benign login

if [[ -z "$TARGET" ]]; then
  echo "Set TARGET to the host running the Wazuh agent, e.g. TARGET=100.69.1.42 $0" >&2
  exit 2
fi

PHASES=("$@")
[[ ${#PHASES[@]} -eq 0 ]] && PHASES=(ssh web scan benign)

say()  { printf '\n\033[1;36m== %s ==\033[0m %s\n' "$1" "${2:-}"; }
note() { printf '   %s\n' "$*"; }
have() { command -v "$1" >/dev/null 2>&1; }

# ── SSH brute force ────────────────────────────────────────────────────────
# Repeated password failures with throwaway usernames. Generates 5710 (invalid
# user) and, past the frequency threshold, 5712/5763 (brute force) — the alert
# NeuralWatch is built to contain with block_ip.
attack_ssh() {
  say "SSH brute force" "$BRUTE_COUNT failed logins at $TARGET:$SSH_PORT"
  local users=(admin root test oracle postgres ubuntu deploy git)
  for i in $(seq 1 "$BRUTE_COUNT"); do
    local u="${users[$((RANDOM % ${#users[@]}))]}"
    if have sshpass; then
      sshpass -p "wrong-$i" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=4 \
        -o PreferredAuthentications=password -o PubkeyAuthentication=no \
        -p "$SSH_PORT" "$u@$TARGET" true 2>/dev/null
    else
      # No sshpass: a key-only attempt with no key still logs an auth failure.
      ssh -o StrictHostKeyChecking=no -o ConnectTimeout=4 -o BatchMode=yes \
        -o PreferredAuthentications=publickey -p "$SSH_PORT" "$u@$TARGET" true 2>/dev/null
    fi
    note "attempt $i as '$u' (expected: denied)"
    sleep "$PACE"
  done
  have sshpass || note "sshpass not found — used key-only attempts; install sshpass for password-style failures"
}

# ── Web scan / path probing ────────────────────────────────────────────────
# Rapid requests for sensitive paths (404s) plus a couple of classic injection
# shapes in the query string. Triggers web error/scan/attack rules, which the
# model should mostly rate monitor/investigate rather than block.
attack_web() {
  if ! have curl; then note "curl not found — skipping web phase"; return; fi
  local base="$WEB_SCHEME://$TARGET:$WEB_PORT"
  say "Web scan" "$WEB_COUNT probes at $base"
  local paths=(/.env /admin /wp-login.php /phpmyadmin /.git/config /server-status
               /etc/passwd /config.php.bak /backup.zip /shell.php /api/v1/users
               "/search?q=%27%20OR%201=1--" "/?id=1%20UNION%20SELECT%20password"
               "/index.php?page=../../../../etc/passwd" "/login?user=<script>alert(1)</script>")
  for i in $(seq 1 "$WEB_COUNT"); do
    local p="${paths[$((RANDOM % ${#paths[@]}))]}"
    local code
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 4 \
      -A "sqlmap/1.7 (demo-scan)" "$base$p" 2>/dev/null)
    note "GET $p -> $code"
    sleep "$PACE"
  done
}

# ── Port scan / recon ──────────────────────────────────────────────────────
# CAVEAT: stock Wazuh does NOT alert on a raw SYN scan by itself — it needs the
# target to LOG the connections (iptables/pf logging, or a service that logs
# the hits) for a rule to match. If your demo box has no firewall logging, this
# phase will still run but may raise nothing; lean on ssh/web for the live alert.
attack_scan() {
  if ! have nmap; then note "nmap not found — skipping scan phase"; return; fi
  say "Port scan" "nmap sweep of $TARGET (needs target-side logging to alert — see script)"
  nmap -T4 -Pn --top-ports 100 "$TARGET" 2>/dev/null | tail -n 15
}

# ── Benign baseline ────────────────────────────────────────────────────────
# Normal activity mixed in so the demo shows NeuralWatch correctly NOT acting:
# a real successful login (5715) and ordinary 200s. Needs real credentials —
# skipped with a note if you don't supply them.
attack_benign() {
  say "Benign baseline" "normal traffic the agent should log but not act on"
  if have curl; then
    local base="$WEB_SCHEME://$TARGET:$WEB_PORT"
    for p in / /index.html /about /favicon.ico; do
      local code; code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 4 "$base$p" 2>/dev/null)
      note "GET $p -> $code"
      sleep "$PACE"
    done
  fi
  if [[ -n "$BENIGN_USER" ]] && have sshpass; then
    local u="${BENIGN_USER%%:*}" pw="${BENIGN_USER#*:}"
    sshpass -p "$pw" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=4 \
      -p "$SSH_PORT" "$u@$TARGET" 'echo demo-login-ok' 2>/dev/null \
      && note "successful login as '$u' (expected: rule 5715, no action)" \
      || note "benign login failed — check BENIGN_USER=user:password"
  elif [[ -n "$VALID_SSH_KEY" ]]; then
    ssh -o StrictHostKeyChecking=no -o ConnectTimeout=4 -i "$VALID_SSH_KEY" \
      -p "$SSH_PORT" "${BENIGN_USER%%:*}@$TARGET" 'echo demo-login-ok' 2>/dev/null \
      && note "successful key login (expected: rule 5715, no action)" \
      || note "benign key login failed — check VALID_SSH_KEY / BENIGN_USER"
  else
    note "no BENIGN_USER set — skipping the successful-login example"
  fi
}

say "NeuralWatch demo attack" "target=$TARGET phases=${PHASES[*]}"
note "Each phase makes real traffic; watch the NeuralWatch dashboard (http://localhost:5173) fill in."
for phase in "${PHASES[@]}"; do
  case "$phase" in
    ssh)    attack_ssh ;;
    web)    attack_web ;;
    scan)   attack_scan ;;
    benign) attack_benign ;;
    *)      note "unknown phase '$phase' — skipping (valid: ssh web scan benign)" ;;
  esac
done
say "Done" "give the poller one POLL_INTERVAL_SECONDS tick, then refresh the dashboard."
