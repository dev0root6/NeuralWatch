#!/usr/bin/env bash
#
# rm.sh — wipe NeuralWatch's logged data so the DB starts fresh.
#
# Clears events, actions, host status events and IP blocks, and resets their
# ID counters. Keeps the schema and runtime_state (e.g. the autonomous_actions
# toggle). A timestamped backup is written next to the DB first.
#
#   ./rm.sh             # ask, back up, clear
#   ./rm.sh -y          # no prompt
#   ./rm.sh --no-backup # skip the backup
#
# The agent can stay running — SQLite handles the concurrent write — but it
# will keep ingesting new Wazuh alerts. Run `./run.sh stop` first to keep the
# DB empty.
#
# Override the DB location with DB=path (default: DB_PATH from agent/.env).

set -uo pipefail
cd "$(dirname "$0")" || exit 1

GN=$'\033[1;32m'; YL=$'\033[1;33m'; RD=$'\033[1;31m'; CY=$'\033[1;36m'; R=$'\033[0m'
ok()   { printf '%s✓%s %s\n' "$GN" "$R" "$*"; }
warn() { printf '%s!%s %s\n' "$YL" "$R" "$*"; }
err()  { printf '%s✗%s %s\n' "$RD" "$R" "$*"; }
info() { printf '%s•%s %s\n' "$CY" "$R" "$*"; }

YES=0; BACKUP=1
for a in "$@"; do
  case $a in
    -y|--yes)    YES=1 ;;
    --no-backup) BACKUP=0 ;;
    -h|--help)   sed -n '3,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) err "unknown option: $a"; exit 1 ;;
  esac
done

# DB_PATH in agent/.env is relative to agent/ (where the agent runs).
if [ -z "${DB:-}" ]; then
  rel="$(grep -E '^DB_PATH=' agent/.env 2>/dev/null | cut -d= -f2 | tr -d ' ' || true)"
  rel="${rel:-./neuralwatch.db}"
  case $rel in /*) DB=$rel ;; *) DB="agent/${rel#./}" ;; esac
fi

command -v sqlite3 >/dev/null || { err "sqlite3 not installed"; exit 1; }
[ -f "$DB" ] || { warn "no DB at $DB — nothing to clear (agent creates it on start)"; exit 0; }

TABLES=(events actions host_status_events ip_blocks)
count() { sqlite3 -noheader "$DB" "SELECT count(*) FROM $1" 2>/dev/null || echo 0; }

info "DB: $DB"
for t in "${TABLES[@]}"; do printf '    %-20s %s rows\n' "$t" "$(count "$t")"; done

if [ "$YES" -ne 1 ]; then
  read -r -p "Delete all rows above? [y/N] " ans
  [[ $ans =~ ^[Yy]$ ]] || { info "aborted"; exit 0; }
fi

if [ "$BACKUP" -eq 1 ]; then
  bk="$DB.bak-$(date +%Y%m%d-%H%M%S)"
  sqlite3 "$DB" ".backup '$bk'" || { err "backup failed — nothing deleted"; exit 1; }
  ok "backup: $bk"
fi

sql="BEGIN;"
for t in "${TABLES[@]}"; do sql+=" DELETE FROM $t;"; done
sql+=" DELETE FROM sqlite_sequence WHERE name IN ('events','actions','host_status_events','ip_blocks'); COMMIT;"
sqlite3 "$DB" "$sql" || { err "clear failed (DB unchanged)"; exit 1; }
sqlite3 "$DB" "VACUUM;" 2>/dev/null || warn "VACUUM skipped (DB busy) — data is cleared"

ok "DB cleared"
if lsof -ti:"${AGENT_PORT:-8000}" -sTCP:LISTEN >/dev/null 2>&1; then
  warn "agent still running — new alerts will land immediately (./run.sh stop to pause)"
fi
