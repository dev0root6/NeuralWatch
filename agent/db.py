"""
SQLite logging. Every alert that passes through the agent gets a row here,
updated as it moves through triage -> gate decision -> outcome. This table
is also the source for future retraining exports.

Three tables beyond `events`:
  actions        every attempted response, by AI or human, including the
                 ones the safety rails refused — refusals are the audit trail
                 that matters most when you're letting a model act.
  ip_blocks      per-IP block ledger, used for cooldown + the dashboard.
  runtime_state  kill-switch persistence, see runtime.py.
"""
import json
import logging
import sqlite3
import time
from contextlib import contextmanager

from config import settings

logger = logging.getLogger("neuralwatch.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at REAL NOT NULL,
    source TEXT NOT NULL,              -- 'pull' | 'push' | 'scheduler'
    raw_alert TEXT NOT NULL,           -- full original alert JSON
    compact_input TEXT,                -- normalized input sent to the model
    agent_id TEXT,                     -- Wazuh agent ID (e.g. "001")
    agent_name TEXT,                   -- Wazuh agent hostname
    agent_ip TEXT,                     -- Wazuh agent reported IP
    src_ip TEXT,                       -- attacker / source IP from data.srcip, if any
    source_module TEXT,                -- fim | malware | vulnerability | mitre | threat_hunting | generic
    rule_id TEXT,                      -- Wazuh rule.id, NULL for vulnerability-module alerts
    rule_level INTEGER,                -- Wazuh rule.level, gates autonomous action
    severity TEXT,
    action TEXT,
    confidence REAL,
    reasoning TEXT,
    gate_decision TEXT,                -- 'auto_execute' | 'pending_approval' | 'discarded' | 'triage_failed' | 'suppressed'
    gate_reason TEXT,                  -- why the gate decided that, in words
    human_decision TEXT,               -- 'approved' | 'denied' | NULL
    executed INTEGER DEFAULT 0,
    executed_at REAL,
    executed_by TEXT,                  -- 'ai' | 'human' | NULL
    action_target TEXT,                -- what the action was applied to (e.g. the blocked IP)
    error TEXT,
    enrichment_context TEXT,           -- RAG context (rule def / host vulns) injected ahead of the alert, if any
    disagreement_flag INTEGER DEFAULT 0 -- 1 if a second-pass re-check disagreed with the first (see pipeline.py)
);
CREATE TABLE IF NOT EXISTS host_status_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    detected_at REAL NOT NULL,
    agent_id TEXT NOT NULL,
    agent_name TEXT,
    agent_ip TEXT,
    status TEXT NOT NULL,          -- 'disconnected' | 'never_connected' | 'stale'
    event_type TEXT NOT NULL,      -- 'disconnected' | 'stale'
    last_keep_alive TEXT,
    resolved INTEGER DEFAULT 0,
    resolved_at REAL
);
CREATE TABLE IF NOT EXISTS actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER NOT NULL,
    created_at REAL NOT NULL,
    actor TEXT NOT NULL,           -- 'ai' | 'human'
    action TEXT NOT NULL,          -- block_ip | isolate_host | monitor | investigate | none
    target TEXT,                   -- IP for block_ip, agent id for isolate_host
    agent_id TEXT,
    status TEXT NOT NULL,          -- 'executed' | 'dry_run' | 'refused' | 'failed' | 'noop' | 'skipped'
    detail TEXT                    -- rail that refused it, or the AR response
);
CREATE TABLE IF NOT EXISTS ip_blocks (
    ip TEXT PRIMARY KEY,
    first_blocked_at REAL NOT NULL,
    last_blocked_at REAL NOT NULL,
    block_count INTEGER NOT NULL DEFAULT 1,
    agent_id TEXT,
    event_id INTEGER,
    actor TEXT,
    dry_run INTEGER DEFAULT 0,
    active INTEGER DEFAULT 1
);
CREATE TABLE IF NOT EXISTS runtime_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_gate ON events(gate_decision);
CREATE INDEX IF NOT EXISTS idx_events_received ON events(received_at);
CREATE INDEX IF NOT EXISTS idx_host_status_agent ON host_status_events(agent_id, resolved);
CREATE INDEX IF NOT EXISTS idx_actions_created ON actions(created_at);
CREATE INDEX IF NOT EXISTS idx_actions_event ON actions(event_id);

-- Migration: add columns if this DB was created before they existed.
CREATE TABLE IF NOT EXISTS _migrations (name TEXT PRIMARY KEY);
"""


@contextmanager
def get_conn():
    # timeout: several asyncio tasks (poller, 5 scheduler modules, API handlers)
    # write through this. Without it, concurrent writers raise "database is
    # locked" immediately instead of waiting their turn.
    conn = sqlite3.connect(settings.db_path, timeout=30.0)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    with get_conn() as conn:
        # WAL lets the dashboard's read traffic run concurrently with the
        # poller's writes instead of blocking on them.
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.executescript(SCHEMA)
        _run_migrations(conn)


def _run_migrations(conn: sqlite3.Connection):
    """Idempotent ALTER TABLE migrations for DBs created before new columns existed."""
    existing = {row[1] for row in conn.execute("PRAGMA table_info(events)").fetchall()}
    for col, typedef in [
        ("agent_id",      "TEXT"),
        ("agent_name",    "TEXT"),
        ("agent_ip",      "TEXT"),
        ("source_module", "TEXT"),
        ("enrichment_context", "TEXT"),
        ("rule_id", "TEXT"),
        ("disagreement_flag", "INTEGER DEFAULT 0"),
        ("src_ip", "TEXT"),
        ("rule_level", "INTEGER"),
        ("gate_reason", "TEXT"),
        ("executed_by", "TEXT"),
        ("action_target", "TEXT"),
    ]:
        if col not in existing:
            conn.execute(f"ALTER TABLE events ADD COLUMN {col} {typedef}")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_rule_agent ON events(rule_id, agent_id, received_at)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_srcip ON events(src_ip, received_at)")


# ── Runtime state (kill switch) ───────────────────────────────────────────────

def get_runtime_state(key: str) -> str | None:
    with get_conn() as conn:
        row = conn.execute("SELECT value FROM runtime_state WHERE key=?", (key,)).fetchone()
        return row["value"] if row else None


def set_runtime_state(key: str, value: str) -> None:
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO runtime_state (key, value, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            (key, value, time.time()),
        )


# ── Events ────────────────────────────────────────────────────────────────────

def insert_event(
    source: str,
    raw_alert: dict,
    compact_input: str,
    agent_id: str | None = None,
    agent_name: str | None = None,
    agent_ip: str | None = None,
    source_module: str | None = None,
    rule_id: str | None = None,
    rule_level: int | None = None,
    src_ip: str | None = None,
) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO events "
            "(received_at, source, raw_alert, compact_input, agent_id, agent_name, agent_ip, "
            " source_module, rule_id, rule_level, src_ip) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (time.time(), source, json.dumps(raw_alert), compact_input,
             agent_id, agent_name, agent_ip, source_module or "generic",
             str(rule_id) if rule_id is not None else None, rule_level, src_ip),
        )
        return cur.lastrowid


def rule_agent_history(rule_id: str, agent_id: str, since_epoch: float) -> dict:
    """Look up how (rule_id, agent_id) has actually been triaged within the
    window — used to decide frequency suppression. Only considers rows that
    were actually sent to the model (severity IS NOT NULL) — a previously
    suppressed row carries no verdict and can't vouch for "this is benign."
    """
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT severity, action FROM events "
            "WHERE rule_id=? AND agent_id=? AND received_at >= ? AND severity IS NOT NULL",
            (rule_id, agent_id, since_epoch),
        ).fetchall()

    destructive = set(settings.destructive_actions_list)
    return {
        "benign_count": sum(1 for r in rows if r["severity"] in ("info", "low")),
        "has_high_critical": any(r["severity"] in ("high", "critical") for r in rows),
        "has_destructive": any(r["action"] in destructive for r in rows),
    }


def srcip_history(src_ip: str, since_epoch: float) -> dict:
    """Reputation of one source IP within the window — how many alerts it has
    generated, across how many rules and hosts, and whether we've already
    acted on it. Injected into the prompt so the model can tell a one-off
    failed login from a sustained brute-force campaign, which is exactly the
    distinction that should decide block_ip vs monitor."""
    with get_conn() as conn:
        row = conn.execute(
            "SELECT COUNT(*) c, COUNT(DISTINCT rule_id) rules, COUNT(DISTINCT agent_id) hosts, "
            "       MAX(rule_level) max_level, MIN(received_at) first_seen "
            "FROM events WHERE src_ip=? AND received_at >= ?",
            (src_ip, since_epoch),
        ).fetchone()
        descs = conn.execute(
            "SELECT DISTINCT compact_input FROM events "
            "WHERE src_ip=? AND received_at >= ? ORDER BY received_at DESC LIMIT 5",
            (src_ip, since_epoch),
        ).fetchall()
        blocked = conn.execute(
            "SELECT last_blocked_at, block_count FROM ip_blocks WHERE ip=? AND active=1", (src_ip,)
        ).fetchone()

    top = []
    for d in descs:
        try:
            desc = json.loads(d["compact_input"] or "{}").get("description")
        except (json.JSONDecodeError, TypeError):
            desc = None
        if desc and desc not in top:
            top.append(desc)

    return {
        "alerts_in_window": row["c"] or 0,
        "distinct_rules": row["rules"] or 0,
        "distinct_hosts": row["hosts"] or 0,
        "max_rule_level": row["max_level"],
        "first_seen_epoch": row["first_seen"],
        "recent_descriptions": top,
        "already_blocked": bool(blocked),
        "previous_block_count": blocked["block_count"] if blocked else 0,
    }


def update_verdict(event_id: int, severity: str, action: str, confidence: float, reasoning: str):
    with get_conn() as conn:
        conn.execute(
            "UPDATE events SET severity=?, action=?, confidence=?, reasoning=? WHERE id=?",
            (severity, action, confidence, reasoning, event_id),
        )


def update_enrichment_context(event_id: int, context: str):
    with get_conn() as conn:
        conn.execute("UPDATE events SET enrichment_context=? WHERE id=?", (context, event_id))


def update_disagreement_flag(event_id: int, flagged: bool):
    with get_conn() as conn:
        conn.execute("UPDATE events SET disagreement_flag=? WHERE id=?", (1 if flagged else 0, event_id))


def feedback_events() -> list[dict]:
    """Every human-reviewed event (approved or denied), for /api/export-feedback.
    Denied verdicts are confirmed false positives — consumer decides how to
    turn those into negative training examples."""
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT compact_input, enrichment_context, severity, action, confidence, reasoning, human_decision "
            "FROM events WHERE human_decision IS NOT NULL ORDER BY received_at ASC"
        ).fetchall()
        return [dict(r) for r in rows]


def update_gate_decision(event_id: int, decision: str, reason: str | None = None):
    with get_conn() as conn:
        conn.execute(
            "UPDATE events SET gate_decision=?, gate_reason=? WHERE id=?",
            (decision, reason, event_id),
        )


def update_human_decision(event_id: int, decision: str):
    with get_conn() as conn:
        conn.execute("UPDATE events SET human_decision=? WHERE id=?", (decision, event_id))


def mark_executed(event_id: int, actor: str = "human", target: str | None = None):
    with get_conn() as conn:
        conn.execute(
            "UPDATE events SET executed=1, executed_at=?, executed_by=?, action_target=? WHERE id=?",
            (time.time(), actor, target, event_id),
        )


def mark_error(event_id: int, error: str):
    with get_conn() as conn:
        conn.execute("UPDATE events SET error=? WHERE id=?", (error, event_id))


def mark_triage_failed(event_id: int, error: str):
    """Set gate_decision='triage_failed' so dashboard can show a distinct red badge,
    not silently blend with rows that are still awaiting verdict (gate_decision=NULL)."""
    with get_conn() as conn:
        conn.execute(
            "UPDATE events SET gate_decision='triage_failed', error=? WHERE id=?",
            (error, event_id),
        )


def recent_events(limit: int = 50) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM events ORDER BY received_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]


def get_event(event_id: int) -> dict | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
        return dict(row) if row else None


def pending_approvals() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM events WHERE gate_decision='pending_approval' "
            "AND human_decision IS NULL ORDER BY received_at ASC"
        ).fetchall()
        return [dict(r) for r in rows]


# ── Actions ledger ────────────────────────────────────────────────────────────

def log_action(
    event_id: int,
    actor: str,
    action: str,
    status: str,
    target: str | None = None,
    agent_id: str | None = None,
    detail: str | None = None,
) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO actions (event_id, created_at, actor, action, target, agent_id, status, detail) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (event_id, time.time(), actor, action, target, agent_id, status, detail),
        )
        return cur.lastrowid


def recent_actions(limit: int = 50) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM actions ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]


def count_executed_actions_since(since_epoch: float, actor: str = "ai") -> int:
    """Rate-limit counter. Counts only actions that actually reached Wazuh
    (or would have, in dry-run) — refusals don't burn the budget."""
    with get_conn() as conn:
        return conn.execute(
            "SELECT COUNT(*) c FROM actions "
            "WHERE created_at >= ? AND actor=? AND status IN ('executed','dry_run')",
            (since_epoch, actor),
        ).fetchone()["c"]


# ── IP block ledger ───────────────────────────────────────────────────────────

def record_ip_block(
    ip: str, agent_id: str | None, event_id: int, actor: str, dry_run: bool
) -> None:
    now = time.time()
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO ip_blocks (ip, first_blocked_at, last_blocked_at, block_count, "
            "                       agent_id, event_id, actor, dry_run, active) "
            "VALUES (?, ?, ?, 1, ?, ?, ?, ?, 1) "
            "ON CONFLICT(ip) DO UPDATE SET "
            "  last_blocked_at=excluded.last_blocked_at, "
            "  block_count=ip_blocks.block_count + 1, "
            "  agent_id=excluded.agent_id, event_id=excluded.event_id, "
            "  actor=excluded.actor, dry_run=excluded.dry_run, active=1",
            (ip, now, now, agent_id, event_id, actor, 1 if dry_run else 0),
        )


def get_ip_block(ip: str) -> dict | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM ip_blocks WHERE ip=?", (ip,)).fetchone()
        return dict(row) if row else None


def deactivate_ip_block(ip: str) -> bool:
    with get_conn() as conn:
        cur = conn.execute("UPDATE ip_blocks SET active=0 WHERE ip=? AND active=1", (ip,))
        return cur.rowcount > 0


def active_ip_blocks(limit: int = 100) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM ip_blocks WHERE active=1 ORDER BY last_blocked_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]


# ── Stats ─────────────────────────────────────────────────────────────────────

def stats() -> dict:
    with get_conn() as conn:
        window_start = time.time() - 24 * 3600
        def count(sql: str, params: tuple = ()) -> int:
            return conn.execute(sql, params).fetchone()["c"]

        # Every counter below is scoped to the same rolling 24h window.
        # auto_executed used to be all-time, which made it look wildly out of
        # proportion next to its neighbours on the dashboard.
        return {
            "alerts_today": count(
                "SELECT COUNT(*) c FROM events WHERE received_at >= ?", (window_start,)),
            "auto_executed": count(
                "SELECT COUNT(*) c FROM events WHERE gate_decision='auto_execute' AND received_at >= ?",
                (window_start,)),
            "pending_approval": count(
                "SELECT COUNT(*) c FROM events WHERE gate_decision='pending_approval' "
                "AND human_decision IS NULL"),
            "suppressed_today": count(
                "SELECT COUNT(*) c FROM events WHERE gate_decision='suppressed' AND received_at >= ?",
                (window_start,)),
            "low_confidence_today": count(
                "SELECT COUNT(*) c FROM events WHERE severity IS NOT NULL AND confidence < ? "
                "AND received_at >= ?", (settings.min_action_confidence, window_start)),
            "disagreements_today": count(
                "SELECT COUNT(*) c FROM events WHERE disagreement_flag=1 AND received_at >= ?",
                (window_start,)),
            "ai_actions_today": count(
                "SELECT COUNT(*) c FROM actions WHERE actor='ai' AND status IN ('executed','dry_run') "
                "AND created_at >= ?", (window_start,)),
            "ai_refusals_today": count(
                "SELECT COUNT(*) c FROM actions WHERE actor='ai' AND status='refused' "
                "AND created_at >= ?", (window_start,)),
            # The dashboard's pipeline funnel needs every terminal state an
            # alert can land in, not just the happy path — otherwise the
            # stage counts don't add up and the drop-offs are invisible.
            "triage_failed_today": count(
                "SELECT COUNT(*) c FROM events WHERE gate_decision='triage_failed' "
                "AND received_at >= ?", (window_start,)),
            "awaiting_verdict": count(
                "SELECT COUNT(*) c FROM events WHERE gate_decision IS NULL "
                "AND received_at >= ?", (window_start,)),
            "human_approved_today": count(
                "SELECT COUNT(*) c FROM events WHERE human_decision='approved' "
                "AND received_at >= ?", (window_start,)),
            "human_denied_today": count(
                "SELECT COUNT(*) c FROM events WHERE human_decision='denied' "
                "AND received_at >= ?", (window_start,)),
            "active_ip_blocks": count("SELECT COUNT(*) c FROM ip_blocks WHERE active=1"),
        }


# ── Host status ───────────────────────────────────────────────────────────────

def log_host_status_event(
    agent_id: str,
    agent_name: str | None,
    agent_ip: str | None,
    status: str,
    event_type: str,
    last_keep_alive: str | None,
) -> int:
    """Log a host status event (disconnected or stale). Resolves existing active events for agent first if status changed."""
    with get_conn() as conn:
        # Check if unresolved event already exists for this agent and event_type
        existing = conn.execute(
            "SELECT id FROM host_status_events WHERE agent_id=? AND event_type=? AND resolved=0",
            (agent_id, event_type),
        ).fetchone()
        if existing:
            return existing["id"]

        cur = conn.execute(
            "INSERT INTO host_status_events "
            "(detected_at, agent_id, agent_name, agent_ip, status, event_type, last_keep_alive) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (time.time(), agent_id, agent_name, agent_ip, status, event_type, last_keep_alive),
        )
        return cur.lastrowid


def resolve_host_status_events(agent_id: str):
    """Mark all active host status events for an agent as resolved when agent is active/healthy."""
    with get_conn() as conn:
        conn.execute(
            "UPDATE host_status_events SET resolved=1, resolved_at=? WHERE agent_id=? AND resolved=0",
            (time.time(), agent_id),
        )


def get_active_host_status_events() -> list[dict]:
    """Get active (unresolved) host status events for silent/disconnected agents."""
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM host_status_events WHERE resolved=0 ORDER BY detected_at DESC"
        ).fetchall()
        return [dict(r) for r in rows]


def top_noisy(limit: int = 5) -> dict:
    """Rank top noisy hosts and rules in the last 24 hours."""
    since = time.time() - 24 * 3600
    with get_conn() as conn:
        rows_hosts = conn.execute(
            "SELECT agent_name, COUNT(*) as count FROM events "
            "WHERE received_at >= ? AND agent_name IS NOT NULL AND agent_name != '' "
            "GROUP BY agent_name ORDER BY count DESC LIMIT ?",
            (since, limit),
        ).fetchall()
        top_hosts = [{"name": r["agent_name"], "count": r["count"]} for r in rows_hosts]

        rows_events = conn.execute(
            "SELECT compact_input FROM events WHERE received_at >= ?",
            (since,),
        ).fetchall()

        rule_counts: dict[str, int] = {}
        for r in rows_events:
            inp = r["compact_input"]
            if not inp:
                continue
            try:
                desc = json.loads(inp).get("description")
                if desc:
                    rule_counts[desc] = rule_counts.get(desc, 0) + 1
            except Exception:
                pass

        sorted_rules = sorted(rule_counts.items(), key=lambda x: x[1], reverse=True)[:limit]
        top_rules = [{"description": desc, "count": count} for desc, count in sorted_rules]

        rows_ips = conn.execute(
            "SELECT src_ip, COUNT(*) as count FROM events "
            "WHERE received_at >= ? AND src_ip IS NOT NULL AND src_ip != '' "
            "GROUP BY src_ip ORDER BY count DESC LIMIT ?",
            (since, limit),
        ).fetchall()
        top_ips = [{"ip": r["src_ip"], "count": r["count"]} for r in rows_ips]

        return {
            "top_hosts": top_hosts,
            "top_rules": top_rules,
            "top_source_ips": top_ips,
        }
