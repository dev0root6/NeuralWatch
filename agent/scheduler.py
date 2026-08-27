"""
Scheduled multi-module scanner.

Runs every SCAN_INTERVAL_SECONDS (default 60) as an asyncio background task
alongside the existing pull poller. On each tick it:

  1. Calls all five module-specific fetch functions in wazuh_client.py
  2. Deduplicates against _seen_ids (shared with the pull poller) so an alert
     fetched by both the generic poller AND the FIM scanner is processed once
  3. Feeds each new alert through process_alert() — same path as the poller:
     SCA filter → triage model → decision_gate → Discord

Checkpoint: a JSON file (.scheduler_checkpoint) tracks the last-seen timestamp
per module independently, so a slow vuln scan doesn't delay the FIM cursor.

Deduplication registry
───────────────────────
_seen_ids: set[str] is module-level. Both poller.py and this module import
and mutate it. Alert identity is the OpenSearch document _id (injected as
_wazuh_id by wazuh_client._inject_meta). Falls back to
"<rule_id>:<timestamp>" if _wazuh_id is empty.
"""
import asyncio
import json
import logging
import time
from collections import deque
from pathlib import Path

import wazuh_client
from config import settings
from pipeline import process_alert

logger = logging.getLogger("neuralwatch.scheduler")

# ── Shared dedup registry ─────────────────────────────────────────────────────
# Both this module and poller.py go through remember() / already_seen(), so a
# hit on either path stops the other from reprocessing the same alert. The
# poller used to only ADD to this set and never check it, which meant every
# alert both paths fetched got triaged twice.
#
# Bounded: the raw set grew without limit for the life of the process. The
# deque gives insertion order so the oldest ids can be evicted past
# SEEN_IDS_MAX; only in-memory, resets on restart (acceptable — the timestamp
# checkpoints stop old alerts being replayed).
_seen_ids: set[str] = set()
_seen_order: deque[str] = deque()


def already_seen(alert_id: str) -> bool:
    return alert_id in _seen_ids


def remember(alert_id: str) -> bool:
    """Record an alert id. Returns False if it was already known, so callers
    can `if not remember(aid): continue`."""
    if alert_id in _seen_ids:
        return False
    _seen_ids.add(alert_id)
    _seen_order.append(alert_id)
    while len(_seen_order) > settings.seen_ids_max:
        _seen_ids.discard(_seen_order.popleft())
    return True

_CHECKPOINT_FILE = Path(".scheduler_checkpoint")

# Module registry: name → fetch coroutine function
_MODULES = {
    "threat_hunting": wazuh_client.fetch_threat_hunting,
    "fim":            wazuh_client.fetch_fim_events,
    "malware":        wazuh_client.fetch_malware_events,
    "vulnerability":  wazuh_client.fetch_vulnerability_events,
    "mitre":          wazuh_client.fetch_mitre_alerts,
}


def _load_checkpoints() -> dict[str, float]:
    """Load per-module timestamp checkpoints. First run: start from now."""
    try:
        raw = json.loads(_CHECKPOINT_FILE.read_text())
        return {k: float(v) for k, v in raw.items()}
    except (FileNotFoundError, ValueError, json.JSONDecodeError):
        now = time.time()
        return {module: now for module in _MODULES}


def _save_checkpoints(checkpoints: dict[str, float]) -> None:
    _CHECKPOINT_FILE.write_text(json.dumps(checkpoints))


def _alert_id(alert: dict) -> str:
    """Stable identity for dedup — prefer OpenSearch _id, fall back to compound key."""
    wid = alert.get("_wazuh_id", "")
    if wid:
        return wid
    rule = alert.get("rule", {})
    return f"{rule.get('id', 'X')}:{alert.get('@timestamp', str(time.time()))}"


def _alert_epoch(alert: dict) -> float:
    """Epoch seconds for this alert, or 0.0 if we can't tell.

    0.0 rather than time.time() on failure: the return value feeds
    max(cursor, ...), so falling back to "now" would advance the module cursor
    past alerts that were never processed. An unknown timestamp must not move
    the checkpoint.
    """
    from datetime import datetime, timezone

    ts = alert.get("@timestamp") or (alert.get("vulnerability") or {}).get("detected_at")
    if not ts:
        return 0.0
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        logger.warning("Unparseable alert timestamp %r — leaving cursor alone", ts)
        return 0.0
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


async def _run_module(module: str, fetch_fn, since_epoch: float) -> float:
    """Run one module's fetch, deduplicate, and process. Returns updated cursor."""
    try:
        alerts = await fetch_fn(since_epoch)
    except Exception as exc:
        logger.error("Scheduler: module '%s' fetch failed — %s", module, exc)
        return since_epoch

    new_cursor = since_epoch
    new_count = 0
    for alert in alerts:
        aid = _alert_id(alert)
        if not remember(aid):
            continue
        new_count += 1
        new_cursor = max(new_cursor, _alert_epoch(alert))
        try:
            await process_alert(alert, source="scheduler")
        except Exception as exc:
            logger.error("Scheduler: process_alert failed for %s/%s — %s", module, aid, exc)

    if new_count:
        logger.info("Scheduler: module '%s' → %d new alerts processed", module, new_count)

    return new_cursor


async def scan_loop() -> None:
    """Main scheduler loop. Runs forever, sleeping SCAN_INTERVAL_SECONDS between ticks."""
    checkpoints = _load_checkpoints()
    logger.info(
        "Scheduler scan_loop starting — interval=%ds, modules=%s",
        settings.scan_interval_seconds, list(_MODULES),
    )

    while True:
        for module, fetch_fn in _MODULES.items():
            since = checkpoints.get(module, time.time())
            updated = await _run_module(module, fetch_fn, since)
            checkpoints[module] = updated

        _save_checkpoints(checkpoints)
        await asyncio.sleep(settings.scan_interval_seconds)


# Last inventory result, so GET /api/wazuh-agents can answer from cache.
# That endpoint used to call check_agents_inventory() directly — a live Wazuh
# API round trip AND a write to host_status_events on every dashboard poll,
# four seconds apart, on top of agent_loop already doing it every 60s.
_agent_state: dict = {"agents": [], "fetched_at": 0.0}


def agents_snapshot() -> dict:
    """Last known agent inventory plus how old it is. Read-only — the writes
    belong to agent_loop()."""
    return {
        "agents": list(_agent_state["agents"]),
        "fetched_at": _agent_state["fetched_at"],
        "age_seconds": (time.time() - _agent_state["fetched_at"]) if _agent_state["fetched_at"] else None,
    }


def _parse_iso_to_epoch(ts: str | None) -> float | None:
    if not ts:
        return None
    from datetime import datetime, timezone
    try:
        ts_clean = str(ts).replace("Z", "+00:00")
        dt = datetime.fromisoformat(ts_clean)
        return dt.timestamp()
    except (ValueError, TypeError):
        return None


async def check_agents_inventory() -> list[dict]:
    """Fetch agents, compare against threshold & status, log silent/disconnected events."""
    import db
    agents = await wazuh_client.fetch_wazuh_agents()
    now = time.time()
    stale_thresh = settings.agent_stale_threshold_seconds

    for agent in agents:
        aid = agent.get("id")
        if not aid:
            continue
        status = agent.get("status", "never_connected")
        last_ka = agent.get("last_keep_alive")
        ka_epoch = _parse_iso_to_epoch(last_ka)
        is_stale = (ka_epoch is not None) and ((now - ka_epoch) > stale_thresh)

        if status in ("disconnected", "never_connected"):
            db.log_host_status_event(
                agent_id=aid,
                agent_name=agent.get("name"),
                agent_ip=agent.get("ip"),
                status=status,
                event_type="disconnected",
                last_keep_alive=last_ka,
            )
            agent["is_stale"] = is_stale
        elif is_stale:
            db.log_host_status_event(
                agent_id=aid,
                agent_name=agent.get("name"),
                agent_ip=agent.get("ip"),
                status=status,
                event_type="stale",
                last_keep_alive=last_ka,
            )
            agent["is_stale"] = True
        else:
            db.resolve_host_status_events(aid)
            agent["is_stale"] = False

    _agent_state["agents"] = agents
    _agent_state["fetched_at"] = time.time()
    return agents


async def agent_loop() -> None:
    """Agent inventory poll loop. Runs background checks on WAZUH_AGENT_POLL_SECONDS cadence."""
    logger.info("Scheduler agent_loop starting — interval=%ds", settings.wazuh_agent_poll_seconds)
    while True:
        try:
            await check_agents_inventory()
        except Exception as exc:
            logger.error("Agent background check failed — %s", exc)
        await asyncio.sleep(settings.wazuh_agent_poll_seconds)
