"""
Talks to Wazuh — auth against the Wazuh API, queries the Wazuh Indexer
(OpenSearch) for alert documents, and normalizes them into the compact
shape the model was trained on.

Everything here goes over Tailscale to 100.69.1.3 (or whatever
WAZUH_*_URL points to) — no changes needed on the Wazuh side for pull mode.

╔══════════════════════════════════════════════════════════════════╗
║  SINGLE SOURCE OF TRUTH — CONSTRAINT                            ║
║  This module is the ONLY place in agent/ that makes outbound    ║
║  network calls to fetch alert data from Wazuh.  No other module ║
║  should query the Wazuh Indexer or Wazuh API for alerts.        ║
║  All alert ingestion MUST go through fetch_new_alerts() (pull)  ║
║  or the /webhook route which immediately calls pipeline.py      ║
║  (push) — never bypass this module.                             ║
╚══════════════════════════════════════════════════════════════════╝

Module fetch functions
──────────────────────
Each function returns raw OpenSearch _source docs in the same shape,
with one extra field injected at the top level:

  _wazuh_id      str   OpenSearch document _id — used for dedup
  _source_module str   fim | malware | vulnerability | mitre | threat_hunting | generic

These underscore-prefixed fields are internal signals stripped by
pipeline.py / normalize_alert() before building the model prompt.
"""
import asyncio
import logging
import time
from dataclasses import dataclass
from typing import Any

import httpx

from config import settings

logger = logging.getLogger("neuralwatch.wazuh")

# backend name -> (token, expires_at)
_token_cache: dict[str, tuple[str, float]] = {}

# rule_id -> (fetched_at, rule_dict | None). None is cached too (negative
# caching) so a rule the manager doesn't have isn't refetched every alert.
_rule_cache: dict[str, tuple[float, dict | None]] = {}

# Last known agent inventory, refreshed by fetch_wazuh_agents(). actions.py
# reads agent_ips() to refuse blocking a machine we're supposed to be
# protecting; scheduler/main read the snapshot so a dashboard poll doesn't
# have to hit the Wazuh API on every request.
_agent_cache: dict[str, Any] = {"fetched_at": 0.0, "agents": []}


# ──────────────────────────────────────────────────────────────────────────────
# Primary / backup SIEM selection (failover)
# ──────────────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Backend:
    name: str            # "primary" | "backup"
    indexer_url: str
    api_url: str
    user: str
    password: str
    api_user: str
    api_pass: str


def _primary() -> Backend:
    return Backend("primary", settings.wazuh_indexer_url, settings.wazuh_api_url,
                   settings.wazuh_user, settings.wazuh_pass,
                   settings.wazuh_api_user_effective, settings.wazuh_api_pass_effective)


def _backup() -> Backend | None:
    if not settings.failover_enabled:
        return None
    return Backend("backup", settings.wazuh_backup_indexer_url.rstrip("/"),
                   (settings.wazuh_backup_api_url or settings.wazuh_backup_indexer_url).rstrip("/"),
                   settings.wazuh_backup_user, settings.wazuh_backup_pass,
                   settings.wazuh_backup_api_user or settings.wazuh_backup_user,
                   settings.wazuh_backup_api_pass or settings.wazuh_backup_pass)


_failover: dict[str, Any] = {
    "active": "primary",
    "switched_at": None,         # epoch of the last switch
    "primary_down_since": None,  # epoch the primary started failing, while it is failing
    "primary_ok_streak": 0,
    "backup_ok": None,           # last probe result for the backup
    "last_probe": None,
    "switches": 0,
}


def active_backend() -> Backend:
    if _failover["active"] == "backup":
        b = _backup()
        if b:
            return b
    return _primary()


def on_backup() -> bool:
    """True while alerts come from the backup SIEM. Callers use it to pause
    Active Response: the backup can't run commands on monitored hosts."""
    return _failover["active"] == "backup" and settings.failover_enabled


def failover_status() -> dict:
    now = time.time()
    down = _failover["primary_down_since"]
    return {
        "enabled": settings.failover_enabled,
        "active": _failover["active"] if settings.failover_enabled else "primary",
        "switched_at": _failover["switched_at"],
        "primary_down_seconds": int(now - down) if down else None,
        "backup_ok": _failover["backup_ok"],
        "last_probe": _failover["last_probe"],
        "switches": _failover["switches"],
        "failover_after_seconds": settings.failover_after_seconds,
    }


async def _probe(b: Backend) -> bool:
    """Is this SIEM's indexer answering with valid credentials?"""
    try:
        async with httpx.AsyncClient(verify=settings.wazuh_verify_ssl, timeout=5.0) as client:
            resp = await client.get(f"{b.indexer_url}/_cluster/health", auth=(b.user, b.password))
            return resp.status_code == 200
    except Exception:
        return False


async def _switch(to: str, reason: str) -> None:
    _failover["active"] = to
    _failover["switched_at"] = time.time()
    _failover["switches"] += 1
    _token_cache.clear()
    # The other SIEM has its own view of the fleet; force an inventory refresh
    # instead of reasoning about hosts with the old snapshot.
    _agent_cache["fetched_at"] = 0.0
    log = logger.warning if to == "backup" else logger.info
    log("SIEM FAILOVER: now using the %s SIEM (%s)", to.upper(), reason)
    try:
        # Reload now: until this lands, the own-host rail fails closed and
        # refuses every block (correct, but it shouldn't last a sweep cycle).
        await fetch_wazuh_agents()
    except Exception as exc:
        logger.warning("Inventory refresh after failover failed: %s", exc)
    try:
        import discord_notifier
        await discord_notifier.notify_failover(to=to, reason=reason)
    except Exception as exc:  # notification is best-effort
        logger.warning("Failover notification failed: %s", exc)


async def failover_tick() -> None:
    """One health check of primary (and backup) and the switching decision."""
    primary_ok = await _probe(_primary())
    backup = _backup()
    backup_ok = await _probe(backup) if backup else False
    now = time.time()
    _failover["last_probe"] = now
    _failover["backup_ok"] = backup_ok

    if primary_ok:
        _failover["primary_down_since"] = None
        _failover["primary_ok_streak"] += 1
    else:
        _failover["primary_ok_streak"] = 0
        if _failover["primary_down_since"] is None:
            _failover["primary_down_since"] = now
            logger.warning("Primary Wazuh not answering — failover in %ss if it stays down",
                           settings.failover_after_seconds)

    if _failover["active"] == "primary":
        down = _failover["primary_down_since"]
        if down and now - down >= settings.failover_after_seconds:
            if backup_ok:
                await _switch("backup", f"primary Wazuh unreachable for {int(now - down)}s")
            else:
                logger.error("Primary Wazuh down %ds and the backup SIEM is not answering either",
                             int(now - down))
    elif _failover["primary_ok_streak"] >= settings.failback_successes:
        await _switch("primary", f"primary Wazuh healthy for {_failover['primary_ok_streak']} probes")


async def failover_loop() -> None:
    logger.info("SIEM failover armed: backup %s, switch after %ds, probe every %ds",
                settings.wazuh_backup_indexer_url, settings.failover_after_seconds,
                settings.failover_probe_seconds)
    while True:
        try:
            await failover_tick()
        except Exception as exc:
            logger.error("Failover check failed: %s", exc)
        await asyncio.sleep(settings.failover_probe_seconds)


class BackupActiveError(RuntimeError):
    """Raised instead of calling Active Response while on the backup SIEM."""


def _gt(field: str, since_epoch: float) -> dict:
    """Build an OpenSearch `range > timestamp` filter.

    since_epoch is UNIX **seconds**; OpenSearch's default date format for these
    fields is `strict_date_optional_time||epoch_millis`, so a bare number is
    read as MILLISECONDS. Passing seconds made every query resolve to a 1970
    date, which matched every document in the index — the poller re-fetched
    and re-triaged the same oldest 200 alerts on every tick, forever. Multiply
    into millis and let it parse as epoch_millis.
    """
    return {"range": {field: {"gt": int(since_epoch * 1000), "format": "epoch_millis"}}}


def agent_ips() -> set[str]:
    """IPs of every registered Wazuh agent, from the last inventory refresh.
    Used as a never-block rail — see actions.py."""
    return {a["ip"] for a in _agent_cache["agents"] if a.get("ip")}


def agent_inventory_age() -> float | None:
    """Seconds since the inventory was last refreshed, or None if it never
    has been. A failed fetch doesn't touch fetched_at, so this keeps growing
    while Wazuh is unreachable."""
    fetched_at = _agent_cache["fetched_at"]
    return time.time() - fetched_at if fetched_at else None


def agent_snapshot() -> list[dict]:
    """Last fetched agent inventory. Empty list if we've never fetched."""
    return list(_agent_cache["agents"])


async def _authenticate(backend: Backend | None = None) -> str:
    """Get (and cache) a JWT from the Wazuh API of the given (default: active)
    SIEM. Token is reused until it's close to expiry rather than
    re-authenticating on every call."""
    b = backend or active_backend()
    cached = _token_cache.get(b.name)
    if cached and time.time() < cached[1]:
        return cached[0]

    async with httpx.AsyncClient(verify=settings.wazuh_verify_ssl, timeout=15.0) as client:
        resp = await client.post(
            f"{b.api_url}/security/user/authenticate",
            auth=(b.api_user, b.api_pass),
        )
        resp.raise_for_status()
        token = resp.json()["data"]["token"]

    # Wazuh tokens last ~15min; refresh before then
    _token_cache[b.name] = (token, time.time() + 15 * 60)
    return token


async def check_wazuh_connectivity() -> bool:
    """Check connectivity to the PRIMARY Wazuh (failover state is separate,
    see failover_status()).
    Tries Indexer cluster health first, then Manager API status if needed.
    Returns True if Wazuh is reachable, False otherwise."""
    # With failover armed, failover_loop() probes the primary every few
    # seconds anyway; reuse that instead of a fresh round trip (which hangs
    # for the full timeout while Wazuh is down) on every dashboard poll.
    last = _failover["last_probe"]
    if settings.failover_enabled and last and time.time() - last < settings.failover_probe_seconds * 2:
        return _failover["primary_down_since"] is None

    try:
        async with httpx.AsyncClient(verify=settings.wazuh_verify_ssl, timeout=5.0) as client:
            resp = await client.get(
                f"{settings.wazuh_indexer_url}/_cluster/health",
                auth=(settings.wazuh_user, settings.wazuh_pass),
            )
            if resp.status_code == 200:
                return True
    except Exception:
        pass

    try:
        token = await _authenticate(_primary())
        async with httpx.AsyncClient(verify=settings.wazuh_verify_ssl, timeout=5.0) as client:
            resp = await client.get(
                f"{settings.wazuh_api_url}/agents?limit=1",
                headers={"Authorization": f"Bearer {token}"},
            )
            if resp.status_code == 200:
                return True
    except Exception:
        pass

    return False


async def fetch_wazuh_agents() -> list[dict]:
    """Query Wazuh for the monitored host inventory.
    First tries Wazuh Manager API GET /agents. If unavailable/unauthenticated,
    falls back to Wazuh Indexer wazuh-monitoring-* index.
    Returns normalized list of agent dicts."""
    agents: list[dict] = []
    b = active_backend()

    # 1. Try Wazuh Manager API GET /agents
    try:
        token = await _authenticate(b)
        async with httpx.AsyncClient(verify=settings.wazuh_verify_ssl, timeout=15.0) as client:
            resp = await client.get(
                f"{b.api_url}/agents",
                headers={"Authorization": f"Bearer {token}"},
                params={"limit": 500},
            )
            resp.raise_for_status()
            data = resp.json().get("data", {})
            items = data.get("affected_items", [])
            for item in items:
                os_info = item.get("os", {})
                os_str = (
                    os_info.get("name")
                    or os_info.get("platform")
                    or os_info.get("uname")
                    or "Unknown OS"
                )
                if isinstance(os_info, dict) and os_info.get("version"):
                    os_str = f"{os_str} {os_info.get('version')}".strip()

                agents.append({
                    "id": str(item.get("id", "")),
                    "name": item.get("name", "unknown"),
                    "ip": item.get("ip", ""),
                    "status": item.get("status", "never_connected"),
                    "os": os_str,
                    "version": item.get("version", ""),
                    "last_keep_alive": item.get("lastKeepAlive") or item.get("dateAdd"),
                })
            if agents:
                _cache_agents(agents)
                return agents
    except Exception as exc:
        logger.debug("Manager API /agents query failed or unauthorized (%s), using Indexer fallback", exc)

    # 2. Fallback: Wazuh Indexer wazuh-monitoring-* index
    try:
        async with httpx.AsyncClient(verify=settings.wazuh_verify_ssl, timeout=15.0) as client:
            query = {
                "size": 200,
                "sort": [{"timestamp": "desc"}],
            }
            resp = await client.post(
                f"{b.indexer_url}/wazuh-monitoring-*/_search",
                json=query,
                auth=(b.user, b.password),
            )
            resp.raise_for_status()
            hits = resp.json().get("hits", {}).get("hits", [])
            seen_ids = set()
            for h in hits:
                src = h.get("_source", {})
                aid = str(src.get("id", ""))
                if not aid or aid in seen_ids:
                    continue
                seen_ids.add(aid)

                os_info = src.get("os", {})
                if isinstance(os_info, dict):
                    os_str = (
                        os_info.get("name")
                        or os_info.get("platform")
                        or os_info.get("uname")
                        or "Unknown OS"
                    )
                elif isinstance(os_info, str):
                    os_str = os_info
                else:
                    os_str = "Unknown OS"

                agents.append({
                    "id": aid,
                    "name": src.get("name", "unknown"),
                    "ip": src.get("ip", ""),
                    "status": src.get("status", "never_connected"),
                    "os": os_str,
                    "version": src.get("version", ""),
                    "last_keep_alive": src.get("lastKeepAlive") or src.get("dateAdd"),
                })
    except Exception as exc:
        logger.error("Failed to fetch Wazuh agents from Indexer: %r", exc, exc_info=True)

    if agents:
        _cache_agents(agents)
    return agents


def _cache_agents(agents: list[dict]) -> None:
    _agent_cache["agents"] = agents
    _agent_cache["fetched_at"] = time.time()


# ──────────────────────────────────────────────────────────────────────────────
# RAG context lookups — used by pipeline.py to enrich the model prompt.
# Both are best-effort: any failure returns None/[] rather than raising, so a
# slow or unreachable Wazuh manager/indexer never blocks triage.
# ──────────────────────────────────────────────────────────────────────────────

async def fetch_rule_definition(rule_id: str) -> dict | None:
    """Fetch a rule's definition from the Wazuh Manager API (GET /rules),
    cached in-memory for RULE_CACHE_TTL_SECONDS.

    NOTE: field names below (mitre, details.frequency/timeframe) are taken from
    Wazuh API docs, not independently verified against a live instance — this
    was written while Tailscale access to 100.69.1.3 was down. Check a real
    GET /rules?rule_ids=<id> response and adjust field names here if they
    differ on your instance.
    """
    now = time.time()
    cached = _rule_cache.get(rule_id)
    if cached and now - cached[0] < settings.rule_cache_ttl_seconds:
        return cached[1]

    rule_def = None
    try:
        b = active_backend()
        token = await _authenticate(b)
        async with httpx.AsyncClient(verify=settings.wazuh_verify_ssl, timeout=10.0) as client:
            resp = await client.get(
                f"{b.api_url}/rules",
                headers={"Authorization": f"Bearer {token}"},
                params={"rule_ids": rule_id},
            )
            resp.raise_for_status()
            items = resp.json().get("data", {}).get("affected_items", [])
            if items:
                item = items[0]
                details = item.get("details", {}) or {}
                rule_def = {
                    "id": item.get("id"),
                    "level": item.get("level"),
                    "description": item.get("description"),
                    "groups": item.get("groups"),
                    "mitre": item.get("mitre"),
                    "is_frequency_rule": bool(details.get("frequency") or details.get("timeframe")),
                }
    except Exception as exc:
        logger.warning("Rule definition lookup failed for rule_id=%s: %s", rule_id, exc)
        rule_def = None

    _rule_cache[rule_id] = (now, rule_def)
    return rule_def


async def fetch_host_vulnerabilities(agent_id: str, size: int = 10) -> list[dict]:
    """Fetch known vulnerabilities for a host, for RAG context injection.
    Reuses the same wazuh_index_vuln / vulnerability.* / package.* field shape
    already verified in fetch_vulnerability_events() / normalize_alert() —
    just filtered to one agent instead of a time window."""
    if not agent_id:
        return []

    query = {
        "query": {"bool": {"filter": [{"term": {"agent.id": agent_id}}]}},
        "sort": [{"vulnerability.detected_at": "desc"}],
        "size": size,
    }
    try:
        hits = await _search(settings.wazuh_index_vuln, query)
    except Exception as exc:
        logger.warning("Vulnerability lookup failed for agent_id=%s: %s", agent_id, exc)
        return []

    results = []
    for h in hits:
        src = h.get("_source", {})
        vuln = src.get("vulnerability", {})
        package = src.get("package", {})
        results.append({
            "cve": vuln.get("cve") or vuln.get("id") or "unknown",
            "severity": vuln.get("severity", "unknown"),
            "package": package.get("name", "unknown"),
            "version": package.get("version", ""),
        })
    return results


# ──────────────────────────────────────────────────────────────────────────────
# Internal helpers
# ──────────────────────────────────────────────────────────────────────────────

def _inject_meta(hits: list[dict], module: str) -> list[dict]:
    """Inject _wazuh_id and _source_module into each raw source doc."""
    result = []
    for h in hits:
        src = dict(h["_source"])
        src["_wazuh_id"] = h.get("_id", "")
        src["_source_module"] = module
        result.append(src)
    return result


async def _search(index: str, query: dict) -> list[dict]:
    """Low-level search — returns raw hits list (including _id)."""
    b = active_backend()
    async with httpx.AsyncClient(verify=settings.wazuh_verify_ssl, timeout=30.0) as client:
        resp = await client.post(
            f"{b.indexer_url}/{index}/_search",
            json=query,
            auth=(b.user, b.password),
        )
        resp.raise_for_status()
        return resp.json().get("hits", {}).get("hits", [])


# ──────────────────────────────────────────────────────────────────────────────
# Generic / Threat-Hunting (existing behaviour — kept for backward compat)
# ──────────────────────────────────────────────────────────────────────────────

async def fetch_new_alerts(since_epoch: float, min_level: int = 0) -> list[dict]:
    """Query the Wazuh Indexer for alerts newer than `since_epoch`.
    Returns raw alert documents with _wazuh_id and _source_module='generic' injected.
    Used by the existing pull-mode poller."""
    query = {
        "query": {
            "bool": {
                "filter": [
                    _gt("@timestamp", since_epoch),
                    {"range": {"rule.level": {"gte": min_level}}},
                ]
            }
        },
        # Newest-first: a live attack must be triaged before stale backlog,
        # not after it. The poller advances its checkpoint to the newest
        # timestamp it sees, so descending order means the freshest alert is
        # handled first on every tick.
        "sort": [{"@timestamp": "desc"}],
        "size": 200,
    }
    hits = await _search(settings.wazuh_index_alerts, query)
    return _inject_meta(hits, "generic")


# ──────────────────────────────────────────────────────────────────────────────
# Module-specific fetch functions (used by scheduler.py)
# ──────────────────────────────────────────────────────────────────────────────

async def fetch_threat_hunting(since_epoch: float, size: int = 200) -> list[dict]:
    """General security alerts — broader than generic, no group filter.
    Overlaps with fetch_new_alerts intentionally; scheduler deduplicates."""
    query = {
        "query": {
            "bool": {
                "filter": [
                    _gt("@timestamp", since_epoch),
                    {"range": {"rule.level": {"gte": 3}}},
                ]
            }
        },
        "sort": [{"@timestamp": "asc"}],
        "size": size,
    }
    hits = await _search(settings.wazuh_index_alerts, query)
    return _inject_meta(hits, "threat_hunting")


async def fetch_fim_events(since_epoch: float, size: int = 200) -> list[dict]:
    """FIM (File Integrity Monitoring) — syscheck rule group.
    Wazuh ≥ 4.3 writes FIM events into wazuh-alerts-* with rule.groups containing
    'syscheck'. If your instance uses a separate wazuh-fim-* index, set
    WAZUH_INDEX_ALERTS to that pattern."""
    query = {
        "query": {
            "bool": {
                "filter": [
                    _gt("@timestamp", since_epoch),
                    {"terms": {"rule.groups": ["syscheck"]}},
                ]
            }
        },
        "sort": [{"@timestamp": "asc"}],
        "size": size,
    }
    hits = await _search(settings.wazuh_index_alerts, query)
    return _inject_meta(hits, "fim")


async def fetch_malware_events(since_epoch: float, size: int = 200) -> list[dict]:
    """Malware Detection — rootcheck / malware-tagged rule groups."""
    query = {
        "query": {
            "bool": {
                "filter": [
                    _gt("@timestamp", since_epoch),
                ],
                "should": [
                    {"terms": {"rule.groups": ["rootcheck", "malware", "trojans", "virus"]}},
                    {"wildcard": {"rule.description": "*malware*"}},
                    {"wildcard": {"rule.description": "*rootkit*"}},
                ],
                "minimum_should_match": 1,
            }
        },
        "sort": [{"@timestamp": "asc"}],
        "size": size,
    }
    hits = await _search(settings.wazuh_index_alerts, query)
    return _inject_meta(hits, "malware")


async def fetch_vulnerability_events(since_epoch: float, size: int = 200) -> list[dict]:
    """Vulnerability Detection — queries wazuh-states-vulnerabilities-* index.
    VD documents use vulnerability.detected_at for timestamp and sorting."""
    query = {
        "query": {
            "bool": {
                "filter": [
                    _gt("vulnerability.detected_at", since_epoch),
                ]
            }
        },
        "sort": [{"vulnerability.detected_at": "asc"}],
        "size": size,
    }
    hits = await _search(settings.wazuh_index_vuln, query)
    return _inject_meta(hits, "vulnerability")


async def fetch_mitre_alerts(since_epoch: float, size: int = 200) -> list[dict]:
    """MITRE ATT&CK — alerts with rule.mitre.id populated.
    Wazuh attaches rule.mitre.id / rule.mitre.tactic when a rule maps to a
    MITRE technique."""
    query = {
        "query": {
            "bool": {
                "filter": [
                    _gt("@timestamp", since_epoch),
                    {"exists": {"field": "rule.mitre.id"}},
                ]
            }
        },
        "sort": [{"@timestamp": "asc"}],
        "size": size,
    }
    hits = await _search(settings.wazuh_index_alerts, query)
    return _inject_meta(hits, "mitre")



# ──────────────────────────────────────────────────────────────────────────────
# Normalization
# ──────────────────────────────────────────────────────────────────────────────

# Places Wazuh puts the attacker's IP, in priority order. sshd/pam brute-force
# rules populate data.srcip; some decoders use data.src_ip; Windows security
# events bury it in data.win.eventdata.ipAddress. Checked in this order so the
# most reliable field wins.
_SRC_IP_PATHS = (
    ("data", "srcip"),
    ("data", "src_ip"),
    ("data", "win", "eventdata", "ipAddress"),
    ("data", "aws", "sourceIPAddress"),
)


def extract_src_ip(alert: dict) -> str | None:
    """Pull the source/attacker IP out of a raw Wazuh alert, or None.

    Single source of truth — the containment path (actions.py) and the model
    prompt (normalize_alert) must agree on what "the IP" is, or the model
    could reason about one address while we firewall a different one.
    """
    for path in _SRC_IP_PATHS:
        node: object = alert
        for key in path:
            if not isinstance(node, dict):
                node = None
                break
            node = node.get(key)
        if isinstance(node, str) and node.strip():
            return node.strip()
    return None


def normalize_alert(alert: dict, source_module: str = "generic") -> dict:
    """Produce the compact shape used in triage_dataset.jsonl.

    Handles two raw document shapes:
    - Standard alerts (rule.* fields present) — generic/fim/malware/mitre/threat_hunting
    - Vulnerability state docs (no rule.*) — vulnerability module

    The source_module param is preserved in the output dict so pipeline.py can
    persist it to the DB. It is stripped from the model JSON prompt (like
    agent_id) so the model never sees it.

    agent_id is the Wazuh-assigned agent identifier (e.g. "001").  It is
    kept separate from the compact JSON sent to the model (not in the prompt)
    but is returned in this dict so pipeline.py can persist it and pass it
    to trigger_active_response() unambiguously.
    """
    # Strip internal scheduler metadata before normalizing
    source_module = alert.pop("_source_module", source_module)
    alert.pop("_wazuh_id", None)  # already consumed by scheduler for dedup

    rule = alert.get("rule", {})
    agent = alert.get("agent", {})

    # Vulnerability state docs lack rule.* — adapt their fields
    if source_module == "vulnerability":
        vuln = alert.get("vulnerability", {})
        package = alert.get("package", {})
        return {
            "source_module": source_module,
            "timestamp": vuln.get("detected_at") or alert.get("@timestamp"),
            "agent_id": agent.get("id"),
            "agent_name": agent.get("name"),
            "agent_ip": agent.get("ip"),
            "rule_id": None,
            "rule_level": None,
            "src_ip": None,
            "dst_port": None,
            "description": (
                f"Vulnerability {vuln.get('cve', 'unknown')} in "
                f"{package.get('name', 'unknown')} {package.get('version', '')} — "
                f"severity: {vuln.get('severity', 'unknown')}"
            ),
            "groups": ["vulnerability-detector"],
            "full_log": "",
        }

    # Standard alert shape
    mitre = rule.get("mitre", {}) or {}
    mitre_ids = mitre.get("id", []) or []
    mitre_suffix = ""
    if mitre_ids:
        mitre_suffix = f" [MITRE {', '.join(mitre_ids[:3])}]"

    return {
        "source_module": source_module,
        "timestamp": alert.get("@timestamp"),
        "agent_id": agent.get("id"),
        "agent_name": agent.get("name"),
        "agent_ip": agent.get("ip"),
        "rule_id": rule.get("id"),
        "rule_level": rule.get("level"),
        # The attacker's IP. The model needs this to reason about containment
        # at all — "block_ip" is meaningless without knowing which IP — and
        # pipeline.py persists it so we can build a reputation history per IP.
        "src_ip": extract_src_ip(alert),
        "dst_port": (alert.get("data") or {}).get("dstport"),
        "description": (rule.get("description") or "") + mitre_suffix,
        "groups": rule.get("groups"),
        "fim_path": (alert.get("syscheck") or {}).get("path"),
        "full_log": (alert.get("full_log") or "")[:400],
    }


async def trigger_active_response(
    agent_id: str, command: str, arguments: list[str] | None = None, alert: dict | None = None
) -> None:
    """Calls Wazuh's Active Response API (PUT /active-response) to run a
    command on an agent. Only called from actions.execute_action(), which
    runs it for human approvals and gated autonomous verdicts alike (see
    decision_gate.py and the rails in actions.py).

    Verified against the live Manager API's actual source
    (api/models/active_response_model.py + active_response_controller.py):
    `agents_list` is a QUERY param, not a body field — an earlier version of
    this stub had it in the body, which would have silently done nothing.
    `alert` is passed through to the AR script mostly as-is; for
    firewall-drop it needs `data.srcip` present to know what to block."""
    if on_backup():
        # actions.py checks first; this is the backstop so nothing sends a
        # containment command to a SIEM that can't carry it out.
        raise BackupActiveError("on the backup SIEM: Active Response is paused until Wazuh is back")
    b = _primary()
    token = await _authenticate(b)
    async with httpx.AsyncClient(verify=settings.wazuh_verify_ssl, timeout=15.0) as client:
        resp = await client.put(
            f"{b.api_url}/active-response",
            headers={"Authorization": f"Bearer {token}"},
            params={"agents_list": agent_id},
            json={"command": command, "arguments": arguments or [], "alert": alert or {}},
        )
        resp.raise_for_status()
        logger.info(f"Active response triggered: {command} on {agent_id}")
