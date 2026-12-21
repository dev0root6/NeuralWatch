"""
discord_notifier.py — one-way outbound Discord webhooks.

Three notifications, all plain httpx POSTs — no discord.py needed:

  notify_high_critical    high/critical verdicts    -> DISCORD_ALERT_WEBHOOK_URL
  notify_autonomous_action the AI acted by itself   -> DISCORD_ALERT_WEBHOOK_URL
                                                       (falls back to DISCORD_WEBHOOK_URL)
  notify_pending_approval  something needs a human  -> DISCORD_WEBHOOK_URL

Every one returns immediately if its URL is unset, so they are always safe to
call unconditionally from pipeline.py. The autonomous-action notice is the
important one: if the model is going to firewall an IP without asking, you
should find out at the moment it happens, not next time you open the
dashboard.
"""
import logging
from datetime import datetime, timezone

import httpx

from config import settings

logger = logging.getLogger("neuralwatch.discord_notifier")

# Embed colors
_COLOR_CRITICAL = 0xE5484D  # red
_COLOR_HIGH = 0xE8A33D      # amber
_COLOR_ACTION = 0x7C6AF7    # violet — the AI did something
_COLOR_PENDING = 0x3D9BE9   # blue — waiting on a human

# Human-readable module labels for the embed
_MODULE_LABELS = {
    "fim": "FIM — File Integrity",
    "malware": "Malware Detection",
    "vulnerability": "Vulnerability Detection",
    "mitre": "MITRE ATT&CK",
    "threat_hunting": "Threat Hunting",
    "generic": "General Alerts",
}


async def notify_high_critical(
    *,
    verdict,            # ollama_client.Verdict
    agent_name: str | None,
    agent_ip: str | None,
    agent_id: str | None,
    source_module: str,
    event_id: int,
) -> None:
    """Post a Discord webhook embed for high/critical verdicts.

    Silently skips if:
    - severity is not 'high' or 'critical'
    - DISCORD_ALERT_WEBHOOK_URL is not configured
    Never raises — any HTTP failure is logged as a warning only.
    """
    if verdict.severity not in ("high", "critical"):
        return

    url = settings.discord_alert_webhook_url
    if not url:
        logger.debug("DISCORD_ALERT_WEBHOOK_URL not set — skipping high/critical notification")
        return

    color = _COLOR_CRITICAL if verdict.severity == "critical" else _COLOR_HIGH
    module_label = _MODULE_LABELS.get(source_module, source_module)
    ts = datetime.now(tz=timezone.utc).isoformat()

    agent_parts = [p for p in [agent_name, agent_ip] if p]
    agent_display = " · ".join(agent_parts) if agent_parts else "unknown"
    if agent_id:
        agent_display += f" (id:{agent_id})"

    embed = {
        "title": f"⚠️ NeuralWatch — {verdict.severity.upper()} severity (event #{event_id})",
        "color": color,
        "timestamp": ts,
        "fields": [
            {"name": "Severity",   "value": verdict.severity,                     "inline": True},
            {"name": "Action",     "value": verdict.action,                        "inline": True},
            {"name": "Confidence", "value": f"{verdict.confidence:.2f}",           "inline": True},
            {"name": "Module",     "value": module_label,                          "inline": True},
            {"name": "Agent",      "value": agent_display,                         "inline": True},
            {"name": "Event ID",   "value": str(event_id),                         "inline": True},
            {"name": "Reasoning",  "value": verdict.reasoning[:1024],              "inline": False},
        ],
        "footer": {"text": "NeuralWatch · high/critical alert"},
    }

    await _post(url, embed, f"high/critical event #{event_id}")


async def notify_autonomous_action(
    *,
    verdict,
    event_id: int,
    target: str | None,
    agent_name: str | None,
    detail: str,
    dry_run: bool,
) -> None:
    """Announce that the AI carried out a containment action on its own.

    Prefers the dedicated alert webhook, falls back to the general one — an
    unattended block is the last thing that should go unannounced because a
    URL was left empty.
    """
    url = settings.discord_alert_webhook_url or settings.discord_webhook_url
    if not url:
        logger.debug("No Discord webhook configured — skipping autonomous-action notification")
        return

    prefix = "DRY RUN — would have" if dry_run else "AI executed"
    embed = {
        "title": f"🤖 NeuralWatch — {prefix} {verdict.action} (event #{event_id})",
        "color": _COLOR_ACTION,
        "timestamp": datetime.now(tz=timezone.utc).isoformat(),
        "fields": [
            {"name": "Action",     "value": verdict.action,               "inline": True},
            {"name": "Target",     "value": target or "—",                "inline": True},
            {"name": "Confidence", "value": f"{verdict.confidence:.2f}",  "inline": True},
            {"name": "Severity",   "value": verdict.severity,             "inline": True},
            {"name": "Host",       "value": agent_name or "unknown",      "inline": True},
            {"name": "Mode",       "value": "dry run" if dry_run else "live", "inline": True},
            {"name": "Model reasoning", "value": verdict.reasoning[:1024], "inline": False},
            {"name": "Result",     "value": detail[:1024],                "inline": False},
        ],
        "footer": {"text": "NeuralWatch · autonomous response — no human approved this"},
    }
    await _post(url, embed, f"autonomous action on event #{event_id}")


async def notify_pending_approval(*, verdict, event_id: int) -> None:
    """Nudge a human that a verdict is queued. Only fires for actions that
    would actually do something — nobody needs a ping because a 'monitor'
    verdict is waiting."""
    if verdict.action not in settings.destructive_actions_list:
        return

    url = settings.discord_webhook_url
    if not url:
        return

    embed = {
        "title": f"⏸️ NeuralWatch — approval needed (event #{event_id})",
        "color": _COLOR_PENDING,
        "timestamp": datetime.now(tz=timezone.utc).isoformat(),
        "fields": [
            {"name": "Proposed action", "value": verdict.action,              "inline": True},
            {"name": "Severity",        "value": verdict.severity,            "inline": True},
            {"name": "Confidence",      "value": f"{verdict.confidence:.2f}", "inline": True},
            {"name": "Reasoning",       "value": verdict.reasoning[:1024],    "inline": False},
        ],
        "footer": {"text": "NeuralWatch · approve or deny in the dashboard"},
    }
    await _post(url, embed, f"pending approval for event #{event_id}")


async def notify_failover(*, to: str, reason: str) -> None:
    """Tell the team NeuralWatch changed SIEMs. Going to the backup matters:
    detection continues, but containment is paused until Wazuh returns."""
    url = settings.discord_alert_webhook_url or settings.discord_webhook_url
    if not url:
        return
    backup = to == "backup"
    embed = {
        "title": "🛟 NeuralWatch — switched to the BACKUP SIEM" if backup
                 else "✅ NeuralWatch — back on primary Wazuh",
        "description": (
            f"{reason}.\nDetection continues from syslog. Active Response is paused: "
            "block verdicts wait for a human until Wazuh is back." if backup
            else f"{reason}. Active Response is available again."
        ),
        "color": 0xE0A33C if backup else 0x3DDC97,
        "timestamp": datetime.now(tz=timezone.utc).isoformat(),
        "footer": {"text": "NeuralWatch · SIEM failover"},
    }
    await _post(url, embed, f"failover to {to}")


async def _post(url: str, embed: dict, what: str) -> None:
    """POST one embed. Never raises — a dead webhook must not break triage."""
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(url, json={"embeds": [embed]})
            resp.raise_for_status()
            logger.info("Discord webhook fired: %s", what)
    except Exception as exc:
        logger.warning("Discord webhook failed (%s): %s", what, exc)
