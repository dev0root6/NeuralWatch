"""
The one place an action is ever carried out.

Every route into containment funnels through execute_action():
  - the AI path        (pipeline.py, gate decided auto_execute)
  - the dashboard path (main.py  POST /api/approve)
  - the Discord path   (discord_bot.py approve button)

Before this existed the Discord button called mark_executed() and reported
"Approved and executed" without ever contacting Wazuh, while the dashboard
did the real thing — two surfaces, two behaviours, and the wrong one lied.
Anything that wants to act imports this module.

Safety rails
────────────
Rails run at EXECUTION time, not gate time, because they need live state
(the agent inventory, the block ledger, the hourly action budget). A verdict
the gate approved can still be refused here — that refusal is recorded in the
actions table and the event falls back to pending_approval so a human sees it.

Rails apply to the AI path and, for the never-block list, to humans too: if
firewalling your own Tailscale range would cut you off from the box, it should
not matter who clicked the button.
"""
import ipaddress
import json
import logging
import time
from dataclasses import dataclass

import db
import runtime
import wazuh_client
from config import settings

logger = logging.getLogger("neuralwatch.actions")

# Only action -> AR command mapping that exists on this Wazuh instance
# (checked live via GET /manager/configuration?section=command).
# isolate_host has no stock equivalent — deliberately absent, not a bug.
AR_COMMAND_MAP = {"block_ip": "firewall-drop"}

# Verdicts that are decisions, not interventions. Nothing to run on a host.
NON_EXECUTING_ACTIONS = {"none", "monitor", "investigate"}


@dataclass
class ActionResult:
    status: str          # executed | dry_run | refused | failed | noop
    detail: str
    target: str | None = None
    dry_run: bool = False

    @property
    def executed(self) -> bool:
        """True if the event should be considered acted-on. dry_run counts —
        the decision was made and logged; only the Wazuh call was withheld."""
        return self.status in ("executed", "dry_run", "noop")

    @property
    def refused(self) -> bool:
        return self.status in ("refused", "failed")

    def as_dict(self) -> dict:
        return {
            "status": self.status,
            "detail": self.detail,
            "target": self.target,
            "dry_run": self.dry_run,
            "executed": self.executed,
        }


# ── Rails ─────────────────────────────────────────────────────────────────────

def _in_never_block(ip: str) -> str | None:
    """Refusal reason if this IP sits in a protected range, else None."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return f"{ip!r} is not a valid IP address"

    for cidr in settings.never_block_cidrs_list:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            logger.warning("Skipping malformed entry in NEVER_BLOCK_CIDRS: %r", cidr)
            continue
        if addr.version == net.version and addr in net:
            return f"{ip} is inside protected range {cidr} (NEVER_BLOCK_CIDRS)"
    return None


def _is_own_agent(ip: str) -> str | None:
    if not settings.never_block_agent_ips:
        return None
    # An empty or stale inventory would make this rail pass everything —
    # refuse instead, since we can't tell whether `ip` is one of ours.
    age = wazuh_client.agent_inventory_age()
    max_age = settings.wazuh_agent_poll_seconds * 5
    if age is None:
        return "Wazuh agent inventory not loaded yet — can't rule out blocking a monitored host"
    if age > max_age:
        return (f"Wazuh agent inventory is {int(age)}s old (limit {max_age}s) — "
                "can't rule out blocking a monitored host")
    if ip in wazuh_client.agent_ips():
        return f"{ip} belongs to a registered Wazuh agent — refusing to firewall a monitored host"
    return None


def _rate_limited() -> str | None:
    """Circuit breaker on AI-initiated actions. A model that starts blocking
    everything gets one hour's budget, then falls back to human approval."""
    limit = settings.autonomous_max_actions_per_hour
    used = db.count_executed_actions_since(time.time() - 3600, actor="ai")
    if used >= limit:
        return f"AI action rate limit reached ({used}/{limit} in the last hour)"
    return None


def _in_cooldown(ip: str) -> str | None:
    existing = db.get_ip_block(ip)
    if not existing or not existing.get("active"):
        return None
    age = time.time() - (existing.get("last_blocked_at") or 0)
    if age < settings.block_cooldown_seconds:
        return (
            f"{ip} was already blocked {int(age)}s ago "
            f"(cooldown {settings.block_cooldown_seconds}s)"
        )
    return None


def check_block_rails(ip: str | None, actor: str) -> str | None:
    """Every reason we might refuse to block `ip`, or None to proceed.
    Order matters: the cheap, always-fatal checks come first."""
    if not ip:
        return "no source IP on this alert — nothing to block"

    for check in (_in_never_block, _is_own_agent):
        reason = check(ip)
        if reason:
            return reason

    if actor == "ai":
        reason = _rate_limited()
        if reason:
            return reason

    return None


# ── Execution ─────────────────────────────────────────────────────────────────

async def execute_action(
    event_id: int,
    action: str | None,
    agent_id: str | None,
    raw_alert: dict,
    actor: str,
) -> ActionResult:
    """Carry out `action` for `event_id`. `actor` is 'ai' or 'human'.

    Never raises — every outcome comes back as an ActionResult and is written
    to the actions ledger, including refusals. Callers decide what to do with
    a refusal (the AI path re-routes the event to human approval).
    """
    action = action or "none"

    if action in NON_EXECUTING_ACTIONS:
        detail = f"'{action}' requires no intervention on the host"
        db.log_action(event_id, actor, action, "noop", detail=detail, agent_id=agent_id)
        return ActionResult(status="noop", detail=detail)

    command = AR_COMMAND_MAP.get(action)
    if not command:
        detail = f"no Active Response command configured for action={action}"
        db.log_action(event_id, actor, action, "refused", detail=detail, agent_id=agent_id)
        logger.warning("Event #%s: %s", event_id, detail)
        return ActionResult(status="refused", detail=detail)

    target = wazuh_client.extract_src_ip(raw_alert) if action == "block_ip" else agent_id

    reason = check_block_rails(target, actor) if action == "block_ip" else None
    if reason:
        db.log_action(event_id, actor, action, "refused", target=target,
                      agent_id=agent_id, detail=reason)
        logger.warning("Event #%s: refusing %s — %s", event_id, action, reason)
        return ActionResult(status="refused", detail=reason, target=target)

    # Cooldown is a skip, not a refusal — the IP is already contained, so the
    # outcome the verdict wanted is already true.
    if action == "block_ip":
        cooling = _in_cooldown(target)
        if cooling:
            db.log_action(event_id, actor, action, "skipped", target=target,
                          agent_id=agent_id, detail=cooling)
            logger.info("Event #%s: %s", event_id, cooling)
            return ActionResult(status="noop", detail=cooling, target=target)

    if not agent_id:
        detail = "no Wazuh agent id on this event — Active Response needs an agent to run on"
        db.log_action(event_id, actor, action, "refused", target=target, detail=detail)
        return ActionResult(status="refused", detail=detail, target=target)

    # Dry-run is a property of the deployment, not of who clicked. It means
    # "this install is not armed" — so it suppresses the real Wazuh call for
    # human approvals too. Scoping it to actor=='ai' made a human approval
    # fire a live Active Response while the dashboard still said dry run.
    dry = runtime.dry_run()
    if dry:
        detail = (f"DRY RUN — would have run {command} on agent {agent_id} "
                  f"against {target} (actor={actor})")
        db.log_action(event_id, actor, action, "dry_run", target=target,
                      agent_id=agent_id, detail=detail)
        db.record_ip_block(target, agent_id, event_id, actor, dry_run=True)
        logger.warning("Event #%s: %s", event_id, detail)
        return ActionResult(status="dry_run", detail=detail, target=target, dry_run=True)

    # firewall-drop only reads data.srcip. extract_src_ip() also accepts
    # data.src_ip, Windows ipAddress and AWS sourceIPAddress, so without this
    # those alerts would "execute" with nothing for the agent to block.
    ar_alert = raw_alert
    if action == "block_ip":
        data = raw_alert.get("data") if isinstance(raw_alert.get("data"), dict) else {}
        ar_alert = {**raw_alert, "data": {**data, "srcip": target}}

    # On the backup SIEM there is nothing that can carry the command out.
    # Refuse rather than "fail": for the AI path, a refusal routes the event
    # to a human, who can approve it once Wazuh is back.
    if wazuh_client.on_backup():
        detail = ("Wazuh is down and NeuralWatch is on the backup SIEM, which can't run "
                  "Active Response — containment paused until Wazuh returns")
        db.log_action(event_id, actor, action, "refused", target=target,
                      agent_id=agent_id, detail=detail)
        logger.warning("Event #%s: %s", event_id, detail)
        return ActionResult(status="refused", detail=detail, target=target)

    try:
        await wazuh_client.trigger_active_response(agent_id, command, [], ar_alert)
    except Exception as exc:
        detail = f"Active Response call failed: {exc}"
        db.log_action(event_id, actor, action, "failed", target=target,
                      agent_id=agent_id, detail=detail)
        logger.error("Event #%s: %s", event_id, detail)
        return ActionResult(status="failed", detail=detail, target=target)

    detail = f"{command} executed on agent {agent_id} against {target}"
    db.log_action(event_id, actor, action, "executed", target=target,
                  agent_id=agent_id, detail=detail)
    if action == "block_ip":
        db.record_ip_block(target, agent_id, event_id, actor, dry_run=False)
    logger.warning("Event #%s: %s (actor=%s)", event_id, detail, actor)
    return ActionResult(status="executed", detail=detail, target=target)


def release_ip(ip: str) -> bool:
    """Clear an IP from our block ledger so the cooldown lifts and the
    dashboard stops showing it as contained.

    This does NOT push an unblock to Wazuh. Wazuh's stock firewall-drop is
    configured with a <timeout>, so the iptables/pf rule expires on the agent
    by itself; there is no verified 'undo' call on the Active Response API to
    make here, and inventing one would be worse than saying so. If you run
    firewall-drop with no timeout, remove the rule on the agent directly.
    """
    return db.deactivate_ip_block(ip)


# ── Human approval ────────────────────────────────────────────────────────────
# Shared by the dashboard (POST /api/approve) and the Discord button, so the
# two surfaces can't drift apart again.

class ApprovalError(Exception):
    """Raised when an event isn't in a state that can be approved or denied."""


def _load_pending(event_id: int) -> dict:
    event = db.get_event(event_id)
    if event is None:
        raise ApprovalError(f"event {event_id} does not exist")
    if event.get("human_decision"):
        raise ApprovalError(
            f"event {event_id} was already {event['human_decision']} — refusing to decide it twice"
        )
    if event.get("gate_decision") != "pending_approval":
        raise ApprovalError(
            f"event {event_id} is '{event.get('gate_decision')}', not awaiting approval"
        )
    return event


async def approve_event(event_id: int, actor: str = "human") -> dict:
    """Approve a queued verdict and carry out its action for real.

    Validates state first: a nonexistent id, an already-decided event, or one
    that was never pending is rejected instead of being marked executed. The
    old endpoint wrote 'approved' before it even looked the event up, so
    POSTing a garbage id came back {"executed": true}.
    """
    event = _load_pending(event_id)
    # Keep the verdict in the queue rather than burning the approval on a
    # command nothing can execute right now (dry run still records normally).
    if (wazuh_client.on_backup() and not runtime.dry_run()
            and (event.get("action") or "none") in AR_COMMAND_MAP):
        raise ApprovalError(
            "Wazuh is down and NeuralWatch is running on the backup SIEM, which can't "
            "run Active Response. This stays in the queue: approve it again once Wazuh is back."
        )
    db.update_human_decision(event_id, "approved")

    try:
        raw_alert = json.loads(event["raw_alert"] or "{}")
    except json.JSONDecodeError:
        raw_alert = {}

    result = await execute_action(
        event_id=event_id,
        action=event.get("action"),
        agent_id=event.get("agent_id"),
        raw_alert=raw_alert,
        actor=actor,
    )

    if result.executed:
        db.mark_executed(event_id, actor=actor, target=result.target)
    else:
        db.mark_error(event_id, result.detail)

    return {"status": "approved", "event_id": event_id, **result.as_dict()}


def deny_event(event_id: int, actor: str = "human") -> dict:
    """Deny a queued verdict. Recorded as a confirmed false positive and
    exported as negative training data by /api/export-feedback."""
    event = _load_pending(event_id)
    db.update_human_decision(event_id, "denied")
    db.log_action(
        event_id, actor, event.get("action") or "none", "refused",
        target=event.get("src_ip"), agent_id=event.get("agent_id"),
        detail="denied by human review",
    )
    return {"status": "denied", "event_id": event_id, "executed": False}
