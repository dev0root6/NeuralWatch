"""
The core flow, shared by both pull and push fetchers:
raw alert -> normalize -> [excluded-group filter] -> enrich -> model verdict
          -> gate decision -> log -> (AI acts | human approves)

This is where the agent's actual job happens: the model reads an alert plus
the context we gathered for it, decides what to do, and — if the gate and the
safety rails both allow it — that decision is carried out without a human.

source_module flow
──────────────────
Each raw alert dict may carry a '_source_module' key injected by wazuh_client's
fetch functions (fim | malware | vulnerability | mitre | threat_hunting | generic).
pipeline.py reads it here, passes it to normalize_alert() so the full compact
dict has it, then strips it out before building the model JSON prompt (the model
never sees source_module, only the security content).
"""
import json
import logging
import time
from datetime import datetime, timezone

import actions
import db
import discord_notifier
import ollama_client
import wazuh_client
from config import settings
from decision_gate import GateDecision, evaluate

logger = logging.getLogger("neuralwatch.pipeline")

# Wazuh rule.level floor (0-15 scale) each severity name must meet to trigger
# the host-vulnerability lookup. Gated on the alert's OWN rule_level (already
# known before any model call), not on a model "first pass" — that would mean
# querying the model twice just to decide whether to enrich, which defeats
# the point of single-pass context injection.
_SEVERITY_LEVEL_FLOOR = {"info": 0, "low": 3, "medium": 7, "high": 12, "critical": 15}

# Severity name ranking (distinct from the rule_level floor above — this one
# compares the MODEL's own severity word, not Wazuh's rule_level) — used to
# decide whether a verdict clears SECOND_PASS_MIN_SEVERITY.
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _is_excluded(compact: dict) -> bool:
    """Return True if the alert matches EXCLUDED_RULE_GROUPS, EXCLUDED_RULE_IDS
    or EXCLUDED_FIM_PATHS. Group comparison is case-insensitive; rule IDs and
    paths match exactly. SCA/CIS compliance checks are excluded by default.
    This filter applies regardless of which module the alert came from.
    """
    excluded = settings.excluded_rule_groups_list  # already lowercased in config.py
    groups = compact.get("groups") or []
    if isinstance(groups, str):
        groups = [groups]
    if any(g.lower() in excluded for g in groups):
        return True
    if str(compact.get("rule_id")) in settings.excluded_rule_ids_list:
        return True
    return compact.get("fim_path") in settings.excluded_fim_paths_list


def _render_srcip_history(src_ip: str, hist: dict) -> str:
    """Turn the source-IP reputation lookup into prompt text.

    This is the context that makes autonomous blocking defensible: one failed
    SSH login is noise, the same IP failing against three hosts forty times in
    an hour is a brute-force campaign, and the model can only tell those apart
    if we hand it the count.
    """
    lines = [
        f"Source IP: {src_ip}",
        f"Alerts from this IP in the last {settings.srcip_history_window_seconds // 3600}h: "
        f"{hist['alerts_in_window']}",
        f"Distinct rules triggered: {hist['distinct_rules']}",
        f"Distinct hosts targeted: {hist['distinct_hosts']}",
    ]
    if hist.get("max_rule_level") is not None:
        lines.append(f"Highest Wazuh rule level seen from this IP: {hist['max_rule_level']}")
    if hist.get("first_seen_epoch"):
        first = datetime.fromtimestamp(hist["first_seen_epoch"], tz=timezone.utc)
        lines.append(f"First seen: {first.isoformat()}")
    if hist.get("already_blocked"):
        lines.append(
            f"NOTE: this IP is already blocked (blocked {hist['previous_block_count']}x before)."
        )
    if hist.get("recent_descriptions"):
        lines.append("Recent alerts from this IP:")
        lines.extend(f"  - {d}" for d in hist["recent_descriptions"])
    return "--- Source IP History ---\n" + "\n".join(lines)


async def _build_enrichment_context(compact: dict, agent_id: str | None, src_ip: str | None) -> str:
    """Best-effort RAG context: Wazuh rule definition, known host
    vulnerabilities (if the alert's own rule_level clears
    VULN_LOOKUP_MIN_SEVERITY), and the source IP's recent history.
    Never raises — a failed lookup just means less context, not a blocked
    triage. Returns "" if nothing was fetched."""
    sections = []

    rule_id = compact.get("rule_id")
    if rule_id:
        try:
            rule_def = await wazuh_client.fetch_rule_definition(str(rule_id))
        except Exception as exc:
            logger.warning("Rule context lookup errored for rule_id=%s: %s", rule_id, exc)
            rule_def = None
        if rule_def:
            sections.append(
                "--- Wazuh Rule Definition ---\n" + json.dumps(rule_def, ensure_ascii=False)
            )

    if src_ip:
        try:
            hist = db.srcip_history(src_ip, time.time() - settings.srcip_history_window_seconds)
            sections.append(_render_srcip_history(src_ip, hist))
        except Exception as exc:
            logger.warning("Source IP history lookup errored for %s: %s", src_ip, exc)

    rule_level = compact.get("rule_level") or 0
    floor = _SEVERITY_LEVEL_FLOOR.get(settings.vuln_lookup_min_severity, 7)
    if agent_id and rule_level >= floor:
        try:
            vulns = await wazuh_client.fetch_host_vulnerabilities(agent_id)
        except Exception as exc:
            logger.warning("Vulnerability context lookup errored for agent_id=%s: %s", agent_id, exc)
            vulns = []
        if vulns:
            sections.append(
                "--- Known Host Vulnerabilities ---\n" + json.dumps(vulns, ensure_ascii=False)
            )

    return "\n\n".join(sections)


async def _check_disagreement(compact_json: str, context: str, verdict) -> bool:
    """Re-queries the model at a higher temperature for verdicts at/above
    SECOND_PASS_MIN_SEVERITY. If severity or action differs between passes,
    the first-pass verdict is flagged inconsistent — a real signal the model
    is unstable on this input.

    This is no longer surfacing-only: with DISAGREEMENT_BLOCKS_AUTONOMY on,
    a flagged verdict is disqualified from autonomous execution and routed to
    a human instead. A model that can't reproduce its own answer should not be
    firewalling anything unsupervised.

    Best-effort: a failed second call is logged and treated as "consistent"
    (no flag) rather than blocking triage — the first-pass verdict already
    stands on its own."""
    if not settings.enable_second_pass:
        return False
    floor = _SEVERITY_RANK.get(settings.second_pass_min_severity, 3)
    if _SEVERITY_RANK.get(verdict.severity, 0) < floor:
        return False

    try:
        second = await ollama_client.get_verdict(
            compact_json, context=context, temperature=settings.second_pass_temperature
        )
    except ollama_client.TriageError as e:
        logger.warning("Second-pass disagreement check failed (treating as consistent): %s", e)
        return False

    return second.severity != verdict.severity or second.action != verdict.action


def _should_suppress(rule_id: str | None, agent_id: str | None) -> bool:
    """Repeat-benign suppression: skip the model entirely for a (rule_id,
    agent_id) pair that's been triaged benign (info/low) SUPPRESSION_THRESHOLD+
    times within SUPPRESSION_WINDOW_SECONDS — UNLESS that same pair has ever
    been high/critical or produced a destructive-action verdict in the window.

    That safety check is necessarily historical, not about "this" alert — a
    suppressed alert never reaches the model, so there's no current-run
    verdict to check. Needs both rule_id and agent_id to correlate; skips
    (never suppresses) if either is missing.
    """
    if not rule_id or not agent_id:
        return False

    since = time.time() - settings.suppression_window_seconds
    history = db.rule_agent_history(str(rule_id), agent_id, since)
    if history["has_high_critical"] or history["has_destructive"]:
        return False
    return history["benign_count"] >= settings.suppression_threshold


# /api/test-alert runs synthetic alerts through this exact pipeline. Those must
# never reach a real Discord channel — an operator testing the gate should not
# be paging the team. Real ingest sources ('pull', 'push', 'scheduler') notify
# normally.
_SILENT_SOURCES = {"test"}


async def _notify_pending(event_id: int, verdict, compact_json: str, source: str) -> None:
    """Tell a human something is waiting. Uses the in-process Discord bot when
    a token is configured, and always falls back to the plain webhook — with
    no DISCORD_BOT_TOKEN set (the current state of this deployment) the bot
    path is a no-op and the webhook is the only thing that actually reaches
    anyone."""
    if source in _SILENT_SOURCES:
        logger.info("Event #%s: source=%s — suppressing Discord notification", event_id, source)
        return

    try:
        import discord_bot
        await discord_bot.post_approval_request(event_id, verdict, compact_json)
    except Exception as exc:
        logger.warning("Could not post Discord approval for #%s: %s", event_id, exc)

    try:
        await discord_notifier.notify_pending_approval(verdict=verdict, event_id=event_id)
    except Exception as exc:
        logger.warning("Approval webhook failed for #%s: %s", event_id, exc)


async def process_alert(raw_alert: dict, source: str) -> int | None:
    """Returns the event_id this alert landed at, or None if it was dropped
    before ever being persisted (excluded rule group). Callers that don't
    need the id (the poller/webhook fetchers) just ignore the return value;
    the /api/test-alert endpoint uses it to hand back the resulting row."""
    # Read source_module from raw alert BEFORE normalize_alert strips it
    source_module = raw_alert.get("_source_module", "generic")

    # normalize_alert pops the internal _-prefixed keys off the dict it's
    # given, so hand it a copy — raw_alert is persisted verbatim below and
    # should keep the fields Wazuh actually sent.
    compact = wazuh_client.normalize_alert(dict(raw_alert), source_module=source_module)

    # Drop SCA / excluded-group alerts before DB insert or triage.
    # Applies to ALL modules — compliance noise never reaches the model.
    if _is_excluded(compact):
        logger.debug(
            "Dropping alert '%s' (rule %s, groups %s) -- matches an EXCLUDED_* filter",
            compact.get("description"),
            compact.get("rule_id"),
            compact.get("groups"),
        )
        return None

    # Extract fields that are persisted / used for actions but NOT sent to the model.
    # src_ip deliberately STAYS in `compact`: the model has to see the attacker's
    # address to reason about blocking it.
    agent_id = compact.pop("agent_id", None)
    agent_name = compact.pop("agent_name", None)
    agent_ip = compact.pop("agent_ip", None)
    source_module_out = compact.pop("source_module", source_module)

    rule_id = compact.get("rule_id")
    rule_level = compact.get("rule_level")
    src_ip = compact.get("src_ip")
    compact_json = json.dumps(compact, ensure_ascii=False)

    event_id = db.insert_event(
        source=source,
        raw_alert=raw_alert,
        compact_input=compact_json,
        agent_id=agent_id,
        agent_name=agent_name,
        agent_ip=agent_ip,
        source_module=source_module_out,
        rule_id=rule_id,
        rule_level=rule_level,
        src_ip=src_ip,
    )

    if _should_suppress(rule_id, agent_id):
        logger.info(
            "Event #%s: suppressed (repeat benign rule_id=%s agent_id=%s within %ds window)",
            event_id, rule_id, agent_id, settings.suppression_window_seconds,
        )
        db.update_gate_decision(event_id, "suppressed", "repeat benign pattern")
        return event_id

    context = await _build_enrichment_context(compact, agent_id, src_ip)
    if context:
        db.update_enrichment_context(event_id, context)

    try:
        verdict = await ollama_client.get_verdict(compact_json, context=context)
    except ollama_client.TriageError as e:
        logger.error("Event #%s: triage failed -- %s", event_id, e)
        # Distinct gate_decision so dashboard shows "triage failed" badge,
        # not silently blend with pending rows.  Safety: never trigger an action.
        db.mark_triage_failed(event_id, str(e))
        return event_id

    db.update_verdict(event_id, verdict.severity, verdict.action, verdict.confidence, verdict.reasoning)

    disagreement = await _check_disagreement(compact_json, context, verdict)
    if disagreement:
        logger.warning(
            "Event #%s: two-pass disagreement — possible false positive (%s/%s pass1)",
            event_id, verdict.severity, verdict.action,
        )
        db.update_disagreement_flag(event_id, True)

    # ── High/critical Discord notification ───────────────────────────────────
    # Fires BEFORE gate decision so it always fires even if action is auto-executed.
    # Silently skips if DISCORD_ALERT_WEBHOOK_URL is empty or severity < high.
    try:
        if source not in _SILENT_SOURCES:
            await discord_notifier.notify_high_critical(
                verdict=verdict,
                agent_name=agent_name,
                agent_ip=agent_ip,
                agent_id=agent_id,
                source_module=source_module_out,
                event_id=event_id,
            )
    except Exception as exc:
        logger.warning("Discord alert webhook unexpected error for #%s: %s", event_id, exc)

    result = evaluate(
        verdict,
        rule_level=rule_level,
        disagreement=disagreement,
        target=src_ip,
    )
    db.update_gate_decision(event_id, result.value, result.reason)

    if result.decision == GateDecision.AUTO_EXECUTE:
        logger.info("Event #%s: auto-execute (%s) — %s", event_id, verdict.action, result.reason)
        outcome = await actions.execute_action(
            event_id=event_id,
            action=verdict.action,
            agent_id=agent_id,
            raw_alert=raw_alert,
            actor="ai",
        )

        if outcome.refused:
            # A rail said no after the gate said yes (rails see live state the
            # gate can't). Don't silently drop it — hand it to a human.
            logger.warning(
                "Event #%s: rail refused autonomous %s — routing to approval (%s)",
                event_id, verdict.action, outcome.detail,
            )
            db.update_gate_decision(
                event_id, GateDecision.PENDING_APPROVAL.value,
                f"safety rail refused autonomous action: {outcome.detail}",
            )
            db.mark_error(event_id, outcome.detail)
            await _notify_pending(event_id, verdict, compact_json, source)
            return event_id

        db.mark_executed(event_id, actor="ai", target=outcome.target)
        if result.autonomous and source not in _SILENT_SOURCES:
            try:
                await discord_notifier.notify_autonomous_action(
                    verdict=verdict,
                    event_id=event_id,
                    target=outcome.target,
                    agent_name=agent_name,
                    detail=outcome.detail,
                    dry_run=outcome.dry_run,
                )
            except Exception as exc:
                logger.warning("Autonomous-action webhook failed for #%s: %s", event_id, exc)
        return event_id

    logger.info(
        "Event #%s: pending approval (%s, conf=%.2f) — %s",
        event_id, verdict.action, verdict.confidence, result.reason,
    )
    await _notify_pending(event_id, verdict, compact_json, source)
    return event_id
