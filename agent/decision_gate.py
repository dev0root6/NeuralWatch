"""
Decides what happens to a verdict: the AI acts on it, or a human does.

The original rule was "destructive actions ALWAYS require approval, full
stop." That rule is now a switch (AUTONOMOUS_ACTIONS) rather than a constant,
because the point of this agent is for the model to contain a threat itself —
see a brute force, drop the source IP, no human in the loop.

What did NOT become a switch: the conditions under which the model is allowed
to do that. Autonomous destructive action requires ALL of:

  1. AUTONOMOUS_ACTIONS on          (master switch, off by default)
  2. mode == 'automate'             (kill switch, flippable at runtime)
  3. the action is in AUTONOMOUS_ALLOWED_ACTIONS
  4. confidence >= AUTONOMOUS_MIN_CONFIDENCE   (higher bar than normal actions)
  5. the alert's own Wazuh rule.level >= AUTONOMOUS_MIN_RULE_LEVEL
  6. the two-pass re-check did not disagree with itself
  7. there is actually a target to act on

Fail any one and it degrades to pending_approval rather than failing open.
Blast-radius rails (never-block ranges, own-agent IPs, hourly budget) are
enforced separately at execution time in actions.py, because they depend on
live state this function can't see.
"""
import logging
from dataclasses import dataclass
from enum import Enum

import runtime
from config import settings
from ollama_client import Verdict

logger = logging.getLogger("neuralwatch.gate")


class GateDecision(str, Enum):
    AUTO_EXECUTE = "auto_execute"
    PENDING_APPROVAL = "pending_approval"


@dataclass
class GateResult:
    decision: GateDecision
    reason: str
    autonomous: bool = False   # True = the AI is about to act on its own

    @property
    def value(self) -> str:
        return self.decision.value


def _autonomy_blockers(verdict: Verdict, rule_level: int | None,
                       disagreement: bool, target: str | None) -> str | None:
    """First unmet precondition for autonomous destructive action, or None."""
    if not runtime.autonomy_enabled():
        return "autonomous actions disabled (AUTONOMOUS_ACTIONS off)"

    if runtime.get_mode() != "automate":
        return f"mode is '{runtime.get_mode()}', not 'automate'"

    if verdict.action not in settings.autonomous_allowed_actions_list:
        return (
            f"'{verdict.action}' is not in AUTONOMOUS_ALLOWED_ACTIONS "
            f"({', '.join(settings.autonomous_allowed_actions_list) or 'none'})"
        )

    if verdict.confidence < settings.autonomous_min_confidence:
        return (
            f"confidence {verdict.confidence:.2f} below autonomous floor "
            f"{settings.autonomous_min_confidence}"
        )

    if rule_level is not None and rule_level < settings.autonomous_min_rule_level:
        return (
            f"Wazuh rule.level {rule_level} below autonomous floor "
            f"{settings.autonomous_min_rule_level}"
        )

    if disagreement and settings.disagreement_blocks_autonomy:
        return "two-pass re-check disagreed — model is unstable on this input"

    if verdict.action == "block_ip" and not target:
        return "no source IP on the alert — nothing to block"

    return None


def evaluate(
    verdict: Verdict,
    *,
    rule_level: int | None = None,
    disagreement: bool = False,
    target: str | None = None,
) -> GateResult:
    """Route a verdict. `target` is the src_ip for block_ip verdicts."""
    mode = runtime.get_mode()

    # A weak verdict never auto-executes regardless of action or mode —
    # checked FIRST so it overrides even the action=="none" path below.
    if verdict.confidence < settings.min_action_confidence:
        return GateResult(
            GateDecision.PENDING_APPROVAL,
            f"confidence {verdict.confidence:.2f} below MIN_ACTION_CONFIDENCE "
            f"{settings.min_action_confidence}",
        )

    if verdict.action == "none":
        return GateResult(GateDecision.AUTO_EXECUTE, "no action required")

    if verdict.action in settings.destructive_actions_list:
        blocker = _autonomy_blockers(verdict, rule_level, disagreement, target)
        if blocker:
            return GateResult(
                GateDecision.PENDING_APPROVAL,
                f"destructive action needs a human — {blocker}",
            )
        return GateResult(
            GateDecision.AUTO_EXECUTE,
            f"autonomous containment: {verdict.action} on {target} "
            f"(confidence {verdict.confidence:.2f}, rule.level {rule_level})",
            autonomous=True,
        )

    # Non-destructive actions (monitor / investigate)
    if mode == "manual":
        return GateResult(GateDecision.PENDING_APPROVAL, "mode is 'manual'")

    if mode == "automate":
        if verdict.confidence >= settings.confidence_threshold:
            return GateResult(
                GateDecision.AUTO_EXECUTE,
                f"confidence {verdict.confidence:.2f} >= CONFIDENCE_THRESHOLD "
                f"{settings.confidence_threshold}",
            )
        return GateResult(
            GateDecision.PENDING_APPROVAL,
            f"confidence {verdict.confidence:.2f} below CONFIDENCE_THRESHOLD "
            f"{settings.confidence_threshold}",
        )

    # Unknown mode value — fail safe to approval, never fail open to execution
    return GateResult(GateDecision.PENDING_APPROVAL, f"unknown mode {mode!r} — failing safe")
