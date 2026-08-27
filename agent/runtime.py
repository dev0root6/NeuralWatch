"""
Runtime-mutable control plane — the kill switch.

`settings` (config.py) is the boot-time default. Anything here can be flipped
while the agent is running, via POST /api/control, and is persisted to the
runtime_state table so the flip survives a restart. That matters for a kill
switch specifically: if the model starts blocking things it shouldn't, you
want one click to stop it, and you do NOT want a process restart to quietly
re-enable autonomy behind your back.

Read autonomy state through these helpers, never off `settings` directly.
"""
import logging

import db
from config import settings

logger = logging.getLogger("neuralwatch.runtime")

_MODE_KEY = "neuralwatch_mode"
_AUTONOMY_KEY = "autonomous_actions"
_DRY_RUN_KEY = "autonomous_dry_run"

VALID_MODES = ("manual", "automate")


def _get_bool(key: str, default: bool) -> bool:
    raw = db.get_runtime_state(key)
    if raw is None:
        return default
    return raw == "1"


def get_mode() -> str:
    mode = db.get_runtime_state(_MODE_KEY) or settings.neuralwatch_mode
    return mode if mode in VALID_MODES else "manual"


def set_mode(mode: str) -> str:
    if mode not in VALID_MODES:
        raise ValueError(f"invalid mode: {mode!r} (expected one of {VALID_MODES})")
    db.set_runtime_state(_MODE_KEY, mode)
    logger.warning("Runtime mode changed to %r", mode)
    return mode


def autonomy_enabled() -> bool:
    """True only if the model is allowed to execute destructive actions with
    no human in the loop. Both this AND mode=='automate' must hold."""
    return _get_bool(_AUTONOMY_KEY, settings.autonomous_actions)


def set_autonomy(enabled: bool) -> bool:
    db.set_runtime_state(_AUTONOMY_KEY, "1" if enabled else "0")
    logger.warning("Autonomous actions %s", "ENABLED" if enabled else "DISABLED")
    return enabled


def dry_run() -> bool:
    """True = decide and record, but never actually call Wazuh Active Response."""
    return _get_bool(_DRY_RUN_KEY, settings.autonomous_dry_run)


def set_dry_run(enabled: bool) -> bool:
    db.set_runtime_state(_DRY_RUN_KEY, "1" if enabled else "0")
    logger.warning("Autonomous dry-run %s", "ON (no real actions)" if enabled else "OFF (actions are real)")
    return enabled


def snapshot() -> dict:
    """Current effective control state, for /api/stats and the dashboard."""
    return {
        "mode": get_mode(),
        "autonomy_enabled": autonomy_enabled(),
        "dry_run": dry_run(),
        "allowed_autonomous_actions": settings.autonomous_allowed_actions_list,
        "autonomous_min_confidence": settings.autonomous_min_confidence,
        "autonomous_min_rule_level": settings.autonomous_min_rule_level,
        "max_actions_per_hour": settings.autonomous_max_actions_per_hour,
    }
