"""
Pull-mode fetcher: polls the Wazuh Indexer on a fixed interval, tracking
a timestamp checkpoint so it never re-processes the same alert twice.

Deduplication against the scheduler's module scans
────────────────────────────────────────────────────
This module registers every processed alert's ID into scheduler._seen_ids.
The scheduler does the same, so alerts fetched by both paths are only
processed once — whichever sees it first wins.
"""
import asyncio
import logging
import time

import scheduler
import wazuh_client
from config import settings
from pipeline import process_alert

logger = logging.getLogger("neuralwatch.poller")

_checkpoint_file = ".poller_checkpoint"


def _load_checkpoint() -> float:
    try:
        with open(_checkpoint_file) as f:
            saved = float(f.read().strip())
    except (FileNotFoundError, ValueError):
        return time.time()  # first run: start from now, don't replay history

    # Real-time guard: a checkpoint from well before this restart would make
    # the poller replay the whole gap oldest-first, burying today's alerts
    # behind weeks of history at ~one model call every few tens of seconds.
    # Fast-forward so we start near the live edge instead. POLLER_MAX_BACKLOG_
    # SECONDS=0 disables this and keeps the old full-replay behaviour.
    max_backlog = settings.poller_max_backlog_seconds
    if max_backlog > 0:
        floor = time.time() - max_backlog
        if saved < floor:
            logger.warning(
                "Checkpoint %.0f is older than POLLER_MAX_BACKLOG_SECONDS (%ds) — "
                "fast-forwarding to %.0f to stay real-time; alerts in the skipped "
                "gap will not be triaged",
                saved, max_backlog, floor,
            )
            return floor
    return saved


def _save_checkpoint(ts: float):
    with open(_checkpoint_file, "w") as f:
        f.write(str(ts))


async def poll_loop():
    checkpoint = _load_checkpoint()
    logger.info(f"Poller starting, checkpoint={checkpoint}")

    while True:
        try:
            alerts = await wazuh_client.fetch_new_alerts(since_epoch=checkpoint)
            if alerts:
                logger.info(f"Fetched {len(alerts)} new alerts")
            # fetch_new_alerts returns newest-first (size-capped). When the cap
            # is hit, more alerts exist in this window than one batch holds;
            # since we advance the checkpoint to the newest timestamp below,
            # the older remainder is skipped to keep up with the live feed.
            if len(alerts) >= 200:
                logger.warning(
                    "Alert batch hit the 200 cap — older alerts in this window "
                    "are being skipped to stay current with the live feed"
                )
            for alert in alerts:
                # Inject source_module for the pipeline (generic poller = generic module)
                alert.setdefault("_source_module", "generic")

                # Shared dedup registry with the scheduler. This CHECKS as
                # well as registers — it used to only add, so any alert both
                # paths fetched (fetch_new_alerts and fetch_threat_hunting
                # overlap by design) was triaged twice.
                aid = alert.get("_wazuh_id") or f"{alert.get('rule', {}).get('id', 'X')}:{alert.get('@timestamp', '')}"
                if not scheduler.remember(aid):
                    continue

                await process_alert(alert, source="pull")
                checkpoint = max(checkpoint, _alert_epoch(alert))
            _save_checkpoint(checkpoint)
        except Exception as e:
            logger.error(f"Poller error: {e!r}", exc_info=True)

        await asyncio.sleep(settings.poll_interval_seconds)


def _alert_epoch(alert: dict) -> float:
    """Parse the alert timestamp into epoch seconds.

    Was strptime("%Y-%m-%dT%H:%M:%S.%fZ"), which only matches a literal 'Z'
    suffix. Wazuh commonly emits '+0000' instead, and every miss fell through
    to time.time() — advancing the checkpoint past alerts that had never been
    processed. fromisoformat handles both offset forms.
    """
    from datetime import datetime, timezone

    ts = alert.get("@timestamp")
    if not ts:
        return time.time()
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        logger.warning("Unparseable alert timestamp %r — leaving checkpoint alone", ts)
        return 0.0
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()
