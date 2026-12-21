"""
Entry point. Starts the FastAPI app (dashboard API + optional webhook route),
the background fetchers, and the Discord bot — all in one process.

Run with:
    uvicorn main:app --host 0.0.0.0 --port 8000 --reload
"""
import asyncio
import contextlib
import json
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel

import actions
import db
import pipeline
import runtime
from config import settings
from ollama_client import INSTRUCTION

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
logger = logging.getLogger("neuralwatch.main")

_background: list[asyncio.Task] = []


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup/shutdown. Replaces @app.on_event, which is deprecated, and
    gives us somewhere to actually cancel the background loops on shutdown —
    previously they were fire-and-forget tasks that uvicorn tore down mid-write."""
    db.init_db()
    logger.info(
        "NeuralWatch agent starting — fetch mode: %s, autonomy: %s",
        settings.neuralwatch_fetch_mode, runtime.snapshot(),
    )
    if runtime.autonomy_enabled() and runtime.get_mode() == "automate":
        logger.warning(
            "AUTONOMOUS RESPONSE IS ACTIVE%s — the model can execute %s without approval",
            " (dry run)" if runtime.dry_run() else "",
            ", ".join(settings.autonomous_allowed_actions_list),
        )

    if settings.neuralwatch_fetch_mode == "push":
        from fetchers.webhook import router
        app.include_router(router)
    elif settings.neuralwatch_fetch_mode == "pull":
        from fetchers.poller import poll_loop
        _background.append(asyncio.create_task(poll_loop()))
    else:
        raise ValueError(f"Unknown NEURALWATCH_FETCH_MODE: {settings.neuralwatch_fetch_mode}")

    if settings.failover_enabled:
        import wazuh_client
        _background.append(asyncio.create_task(wazuh_client.failover_loop()))

    # Scheduler always runs alongside fetch mode — independent multi-module sweep
    from scheduler import agent_loop, scan_loop
    _background.append(asyncio.create_task(scan_loop()))
    _background.append(asyncio.create_task(agent_loop()))
    logger.info("Multi-module scheduler and agent inventory loop started")

    # The approval bot lives in THIS process now. Run standalone and
    # pipeline.py's calls into it would hit a Bot that never logged in.
    import discord_bot
    await discord_bot.start()

    yield

    for task in _background:
        task.cancel()
    for task in _background:
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await task
    await discord_bot.stop()


app = FastAPI(title="NeuralWatch Agent", lifespan=lifespan)

# Explicit allowlist, not "*". /api/approve triggers a real Active Response and
# has no auth, so a wildcard meant any page your browser had open could make
# your agent firewall a host cross-origin. Add your Tailscale dashboard origin
# to DASHBOARD_ORIGINS if you reach the dashboard that way.
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.dashboard_origins_list,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


@app.middleware("http")
async def reject_cross_origin_posts(request: Request, call_next):
    """CORS only stops a foreign page READING responses — a bodyless POST like
    /api/approve/42 is a "simple request" the browser sends anyway. Browsers
    always attach Origin to a POST, so refuse any that isn't the dashboard.
    No Origin (curl, the Wazuh integration) passes through."""
    origin = request.headers.get("origin")
    if (request.method == "POST" and origin is not None
            and origin not in settings.dashboard_origins_list):
        logger.warning("Rejected cross-origin POST %s from Origin %s", request.url.path, origin)
        return JSONResponse(status_code=403, content={"detail": f"origin {origin} not allowed"})
    return await call_next(request)


# --- Dashboard API ---

@app.get("/api/alerts")
async def get_alerts(limit: int = 50):
    return db.recent_events(limit=limit)


@app.get("/api/pending")
async def get_pending():
    return db.pending_approvals()


@app.get("/api/stats")
async def get_stats():
    import wazuh_client
    s = db.stats()
    s.update(runtime.snapshot())
    s["fetch_mode"] = settings.neuralwatch_fetch_mode
    s["wazuh_connected"] = await wazuh_client.check_wazuh_connectivity()
    s["siem"] = wazuh_client.failover_status()
    s["min_action_confidence"] = settings.min_action_confidence
    return s


@app.get("/api/wazuh-agents")
async def get_wazuh_agents():
    """Reads the inventory agent_loop already maintains. This used to call
    check_agents_inventory() inline — a live Wazuh round trip plus a write to
    host_status_events on every 4-second dashboard poll."""
    from scheduler import agents_snapshot
    snap = agents_snapshot()
    return {
        "agents": snap["agents"],
        "inventory_age_seconds": snap["age_seconds"],
        "host_status_events": db.get_active_host_status_events(),
    }


@app.get("/api/host-status-events")
async def get_host_status_events():
    return db.get_active_host_status_events()


@app.get("/api/top-noisy")
async def get_top_noisy(limit: int = 5):
    return db.top_noisy(limit=limit)


@app.get("/api/actions")
async def get_actions(limit: int = 50):
    """The response ledger — everything the AI and humans did, including the
    actions the safety rails refused."""
    return db.recent_actions(limit=limit)


@app.get("/api/blocks")
async def get_blocks():
    return db.active_ip_blocks()


# --- Control plane (kill switch) ---

class ControlRequest(BaseModel):
    mode: str | None = None            # manual | automate
    autonomy_enabled: bool | None = None
    dry_run: bool | None = None


@app.get("/api/control")
async def get_control():
    return runtime.snapshot()


@app.post("/api/control")
async def set_control(req: ControlRequest):
    """Flip autonomy at runtime. Persisted, so a restart won't silently
    re-enable something you turned off in a hurry."""
    try:
        if req.mode is not None:
            runtime.set_mode(req.mode)
        if req.autonomy_enabled is not None:
            runtime.set_autonomy(req.autonomy_enabled)
        if req.dry_run is not None:
            runtime.set_dry_run(req.dry_run)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return runtime.snapshot()


# --- Approvals ---

@app.post("/api/approve/{event_id}")
async def approve(event_id: int):
    """Approve a queued verdict and run its action for real.

    Validation and execution both live in actions.py so this endpoint and the
    Discord button can't diverge. Rejects unknown ids, already-decided events,
    and events that were never pending — this used to write 'approved' before
    looking the event up, so any id at all came back executed:true.
    """
    try:
        return await actions.approve_event(event_id, actor="human")
    except actions.ApprovalError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post("/api/deny/{event_id}")
async def deny(event_id: int):
    try:
        return actions.deny_event(event_id, actor="human")
    except actions.ApprovalError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post("/api/unblock/{ip}")
async def unblock(ip: str):
    """Clear an IP from the block ledger (lifts the cooldown, drops it off the
    dashboard). Does not push an unblock to Wazuh — stock firewall-drop expires
    on its own timeout. See actions.release_ip()."""
    released = actions.release_ip(ip)
    if not released:
        raise HTTPException(status_code=404, detail=f"{ip} is not actively blocked")
    return {"status": "released", "ip": ip, "note": "Wazuh firewall-drop expires via its own AR timeout"}


class TestAlertRequest(BaseModel):
    """Simplified alert shape for /api/test-alert — endpoint builds the full
    Wazuh-document shape wazuh_client.normalize_alert() expects."""
    rule_id: str = "999999"
    rule_level: int = 5
    description: str = "Synthetic test alert"
    groups: list[str] = ["test"]
    agent_id: str = "001"
    agent_name: str = "test-host"
    agent_ip: str = "127.0.0.1"
    src_ip: str | None = None
    full_log: str = ""


@app.post("/api/test-alert")
async def test_alert(req: TestAlertRequest):
    """Testing-only: runs a synthetic alert through the REAL pipeline —
    exclusion filter, suppression check, RAG enrichment, model call, gate
    decision, and the executor with its safety rails — and returns the
    resulting event row. Set src_ip to exercise the block_ip path; the rails
    still apply, so pointing it at 100.x will be refused on purpose.

    Discord notifications are suppressed for source='test' (see
    pipeline._SILENT_SOURCES) so probing the gate doesn't page anyone.
    """
    raw_alert = {
        "@timestamp": datetime.now(timezone.utc).isoformat(),
        "rule": {
            "id": req.rule_id,
            "level": req.rule_level,
            "description": req.description,
            "groups": req.groups,
        },
        "agent": {"id": req.agent_id, "name": req.agent_name, "ip": req.agent_ip},
        "full_log": req.full_log,
    }
    if req.src_ip:
        raw_alert["data"] = {"srcip": req.src_ip}

    event_id = await pipeline.process_alert(raw_alert, source="test")
    if event_id is None:
        return {"status": "dropped", "reason": "matched EXCLUDED_RULE_GROUPS"}
    event = db.get_event(event_id)
    return {
        "event": event,
        "actions": [a for a in db.recent_actions(limit=20) if a["event_id"] == event_id],
    }


@app.get("/api/export-feedback")
async def export_feedback():
    """Exports every human-reviewed event (approved or denied) as JSONL, in
    the same instruction/input/output shape triage_dataset.jsonl (the
    original fine-tune) used, plus a human_decision field. "input" is the
    enrichment context + compact alert, i.e. exactly what the model actually
    saw — not just the bare alert — so retraining reflects real usage.
    Denied verdicts are confirmed false positives: filter on
    human_decision=="denied" downstream to build negative examples for the
    next fine-tune round."""
    lines = []
    for r in db.feedback_events():
        prompt_input = r["compact_input"] or ""
        if r["enrichment_context"]:
            prompt_input = f'{r["enrichment_context"]}\n\n{prompt_input}'
        output = json.dumps({
            "severity": r["severity"],
            "action": r["action"],
            "confidence": r["confidence"],
            "reasoning": r["reasoning"],
        }, ensure_ascii=False)
        lines.append(json.dumps({
            "instruction": INSTRUCTION,
            "input": prompt_input,
            "output": output,
            "human_decision": r["human_decision"],
        }, ensure_ascii=False))
    return Response(content="\n".join(lines), media_type="application/x-ndjson")


@app.get("/api/health")
async def health():
    import wazuh_client
    return {
        "status": "ok",
        "wazuh_connected": await wazuh_client.check_wazuh_connectivity(),
        "siem": wazuh_client.failover_status(),
        "control": runtime.snapshot(),
    }
