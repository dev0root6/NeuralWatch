"""
Mini SIEM: a small, Wazuh-compatible SIEM for demonstrating NeuralWatch.

One process serves the same app on three ports, mirroring a Wazuh stack:
   9200   Indexer API     (OpenSearch-style _search over the alert indices)
  55000   Manager API     (auth, /agents, /rules, PUT /active-response)
   5601   Console         (live view of the SIEM + attack launcher)

NeuralWatch needs no code changes to talk to it: point WAZUH_INDEXER_URL and
WAZUH_API_URL here. Everything is simulated: no packet is ever sent anywhere,
and "firewall-drop" only updates this process's in-memory blocklist.
"""
from __future__ import annotations

import asyncio
import base64
import ipaddress
import logging
import os
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse

from . import catalog, config, dsl, sim, syslog_ingest
from .state import State

logging.basicConfig(level=logging.INFO, format="%(asctime)s minisiem %(levelname)s %(message)s")
log = logging.getLogger("minisiem")

CFG = config.load()
STATE = State(CFG)
UI_PORT = int(os.environ.get("SIEM_UI_PORT", "5601"))
INDEXER_PORT = int(os.environ.get("SIEM_INDEXER_PORT", "9200"))
API_PORT = int(os.environ.get("SIEM_API_PORT", "55000"))
SYSLOG_PORT = int(os.environ.get("SIEM_SYSLOG_PORT", "5514"))
BACKUP = STATE.mode == "backup"
STATIC = Path(__file__).parent / "static"


@asynccontextmanager
async def lifespan(app: FastAPI):
    if BACKUP:
        tasks = [asyncio.create_task(syslog_ingest.serve(STATE, SYSLOG_PORT)),
                 asyncio.create_task(_host_expiry())]
        STATE.narrate("system", f"{CFG['siem']['name']} up in BACKUP mode: real syslog only, simulator off "
                                f"(config: {CFG['config_path']})")
    else:
        tasks = [asyncio.create_task(fn(STATE)) for fn in (sim.auto_loop, sim.noise_loop, sim.heartbeat_loop)]
        STATE.narrate("system", f"{CFG['siem']['name']} up: {len(STATE.agents)} agents, auto attacks "
                                f"{'on' if STATE.auto else 'off'} (config: {CFG['config_path']})")
    yield
    for t in tasks:
        t.cancel()


app = FastAPI(title="Mini SIEM (Wazuh-compatible)", lifespan=lifespan, docs_url="/sim/docs", redoc_url=None)


async def _host_expiry():
    while True:
        STATE.expire_hosts()
        await asyncio.sleep(30)


def _demo_only():
    """Simulator controls would put fake data into a backup SIEM's real feed."""
    if BACKUP:
        raise HTTPException(403, "this MiniSIEM runs in backup mode: the simulator is disabled")


# ── auth helpers ─────────────────────────────────────────────────────────────

def _basic(request: Request) -> tuple[str, str] | None:
    h = request.headers.get("authorization", "")
    if not h.lower().startswith("basic "):
        return None
    try:
        user, _, pw = base64.b64decode(h[6:]).decode().partition(":")
        return user, pw
    except Exception:
        return None


def _check_indexer(request: Request):
    creds = _basic(request)
    want = (CFG["siem"]["indexer_user"], CFG["siem"]["indexer_pass"])
    if not creds or not (secrets.compare_digest(creds[0], want[0]) and secrets.compare_digest(creds[1], want[1])):
        raise HTTPException(401, "Unauthorized", headers={"WWW-Authenticate": 'Basic realm="minisiem-indexer"'})


def _check_token(request: Request):
    h = request.headers.get("authorization", "")
    token = h[7:] if h.lower().startswith("bearer ") else ""
    exp = STATE.tokens.get(token)
    if not exp or exp < time.time():
        raise HTTPException(401, {"title": "Unauthorized", "detail": "Invalid token"})


def _client(request: Request) -> str:
    return request.client.host if request.client else "?"


# ── Indexer API (:9200) ──────────────────────────────────────────────────────

@app.get("/")
async def root(request: Request):
    if request.url.port == UI_PORT or request.scope.get("server", (None, None))[1] == UI_PORT:
        return FileResponse(STATIC / "index.html")
    _check_indexer(request)
    return {"name": "minisiem-indexer", "cluster_name": "minisiem", "version": {
        "distribution": "opensearch", "number": "2.13.0"}, "tagline": "Mini SIEM, Wazuh-compatible"}


@app.get("/_cluster/health")
async def cluster_health(request: Request):
    _check_indexer(request)
    STATE.touch("indexer_health", _client(request))
    return {"cluster_name": "minisiem", "status": "green", "number_of_nodes": 1,
            "active_shards": 3, "unassigned_shards": 0}


@app.get("/_cat/indices")
async def cat_indices(request: Request):
    _check_indexer(request)
    counts: dict[str, int] = {}
    for d in STATE.all_docs():
        counts[d["_index"]] = counts.get(d["_index"], 0) + 1
    return PlainTextResponse("".join(f"green open {i} 1 0 {n}\n" for i, n in sorted(counts.items())))


@app.api_route("/{index}/_search", methods=["GET", "POST"])
async def search(index: str, request: Request):
    _check_indexer(request)
    try:
        body = await request.json()
    except Exception:
        body = {}
    body = body or {}
    docs = [d for d in STATE.all_docs() if dsl.index_matches(index, d["_index"])]
    hits = [d for d in docs if dsl.matches(d["_source"], body.get("query"))]
    if body.get("sort"):
        hits = dsl.sort_docs(hits, body["sort"])
    total = len(hits)
    frm = int(body.get("from", 0))
    hits = hits[frm: frm + int(body.get("size", 10))]

    if not index.startswith("wazuh-monitoring"):
        STATE.touch("indexer_search", _client(request))
        for h in hits:
            STATE.pulled_ids.add(h["_id"])
    return {
        "took": 1, "timed_out": False,
        "_shards": {"total": 1, "successful": 1, "skipped": 0, "failed": 0},
        "hits": {"total": {"value": total, "relation": "eq"}, "max_score": None,
                 "hits": [{"_index": h["_index"], "_id": h["_id"], "_score": None, "_source": h["_source"]}
                          for h in hits]},
    }


# ── Manager API (:55000) ─────────────────────────────────────────────────────

@app.api_route("/security/user/authenticate", methods=["GET", "POST"])
async def authenticate(request: Request):
    creds = _basic(request)
    want = (CFG["siem"]["api_user"], CFG["siem"]["api_pass"])
    if not creds or not (secrets.compare_digest(creds[0], want[0]) and secrets.compare_digest(creds[1], want[1])):
        raise HTTPException(401, {"title": "Unauthorized", "detail": "Invalid credentials"})
    token = secrets.token_urlsafe(32)
    STATE.tokens = {t: e for t, e in STATE.tokens.items() if e > time.time()}
    STATE.tokens[token] = time.time() + 900
    STATE.touch("api_auth", _client(request))
    return {"data": {"token": token}, "error": 0}


def _items(items: list, msg: str) -> dict:
    return {"data": {"affected_items": items, "total_affected_items": len(items),
                     "total_failed_items": 0, "failed_items": []}, "message": msg, "error": 0}


@app.get("/agents")
async def agents(request: Request, limit: int = 500, offset: int = 0, status: str | None = None):
    _check_token(request)
    STATE.touch("agents", _client(request))
    items = [a.api_item() for a in STATE.agents.values() if not status or a.status in status.split(",")]
    return _items(items[offset: offset + limit], "All selected agents information was returned")


@app.get("/rules")
async def rules(request: Request, rule_ids: str = ""):
    _check_token(request)
    STATE.touch("rules", _client(request))
    ids = [r.strip() for r in rule_ids.split(",") if r.strip()] or list(catalog.RULES)
    items = [x for x in (catalog.rule_api_item(r) for r in ids) if x]
    return _items(items, "All selected rules were returned")


@app.get("/manager/info")
async def manager_info(request: Request):
    _check_token(request)
    return {"data": {"affected_items": [{"version": "v4.9.2", "type": "server", "name": "minisiem-manager"}]}, "error": 0}


@app.put("/active-response")
async def active_response(request: Request, agents_list: str = "", body: dict = Body(default={})):
    _check_token(request)
    STATE.touch("active_response", _client(request))
    command = str(body.get("command", "")).lstrip("!")
    alert = body.get("alert") or {}
    srcip = ((alert.get("data") or {}).get("srcip") or "").strip()
    ids = [a.strip().zfill(3) for a in agents_list.split(",") if a.strip()] or list(STATE.agents)
    known = [i for i in ids if i in STATE.agents]
    failed = [i for i in ids if i not in STATE.agents]
    entry = {"ts": time.time(), "command": command, "agents": known, "srcip": srcip or None,
             "from": _client(request), "result": "sent"}

    if BACKUP:
        # A backup SIEM fed by syslog has no agents to run commands on.
        # NeuralWatch already pauses containment on backup; this is the backstop.
        entry["result"] = "refused: backup SIEM cannot run Active Response"
        STATE.ar_log.appendleft(entry)
        STATE.narrate("response", f"Active Response '{command}' refused: backup mode has no agents to run it on")
        raise HTTPException(501, {"title": "Not Implemented",
                                  "detail": "backup SIEM: Active Response unavailable, use the primary Wazuh"})

    if command == "firewall-drop":
        try:
            ipaddress.ip_address(srcip)
        except ValueError:
            entry["result"] = "rejected: no valid data.srcip in alert"
            STATE.ar_log.appendleft(entry)
            raise HTTPException(400, {"title": "Bad Request", "detail": "firewall-drop needs alert.data.srcip"})
        timeout = int(CFG["siem"]["block_timeout_seconds"])
        prev = STATE.blocks.get(srcip)
        STATE.blocks[srcip] = {"blocked_at": time.time(), "expires_at": time.time() + timeout,
                               "agents": known, "dropped": prev["dropped"] if prev else 0}
        entry["result"] = f"{srcip} blocked on {len(known)} agent(s) for {timeout}s"
        STATE.narrate("response", f"Active Response firewall-drop from NeuralWatch: {srcip} blocked "
                                  f"on {', '.join(STATE.agents[i].name for i in known)}")
        for i in known:  # Wazuh logs its own AR execution as an alert, too
            STATE.emit("651", STATE.agents[i], scenario="active_response", location="/var/ossec/logs/active-responses.log",
                       data={"srcip": srcip, "command": "add", "origin": {"module": "wazuh-execd"}},
                       full_log=f"active-response/bin/firewall-drop: add - {srcip} - {int(time.time())}.0 - firewall-drop")
    else:
        STATE.narrate("response", f"Active Response '{command}' received for agents {', '.join(known) or '-'}")

    STATE.ar_log.appendleft(entry)
    resp = _items(known, "AR command was sent to all agents")
    resp["data"]["failed_items"] = [{"error": {"code": 1701, "message": "Agent does not exist"}, "id": failed}] if failed else []
    resp["data"]["total_failed_items"] = len(failed)
    return resp


# ── Simulator + console API (:5601) ──────────────────────────────────────────

def _module(src: dict) -> str:
    groups = set((src.get("rule") or {}).get("groups") or [])
    desc = ((src.get("rule") or {}).get("description") or "").lower()
    if "vulnerability" in src:
        return "vulnerability"
    if "syscheck" in groups:
        return "fim"
    if groups & {"rootcheck", "malware", "trojans", "virus"} or "malware" in desc or "rootkit" in desc:
        return "malware"
    if (src.get("rule") or {}).get("mitre", {}).get("id"):
        return "mitre"
    return "threat_hunting"


def _row(d: dict) -> dict:
    s = d["_source"]
    if "vulnerability" in s:
        v = s["vulnerability"]
        return {"id": d["_id"], "ts": d["_meta"]["ingested"], "level": {"Critical": 14, "High": 10, "Medium": 7}.get(v["severity"], 4),
                "rule_id": v["cve"], "description": f"{v['cve']} ({v['severity']}) in {s['package']['name']} {s['package']['version']}",
                "agent": s["agent"]["name"], "srcip": None, "module": "vulnerability",
                "pulled": d["_id"] in STATE.pulled_ids, "scenario": d["_meta"].get("scenario")}
    r = s["rule"]
    return {"id": d["_id"], "ts": d["_meta"]["ingested"], "level": r["level"], "rule_id": r["id"],
            "description": r["description"], "agent": s["agent"]["name"],
            "srcip": (s.get("data") or {}).get("srcip"), "module": _module(s),
            "mitre": (r.get("mitre") or {}).get("id", []), "pulled": d["_id"] in STATE.pulled_ids,
            "scenario": d["_meta"].get("scenario"), "full_log": s.get("full_log", "")[:300]}


@app.get("/sim/state")
async def sim_state():
    now = time.time()
    for ip in list(STATE.blocks):
        STATE.is_blocked(ip)
    docs = sorted(list(STATE.alerts) + STATE.vulns, key=lambda d: d["_meta"]["ingested"], reverse=True)
    pulled = sum(1 for d in docs if d["_id"] in STATE.pulled_ids)
    seen = {k: {"age": round(now - v["ts"]), "client": v["client"]} for k, v in STATE.client_seen.items()}
    last_pull = STATE.client_seen.get("indexer_search")
    return {
        "name": CFG["siem"]["name"],
        "mode": STATE.mode,
        "syslog": {**STATE.syslog, "port": SYSLOG_PORT},
        "uptime": round(now - STATE.started_at),
        "auto": STATE.auto,
        "config": {
            "interval_seconds": CFG["simulation"]["interval_seconds"],
            "noise_per_minute": CFG["simulation"]["noise_per_minute"],
            "block_timeout_seconds": CFG["siem"]["block_timeout_seconds"],
            "config_path": CFG["config_path"],
            "neuralwatch_dashboard_url": CFG["siem"]["neuralwatch_dashboard_url"],
        },
        "neuralwatch": {"connected": bool(last_pull and now - last_pull["ts"] < 90), "seen": seen},
        "stats": {
            "alerts_total": len(docs),
            "alerts_5m": sum(1 for d in docs if now - d["_meta"]["ingested"] < 300),
            "pulled": pulled,
            "scenarios_launched": STATE.scenarios_launched,
            "syslog_lines": STATE.syslog["lines"],
            "ar_received": len(STATE.ar_log),
            "blocked_ips": len(STATE.blocks),
            "dropped": sum(b["dropped"] for b in STATE.blocks.values()),
        },
        "agents": [a.ui() for a in STATE.agents.values()],
        "alerts": [_row(d) for d in docs[:150]],
        "blocks": [{"ip": ip, **b, "remaining": round(b["expires_at"] - now),
                    "agents": [STATE.agents[i].name for i in b["agents"] if i in STATE.agents]}
                   for ip, b in sorted(STATE.blocks.items(), key=lambda kv: -kv[1]["blocked_at"])],
        "ar_log": list(STATE.ar_log)[:30],
        "events": list(STATE.events)[:40],
        "scenarios": [{"name": k, "label": sim.LABELS[k]} for k in sim.SCENARIOS],
        "attackers": CFG["attackers"],
    }


@app.post("/sim/scenario/{name}")
async def run_scenario(name: str, agent: str | None = None, attacker: str | None = None, persistent: bool = False):
    _demo_only()
    if name not in sim.SCENARIOS:
        raise HTTPException(404, f"unknown scenario {name!r}; one of {', '.join(sim.SCENARIOS)}")
    if attacker:
        try:
            ipaddress.ip_address(attacker)
        except ValueError:
            raise HTTPException(400, "attacker must be an IP address")
    if agent and agent.zfill(3) not in STATE.agents:
        raise HTTPException(404, f"unknown agent {agent}")
    agent = agent.zfill(3) if agent else None
    if persistent and name in sim.NETWORK_SCENARIOS:
        ip = attacker or sim._attacker(STATE, None)
        STATE.scenarios_launched += 1
        asyncio.create_task(sim._safe(STATE, sim.persistent_attacker(
            STATE, name, ip, agent, int(CFG["simulation"]["persistence_rounds"]), 20)))
        return {"started": name, "attacker": ip, "persistent": True}
    sim.launch(STATE, name, agent_id=agent, attacker=attacker)
    return {"started": name}


@app.post("/sim/story")
async def run_story():
    _demo_only()
    STATE.scenarios_launched += 1
    asyncio.create_task(sim._safe(STATE, sim.story(STATE)))
    return {"started": "story"}


@app.post("/sim/auto")
async def set_auto(enabled: bool = Body(..., embed=True)):
    _demo_only()
    STATE.auto = enabled
    STATE.narrate("system", f"automatic attacks {'enabled' if enabled else 'paused'}")
    return {"auto": STATE.auto}


@app.post("/sim/agents/{agent_id}/status")
async def set_agent_status(agent_id: str, status: str = Body(..., embed=True)):
    _demo_only()
    a = STATE.agents.get(agent_id.zfill(3))
    if not a or a.id == "000":
        raise HTTPException(404, "unknown agent (the manager cannot be disconnected)")
    if status not in ("active", "disconnected"):
        raise HTTPException(400, "status must be active or disconnected")
    a.status = status
    a.heartbeat()
    STATE.narrate("agent", f"{a.name} is now {status}")
    return a.ui()


@app.post("/sim/unblock/{ip}")
async def unblock(ip: str):
    if STATE.blocks.pop(ip, None) is None:
        raise HTTPException(404, f"{ip} is not blocked")
    STATE.narrate("firewall", f"{ip} manually unblocked in the SIEM console")
    return {"unblocked": ip}


@app.post("/sim/reset")
async def reset():
    _demo_only()
    STATE.alerts.clear()
    STATE.vulns.clear()
    STATE.blocks.clear()
    STATE.ar_log.clear()
    STATE.pulled_ids.clear()
    STATE.events.clear()
    STATE.scenarios_launched = 0
    for a in STATE.agents.values():
        a.status, a.isolated = "active", False
        a.heartbeat()
    STATE.narrate("system", "SIEM reset: alerts, blocks and responses cleared")
    return {"reset": True}


@app.get("/sim/health")
async def health():
    return {"status": "ok"}


@app.exception_handler(HTTPException)
async def http_exc(request: Request, exc: HTTPException):
    detail = exc.detail if isinstance(exc.detail, dict) else {"title": str(exc.detail)}
    return JSONResponse(status_code=exc.status_code, content={**detail, "error": exc.status_code},
                        headers=exc.headers)


async def _serve():
    # Only the first server owns the lifespan, or the simulator would start thrice.
    servers = [uvicorn.Server(uvicorn.Config(app, host="0.0.0.0", port=p, log_level="warning",
                                             access_log=False, lifespan="on" if i == 0 else "off"))
               for i, p in enumerate((UI_PORT, INDEXER_PORT, API_PORT))]
    log.info("Mini SIEM: console :%d  indexer :%d  manager API :%d", UI_PORT, INDEXER_PORT, API_PORT)
    await asyncio.gather(*(s.serve() for s in servers))


if __name__ == "__main__":
    asyncio.run(_serve())
