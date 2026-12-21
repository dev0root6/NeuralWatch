"""
In-memory SIEM state: the alert index, the agent fleet, the firewall, and a
record of who (NeuralWatch) has been reading what. One asyncio loop owns it,
so no locking is needed.
"""
from __future__ import annotations

import time
import uuid
from collections import deque
from datetime import datetime, timezone

from . import catalog


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{int(ts * 1000) % 1000:03d}Z"


class Agent:
    def __init__(self, spec: dict):
        self.id = spec["id"]
        self.name = spec["name"]
        self.ip = spec["ip"]
        self.os = spec.get("os", "Linux")
        self.os_version = str(spec.get("os_version", ""))
        self.role = spec.get("role", "server")
        self.status = "active"
        self.date_add = time.time() - 86400 * 30
        self.last_keep_alive = time.time()
        self.isolated = False

    def heartbeat(self):
        if self.status == "active":
            self.last_keep_alive = time.time()

    def seen(self, ip: str | None = None):
        """Backup mode: a log line from this host is its keep-alive."""
        self.last_keep_alive = time.time()
        self.status = "active"
        if ip and not self.ip:
            self.ip = ip

    def api_item(self) -> dict:
        ka = ("9999-12-31T23:59:59+00:00" if self.id == "000"
              else iso(self.last_keep_alive) if self.last_keep_alive else None)
        return {
            "id": self.id, "name": self.name, "ip": self.ip, "status": self.status,
            "os": {"name": self.os, "platform": "windows" if "Windows" in self.os else "linux",
                   "version": self.os_version},
            "version": "Wazuh v4.9.2", "lastKeepAlive": ka, "dateAdd": iso(self.date_add),
            "manager": "minisiem-manager", "node_name": "node01",
        }

    def ui(self) -> dict:
        return {**self.api_item(), "role": self.role, "isolated": self.isolated,
                "keepalive_age": None if self.id == "000" or not self.last_keep_alive
                else round(time.time() - self.last_keep_alive)}


class State:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.started_at = time.time()
        self.agents: dict[str, Agent] = {a["id"]: Agent(a) for a in cfg["agents"]}
        self.alerts: deque[dict] = deque(maxlen=int(cfg["siem"]["max_alerts"]))
        self.vulns: list[dict] = []
        self.blocks: dict[str, dict] = {}         # ip -> {blocked_at, expires_at, agent_ids, dropped}
        self.ar_log: deque[dict] = deque(maxlen=200)
        self.events: deque[dict] = deque(maxlen=200)  # simulator narration for the console
        self.pulled_ids: set[str] = set()
        self.tokens: dict[str, float] = {}
        self.client_seen: dict[str, dict] = {}    # what NeuralWatch has been calling
        self.scenarios_launched = 0
        self.auto = bool(cfg["simulation"]["auto"])
        self.mode = cfg["siem"]["mode"]
        self.syslog = {"lines": 0, "parsed": 0, "alerts": 0, "last_ts": None}
        if self.mode == "backup":
            for a in self.agents.values():
                if a.id != "000":
                    a.status, a.last_keep_alive = "never_connected", 0.0

    def agent_for(self, hostname: str, peer_ip: str | None) -> Agent:
        """Backup mode: map a syslog hostname to an agent, registering
        unknown hosts on first sight (ids from 900 up, so they never collide
        with Wazuh agent ids you mirror in config.yaml)."""
        key = hostname.lower()
        for a in self.agents.values():
            # By hostname only: the sender IP is a relay or NAT gateway as
            # often as it is the host itself.
            if a.name.lower() == key:
                return a
        new_id = str(max([899] + [int(i) for i in self.agents if int(i) >= 900]) + 1)
        a = Agent({"id": new_id, "name": hostname, "ip": peer_ip or "", "os": "Linux", "role": "syslog"})
        self.agents[new_id] = a
        self.narrate("agent", f"new host {hostname} ({peer_ip or 'ip unknown'}) registered as agent {new_id}")
        return a

    def expire_hosts(self):
        if self.mode != "backup":
            return
        limit = float(self.cfg["siem"]["host_timeout_seconds"])
        for a in self.agents.values():
            if a.id != "000" and a.status == "active" and time.time() - a.last_keep_alive > limit:
                a.status = "disconnected"
                self.narrate("agent", f"{a.name}: no logs for {int(limit)}s, marked disconnected")

    # ── narration ────────────────────────────────────────────────────────
    def narrate(self, kind: str, text: str):
        self.events.appendleft({"ts": time.time(), "kind": kind, "text": text})

    def touch(self, what: str, client: str | None):
        self.client_seen[what] = {"ts": time.time(), "client": client}

    # ── firewall ─────────────────────────────────────────────────────────
    def is_blocked(self, ip: str | None) -> bool:
        if not ip:
            return False
        b = self.blocks.get(ip)
        if not b:
            return False
        if b["expires_at"] < time.time():
            self.blocks.pop(ip, None)
            self.narrate("firewall", f"firewall-drop on {ip} expired, traffic allowed again")
            return False
        return True

    def drop(self, ip: str):
        self.blocks[ip]["dropped"] += 1

    # ── alert index ──────────────────────────────────────────────────────
    def emit(self, rule_id: str, agent: Agent, *, data: dict | None = None, full_log: str = "",
             location: str = "/var/log/auth.log", syscheck: dict | None = None,
             scenario: str | None = None) -> dict:
        now = time.time()
        rule = catalog.rule_doc(rule_id)
        src = {
            "@timestamp": iso(now),
            "timestamp": iso(now),
            "id": f"{int(now)}.{uuid.uuid4().int % 10**7}",
            "rule": rule,
            "agent": {"id": agent.id, "name": agent.name, "ip": agent.ip},
            "manager": {"name": "minisiem-manager"},
            "decoder": {"name": catalog.RULES[rule_id].get("decoder", "ossec")},
            "location": location,
            "full_log": full_log,
            "input": {"type": "log"},
        }
        if data:
            src["data"] = data
        if syscheck:
            src["syscheck"] = syscheck
        doc = {
            "_index": "wazuh-alerts-4.x-" + datetime.now(timezone.utc).strftime("%Y.%m.%d"),
            "_id": uuid.uuid4().hex[:20],
            "_source": src,
            "_meta": {"scenario": scenario, "ingested": now},
        }
        self.alerts.append(doc)
        return doc

    def emit_vuln(self, agent: Agent, cve: str, severity: str, package: str, version: str,
                  title: str, scenario: str | None = None) -> dict:
        now = time.time()
        doc = {
            "_index": "wazuh-states-vulnerabilities-minisiem",
            "_id": f"{agent.id}_{package}_{cve}",
            "_source": {
                "agent": {"id": agent.id, "name": agent.name, "type": "Wazuh", "version": "v4.9.2"},
                "package": {"name": package, "version": version, "type": "deb", "architecture": "amd64"},
                "vulnerability": {
                    "id": cve, "cve": cve, "severity": severity, "description": title,
                    "detected_at": iso(now), "published_at": iso(now - 86400 * 20),
                    "reference": f"https://nvd.nist.gov/vuln/detail/{cve}",
                    "scanner": {"vendor": "Wazuh"}, "score": {"version": "3.1"},
                },
                "@timestamp": iso(now),
            },
            "_meta": {"scenario": scenario, "ingested": now},
        }
        self.vulns = [v for v in self.vulns if v["_id"] != doc["_id"]] + [doc]
        return doc

    def monitoring_docs(self) -> list[dict]:
        """Virtual wazuh-monitoring-* docs (the Indexer-side agent inventory)."""
        today = datetime.now(timezone.utc).strftime("%Y.%m.%d")
        out = []
        for a in self.agents.values():
            item = a.api_item()
            out.append({"_index": f"wazuh-monitoring-{today}", "_id": f"mon-{a.id}",
                        "_source": {**item, "timestamp": iso(time.time())}})
        return out

    def all_docs(self) -> list[dict]:
        return list(self.alerts) + self.vulns + self.monitoring_docs()
