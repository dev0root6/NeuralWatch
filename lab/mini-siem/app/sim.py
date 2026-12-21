"""
Attack and background-noise simulator. Every scenario writes Wazuh-shaped
alert documents into the index the way a real manager would after decoding
agent logs. Attacks sourced from an IP that the firewall has blocked (because
NeuralWatch sent firewall-drop through the Active Response API) are dropped
before they ever produce an alert: that is the closed loop the demo shows.
"""
from __future__ import annotations

import asyncio
import random
import time
from typing import Awaitable, Callable

from .state import Agent, State

USERS = ["admin", "root", "test", "oracle", "postgres", "ubuntu", "deploy", "git", "pi", "support"]
WEB_PROBES = [
    "/wp-login.php", "/.env", "/phpmyadmin/", "/admin/config.php", "/.git/config",
    "/cgi-bin/luci", "/server-status", "/api/v1/../../etc/passwd", "/backup.zip", "/vendor/phpunit/",
]
SQLI = [
    "/products.php?id=1'%20OR%20'1'='1", "/search?q=1%20UNION%20SELECT%20username,password%20FROM%20users--",
    "/login?user=admin'--", "/item?id=1;DROP%20TABLE%20orders",
]


def _pick(state: State, roles: tuple[str, ...] | None = None, agent_id: str | None = None) -> Agent | None:
    if agent_id and agent_id in state.agents:
        return state.agents[agent_id]
    pool = [a for a in state.agents.values()
            if a.id != "000" and a.status == "active" and not a.isolated and (not roles or a.role in roles)]
    if not pool:
        pool = [a for a in state.agents.values() if a.id != "000" and a.status == "active" and not a.isolated]
    return random.choice(pool) if pool else None


def _attacker(state: State, attacker: str | None) -> str:
    if attacker:
        return attacker
    free = [ip for ip in state.cfg["attackers"] if not state.is_blocked(ip)]
    return random.choice(free or state.cfg["attackers"])


def _blocked(state: State, ip: str, what: str) -> bool:
    """True (and accounted for) if the firewall eats this attacker's traffic."""
    if state.is_blocked(ip):
        state.drop(ip)
        state.narrate("firewall", f"{what} from {ip} dropped by firewall-drop: no alert generated")
        return True
    return False


def _ts() -> str:
    return time.strftime("%b %d %H:%M:%S")


# ── scenarios ────────────────────────────────────────────────────────────────

async def ssh_bruteforce(state: State, agent_id=None, attacker=None, fast=False):
    agent = _pick(state, ("ssh", "web", "db"), agent_id)
    if not agent:
        return
    ip = _attacker(state, attacker)
    state.narrate("attack", f"SSH brute force from {ip} against {agent.name}")
    for i in range(5):
        if _blocked(state, ip, "SSH login attempt"):
            return
        user = random.choice(USERS)
        port = random.randint(30000, 65000)
        state.emit("5710", agent, scenario="ssh_bruteforce", data={"srcip": ip, "srcport": str(port), "srcuser": user},
                   full_log=f"{_ts()} {agent.name} sshd[{random.randint(1000, 9999)}]: Invalid user {user} from {ip} port {port}")
        await asyncio.sleep(0.4 if fast else 1.5)
    if _blocked(state, ip, "SSH login attempt"):
        return
    state.emit("5712", agent, scenario="ssh_bruteforce", data={"srcip": ip, "srcport": "22"},
               full_log=f"{_ts()} {agent.name} sshd[{random.randint(1000, 9999)}]: Failed password for invalid user admin from {ip} port {random.randint(30000, 65000)} ssh2 (repeated 9 times)")


async def web_attack(state: State, agent_id=None, attacker=None, fast=False):
    agent = _pick(state, ("web",), agent_id)
    if not agent:
        return
    ip = _attacker(state, attacker)
    state.narrate("attack", f"Web scan + SQL injection from {ip} against {agent.name}")
    for path in random.sample(WEB_PROBES, 4):
        if _blocked(state, ip, "web request"):
            return
        state.emit("31101", agent, scenario="web_attack", location="/var/log/nginx/access.log",
                   data={"srcip": ip, "protocol": "GET", "url": path, "id": "404"},
                   full_log=f'{ip} - - [{_ts()}] "GET {path} HTTP/1.1" 404 153 "-" "Mozilla/5.0 (compatible; Nmap Scripting Engine)"')
        await asyncio.sleep(0.3 if fast else 1.0)
    if _blocked(state, ip, "web request"):
        return
    state.emit("31151", agent, scenario="web_attack", location="/var/log/nginx/access.log",
               data={"srcip": ip, "protocol": "GET", "url": random.choice(WEB_PROBES), "id": "404"},
               full_log=f'{ip} - - [{_ts()}] "GET /.env HTTP/1.1" 404 153 "-" "python-requests/2.31"')
    await asyncio.sleep(0.5 if fast else 2.0)
    if _blocked(state, ip, "web request"):
        return
    url = random.choice(SQLI)
    state.emit("31103", agent, scenario="web_attack", location="/var/log/nginx/access.log",
               data={"srcip": ip, "protocol": "GET", "url": url, "id": "500"},
               full_log=f'{ip} - - [{_ts()}] "GET {url} HTTP/1.1" 500 612 "-" "sqlmap/1.8"')
    if random.random() < 0.4:
        await asyncio.sleep(0.5 if fast else 2.0)
        if _blocked(state, ip, "web request"):
            return
        state.emit("31106", agent, scenario="web_attack", location="/var/log/nginx/access.log",
                   data={"srcip": ip, "protocol": "GET", "url": url, "id": "200"},
                   full_log=f'{ip} - - [{_ts()}] "GET {url} HTTP/1.1" 200 18234 "-" "sqlmap/1.8"')


async def port_scan(state: State, agent_id=None, attacker=None, fast=False):
    agent = _pick(state, ("web", "db", "ssh"), agent_id)
    if not agent:
        return
    ip = _attacker(state, attacker)
    state.narrate("attack", f"Port scan from {ip} against {agent.name}")
    for port in random.sample([21, 23, 25, 445, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 9200], 3):
        if _blocked(state, ip, "probe packet"):
            return
        state.emit("4101", agent, scenario="port_scan", location="/var/log/kern.log",
                   data={"srcip": ip, "dstip": agent.ip, "dstport": str(port), "protocol": "TCP", "action": "DROP"},
                   full_log=f"{_ts()} {agent.name} kernel: [UFW BLOCK] IN=eth0 SRC={ip} DST={agent.ip} PROTO=TCP DPT={port} SYN")
        await asyncio.sleep(0.3 if fast else 0.8)
    if _blocked(state, ip, "probe packet"):
        return
    state.emit("4151", agent, scenario="port_scan", location="/var/log/kern.log",
               data={"srcip": ip, "dstip": agent.ip, "protocol": "TCP", "action": "DROP"},
               full_log=f"{_ts()} {agent.name} kernel: [UFW BLOCK] IN=eth0 SRC={ip} DST={agent.ip} PROTO=TCP (18 drops in 45s)")


async def fim_change(state: State, agent_id=None, attacker=None, fast=False):
    agent = _pick(state, ("web", "db", "ssh"), agent_id)
    if not agent:
        return
    path = random.choice(["/etc/passwd", "/etc/sudoers", "/root/.ssh/authorized_keys", "/usr/bin/sshd",
                          "/etc/crontab", "/var/www/html/index.php"])
    state.narrate("attack", f"File integrity: {path} modified on {agent.name}")
    state.emit("550", agent, scenario="fim_change", location="syscheck",
               syscheck={"path": path, "event": "modified", "mode": "realtime",
                         "md5_before": "a3f1c9d2e1b4", "md5_after": "77e09b1cdd02",
                         "uname_after": "root", "changed_attributes": ["size", "mtime", "md5", "sha256"]},
               full_log=f"File '{path}' modified\nMode: realtime\nChanged attributes: size,mtime,md5,sha256")
    if path == "/root/.ssh/authorized_keys" or random.random() < 0.3:
        await asyncio.sleep(0.5 if fast else 2.0)
        new = random.choice(["/tmp/.x/kworkerd", "/var/tmp/.cache/sysupd", "/dev/shm/.s"])
        state.emit("554", agent, scenario="fim_change", location="syscheck",
                   syscheck={"path": new, "event": "added", "mode": "realtime", "uname_after": "www-data"},
                   full_log=f"File '{new}' added\nMode: realtime")


async def privilege_escalation(state: State, agent_id=None, attacker=None, fast=False):
    agent = _pick(state, ("ssh", "web", "db"), agent_id)
    if not agent:
        return
    user = random.choice(["www-data", "deploy", "backup"])
    state.narrate("attack", f"Privilege escalation attempt by '{user}' on {agent.name}")
    state.emit("5401", agent, scenario="privilege_escalation",
               data={"srcuser": user, "dstuser": "root"},
               full_log=f"{_ts()} {agent.name} sudo: {user} : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash")
    await asyncio.sleep(0.5 if fast else 2.0)
    state.emit("5405", agent, scenario="privilege_escalation",
               data={"srcuser": user, "dstuser": "root"},
               full_log=f"{_ts()} {agent.name} sudo: {user} : user NOT in sudoers ; TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow")


async def malware(state: State, agent_id=None, attacker=None, fast=False):
    agent = _pick(state, ("workstation", "web"), agent_id)
    if not agent:
        return
    state.narrate("attack", f"Malware detected on {agent.name}")
    if "Windows" in agent.os:
        f = "C:\\Users\\finance\\Downloads\\Invoice_2026_12.pdf.exe"
        state.emit("87105", agent, scenario="malware", location="virustotal",
                   data={"virustotal": {"positives": "41", "total": "71", "source": {"file": f, "sha1": "3395856ce81f2b7382dee72602f798b642f14140"}}},
                   full_log=f"VirusTotal: Alert - {f} - 41 engines detected this file")
    else:
        state.emit("510", agent, scenario="malware", location="rootcheck",
                   data={"title": "Trojaned version of file detected.", "file": "/bin/ps"},
                   full_log="Trojaned version of file '/bin/ps' detected. Signature used: 'bash|^/bin/sh|file\\.h|proc\\.h|/dev/[^n]|^/bin/.*sh' (Generic).")
        await asyncio.sleep(0.5 if fast else 2.0)
        state.emit("521", agent, scenario="malware", location="rootcheck",
                   data={"title": "Possible kernel level rootkit"},
                   full_log="Kernel-level rootkit or trojaned version of 'netstat'. Process '2417' hidden from /proc.")


async def vulnerability(state: State, agent_id=None, attacker=None, fast=False):
    agent = _pick(state, ("web", "db", "ssh"), agent_id)
    if not agent:
        return
    cve, sev, pkg, ver, title = random.choice([
        ("CVE-2024-6387", "High", "openssh-server", "1:8.9p1-3ubuntu0.6", "regreSSHion: signal handler race condition in OpenSSH's server (sshd)"),
        ("CVE-2024-3094", "Critical", "xz-utils", "5.6.0-0.2", "Malicious code in xz upstream tarballs (liblzma backdoor)"),
        ("CVE-2023-44487", "High", "nginx", "1.18.0-6ubuntu14.3", "HTTP/2 Rapid Reset denial of service"),
        ("CVE-2024-1086", "High", "linux-image-generic", "5.15.0.91.88", "nf_tables use-after-free local privilege escalation"),
        ("CVE-2023-4911", "High", "libc6", "2.35-0ubuntu3.1", "Looney Tunables: glibc ld.so buffer overflow"),
        ("CVE-2022-0778", "Medium", "openssl", "3.0.2-0ubuntu1.6", "Infinite loop in BN_mod_sqrt() reachable when parsing certificates"),
    ])
    state.narrate("attack", f"Vulnerability scan found {cve} ({sev}) in {pkg} on {agent.name}")
    state.emit_vuln(agent, cve, sev, pkg, ver, title, scenario="vulnerability")


SCENARIOS: dict[str, Callable[..., Awaitable[None]]] = {
    "ssh_bruteforce": ssh_bruteforce,
    "web_attack": web_attack,
    "port_scan": port_scan,
    "fim_change": fim_change,
    "privilege_escalation": privilege_escalation,
    "malware": malware,
    "vulnerability": vulnerability,
}

NETWORK_SCENARIOS = {"ssh_bruteforce", "web_attack", "port_scan"}

LABELS = {
    "ssh_bruteforce": "SSH brute force",
    "web_attack": "Web scan + SQLi",
    "port_scan": "Port scan",
    "fim_change": "File tampering (FIM)",
    "privilege_escalation": "Privilege escalation",
    "malware": "Malware / rootkit",
    "vulnerability": "Vulnerable package",
}


# ── background noise ─────────────────────────────────────────────────────────

async def noise_once(state: State):
    agent = _pick(state)
    if not agent:
        return
    user = random.choice(["alice", "bob", "deploy", "ops"])
    kind = random.random()
    if kind < 0.4:
        state.emit("5715", agent, scenario="noise", data={"srcip": f"10.10.9.{random.randint(2, 40)}", "dstuser": user},
                   full_log=f"{_ts()} {agent.name} sshd[{random.randint(1000, 9999)}]: Accepted publickey for {user} from 10.10.9.{random.randint(2, 40)} port {random.randint(40000, 60000)} ssh2")
    elif kind < 0.7:
        state.emit("5501", agent, scenario="noise", data={"dstuser": user},
                   full_log=f"{_ts()} {agent.name} sshd[{random.randint(1000, 9999)}]: pam_unix(sshd:session): session opened for user {user}(uid=1001) by (uid=0)")
    elif kind < 0.9:
        state.emit("5402", agent, scenario="noise", data={"srcuser": user, "dstuser": "root"},
                   full_log=f"{_ts()} {agent.name} sudo: {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx")
    else:
        state.emit("533", agent, scenario="noise", location="netstat listening ports",
                   full_log="ossec: output: 'netstat listening ports':\ntcp 0.0.0.0:8443 0.0.0.0:* 1312/node")


# ── orchestration ────────────────────────────────────────────────────────────

def launch(state: State, name: str, agent_id: str | None = None, attacker: str | None = None,
           fast: bool = False) -> asyncio.Task:
    state.scenarios_launched += 1
    fn = SCENARIOS[name]
    return asyncio.create_task(_safe(state, fn(state, agent_id=agent_id, attacker=attacker, fast=fast)))


async def _safe(state: State, coro):
    try:
        await coro
    except Exception as exc:  # a simulator bug must not kill the loop
        state.narrate("error", f"scenario error: {exc!r}")


async def persistent_attacker(state: State, name: str, ip: str, agent_id: str | None, rounds: int, gap: float):
    """Keep coming back from the same IP until blocked or out of rounds, so the
    console shows the firewall eating traffic after NeuralWatch acts."""
    for r in range(rounds):
        if state.is_blocked(ip):
            state.drop(ip)
            state.narrate("firewall", f"{ip} is contained: round {r + 1}/{rounds} of {LABELS[name]} dropped at the firewall")
        else:
            await SCENARIOS[name](state, agent_id=agent_id, attacker=ip)
        await asyncio.sleep(gap)


async def story(state: State):
    """A scripted 3-minute walkthrough for presenting."""
    cfg = state.cfg
    ip = cfg["attackers"][0]
    state.narrate("story", "Demo story started: quiet network, then an attacker shows up")
    for _ in range(3):
        await noise_once(state)
        await asyncio.sleep(2)
    await ssh_bruteforce(state, attacker=ip)
    await asyncio.sleep(15)
    state.narrate("story", f"Same attacker {ip} pivots to the web tier (repeat offender)")
    await web_attack(state, attacker=ip)
    await asyncio.sleep(15)
    await fim_change(state)
    await asyncio.sleep(10)
    await malware(state)
    await asyncio.sleep(10)
    await vulnerability(state)
    state.narrate("story", f"{ip} keeps retrying: approve the block in NeuralWatch and watch it stop")
    await persistent_attacker(state, "ssh_bruteforce", ip, None, int(cfg["simulation"]["persistence_rounds"]), 25)
    state.narrate("story", "Demo story finished")


async def auto_loop(state: State):
    while True:
        sim = state.cfg["simulation"]
        base = max(5.0, float(sim["interval_seconds"]))
        await asyncio.sleep(random.uniform(base * 0.5, base * 1.5))
        if not state.auto:
            continue
        weights = {k: float(v) for k, v in (sim.get("weights") or {}).items() if k in SCENARIOS and float(v) > 0}
        if not weights:
            continue
        name = random.choices(list(weights), weights=list(weights.values()))[0]
        if name in NETWORK_SCENARIOS and random.random() < 0.35:
            ip = _attacker(state, None)
            state.scenarios_launched += 1
            asyncio.create_task(_safe(state, persistent_attacker(
                state, name, ip, None, int(sim["persistence_rounds"]), base)))
        else:
            launch(state, name)


async def noise_loop(state: State):
    while True:
        per_min = float(state.cfg["simulation"]["noise_per_minute"])
        if per_min <= 0 or not state.auto:
            await asyncio.sleep(10)
            continue
        await asyncio.sleep(random.expovariate(per_min / 60.0))
        if state.auto:
            await noise_once(state)


async def heartbeat_loop(state: State):
    while True:
        for a in state.agents.values():
            a.heartbeat()
        for ip in list(state.blocks):
            state.is_blocked(ip)  # expire old blocks
        await asyncio.sleep(5)
