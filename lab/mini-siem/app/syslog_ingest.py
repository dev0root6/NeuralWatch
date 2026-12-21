"""
Backup-mode ingestion: receive real syslog (UDP and TCP), decode the log
types that matter most for NeuralWatch's containment decisions, and write
Wazuh-shaped alerts with the same rule IDs a Wazuh manager would use.

Covered: sshd (invalid users, failed and accepted logins, brute-force
correlation), sudo (failed attempts, not in sudoers, root commands), web
access logs in combined format (SQLi, XSS, traversal, scanning, attacks that
returned 200) and kernel firewall drops (port-scan correlation). Not covered:
FIM, rootcheck/malware and vulnerability state, which need a Wazuh agent.
Lines that match nothing are counted and dropped.
"""
from __future__ import annotations

import asyncio
import logging
import re
import time
from collections import defaultdict, deque

from . import catalog
from .state import Agent, State

log = logging.getLogger("minisiem.syslog")

# ── framing / header parsing ────────────────────────────────────────────────

_RFC5424 = re.compile(r"^<(\d{1,3})>1 (\S+) (\S+) (\S+) (\S+) (\S+) (?:-|\[.*?\]) ?(.*)$")
_RFC3164 = re.compile(
    r"^(?:<(\d{1,3})>)?(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) (\S+) ([^:\[\s]+)(?:\[(\d+)\])?: ?(.*)$")


def parse_header(line: str) -> tuple[str, str, str] | None:
    """-> (hostname, program, message), or None if not syslog-shaped."""
    m = _RFC5424.match(line)
    if m:
        _, _, host, app, _, _, msg = m.groups()
        return host, app, msg
    m = _RFC3164.match(line)
    if m:
        _, host, prog, _, msg = m.groups()
        return host, prog, msg
    return None


# ── correlation (Wazuh frequency rules) ─────────────────────────────────────

class Window:
    """Fire once when `count` events for one key land inside `seconds`."""

    def __init__(self, count: int, seconds: float):
        self.count, self.seconds = count, seconds
        self.hits: dict[str, deque] = defaultdict(deque)
        self.fired: dict[str, float] = {}

    def add(self, key: str) -> bool:
        now = time.time()
        q = self.hits[key]
        q.append(now)
        while q and now - q[0] > self.seconds:
            q.popleft()
        if len(q) >= self.count and now - self.fired.get(key, 0) > self.seconds:
            self.fired[key] = now
            q.clear()
            return True
        return False


def _win(rule_id: str) -> Window:
    r = catalog.RULES[rule_id]
    return Window(r["frequency"], r["timeframe"])


# ── decoders ────────────────────────────────────────────────────────────────

_SSH_INVALID = re.compile(r"Invalid user (\S*) from (\S+)(?: port (\d+))?")
_SSH_FAILED = re.compile(r"Failed (?:password|publickey|keyboard-interactive/pam) for (invalid user )?(\S+) from (\S+)(?: port (\d+))?")
_SSH_ACCEPT = re.compile(r"Accepted (\S+) for (\S+) from (\S+)(?: port (\d+))?")
_SUDO_NOTSUDOERS = re.compile(r"^\s*(\S+) : (?:user NOT in sudoers|.*not allowed to execute)")
_SUDO_FAILED = re.compile(r"^\s*(\S+) : (\d+) incorrect password attempts?")
_SUDO_ROOT = re.compile(r"^\s*(\S+) : .*USER=root ; COMMAND=(.*)$")
_WEB = re.compile(r'^(\S+) \S+ \S+ \[[^\]]+\] "(\S+) (\S+)[^"]*" (\d{3}) ')
_FW = re.compile(r"SRC=(\S+) DST=(\S+).*?(?:DPT=(\d+))?")

_SQLI = re.compile(r"(union(\s|%20|\+)+(all(\s|%20|\+)+)?select|select(\s|%20|\+).+(\s|%20|\+)from|'(\s|%20)*or(\s|%20)*'|%27(\s|%20)*or|;\s*drop(\s|%20)+table|sleep\(\d|benchmark\()", re.I)
_XSS = re.compile(r"(<script|%3cscript|javascript:|onerror=|%3cimg)", re.I)
_COMMON = re.compile(r"(\.\./|%2e%2e|/etc/passwd|/proc/self|cmd\.exe|/bin/sh|\.env$|wp-config|\.git/)", re.I)


class Ingestor:
    def __init__(self, state: State):
        self.s = state
        self.ssh_w = _win("5712")
        self.web_w = _win("31151")
        self.fw_w = _win("4151")
        self.ssh_invalid_seen: dict[str, float] = {}

    def _emit(self, rule: str, agent: Agent, data: dict, line: str, location: str):
        self.s.emit(rule, agent, data=data, full_log=line[:2000], location=location, scenario="syslog")
        self.s.syslog["alerts"] += 1

    def handle(self, line: str, peer_ip: str | None) -> bool:
        line = line.strip().replace("\x00", "")
        if not line:
            return False
        self.s.syslog["lines"] += 1
        self.s.syslog["last_ts"] = time.time()
        hdr = parse_header(line)
        if not hdr:
            return False
        host, prog, msg = hdr
        agent = self.s.agent_for(host, peer_ip)
        agent.seen(peer_ip)
        prog = prog.lower()
        done = False
        if prog.startswith("sshd"):
            done = self._sshd(agent, msg, line)
        elif prog == "sudo":
            done = self._sudo(agent, msg, line)
        elif prog in ("kernel", "ufw", "firewalld", "iptables") and "SRC=" in msg:
            done = self._fw(agent, msg, line)
        elif _WEB.match(msg):
            done = self._web(agent, msg, line, prog)
        if done:
            self.s.syslog["parsed"] += 1
        return done

    def _sshd(self, a: Agent, msg: str, line: str) -> bool:
        m = _SSH_INVALID.search(msg)
        if m:
            user, ip, port = m.groups()
            self.ssh_invalid_seen[ip] = time.time()
            self._emit("5710", a, {"srcip": ip, "srcport": port, "srcuser": user}, line, "/var/log/auth.log")
            self._ssh_count(a, ip, line)
            return True
        m = _SSH_FAILED.search(msg)
        if m:
            invalid, user, ip, port = m.groups()
            if not invalid:  # "invalid user" lines were already alerted as 5710
                self._emit("5716", a, {"srcip": ip, "srcport": port, "dstuser": user}, line, "/var/log/auth.log")
            self._ssh_count(a, ip, line)
            return True
        m = _SSH_ACCEPT.search(msg)
        if m:
            method, user, ip, port = m.groups()
            self._emit("5715", a, {"srcip": ip, "srcport": port, "dstuser": user}, line, "/var/log/auth.log")
            return True
        return False

    def _ssh_count(self, a: Agent, ip: str, line: str):
        if self.ssh_w.add(f"{a.id}|{ip}"):
            nonexistent = time.time() - self.ssh_invalid_seen.get(ip, 0) < self.ssh_w.seconds
            self._emit("5712" if nonexistent else "5720", a, {"srcip": ip}, line, "/var/log/auth.log")

    def _sudo(self, a: Agent, msg: str, line: str) -> bool:
        for rx, rule in ((_SUDO_NOTSUDOERS, "5405"), (_SUDO_FAILED, "5401")):
            m = rx.search(msg)
            if m:
                self._emit(rule, a, {"srcuser": m.group(1), "dstuser": "root"}, line, "/var/log/auth.log")
                return True
        m = _SUDO_ROOT.search(msg)
        if m:
            self._emit("5402", a, {"srcuser": m.group(1), "dstuser": "root", "command": m.group(2)[:200]},
                       line, "/var/log/auth.log")
            return True
        return False

    def _web(self, a: Agent, msg: str, line: str, prog: str) -> bool:
        ip, method, url, status = _WEB.match(msg).groups()
        code = int(status)
        data = {"srcip": ip, "protocol": method, "url": url[:500], "id": status}
        loc = f"/var/log/{prog}/access.log"
        attack = "31103" if _SQLI.search(url) else "31105" if _XSS.search(url) else "31104" if _COMMON.search(url) else None
        if attack:
            self._emit("31106" if 200 <= code < 300 else attack, a, data, line, loc)
        if 400 <= code < 500 and self.web_w.add(f"{a.id}|{ip}"):
            self._emit("31151", a, data, line, loc)
            attack = attack or "31151"
        return bool(attack) or 400 <= code < 500

    def _fw(self, a: Agent, msg: str, line: str) -> bool:
        m = _FW.search(msg)
        if not m:
            return False
        src, dst, dpt = m.groups()
        if self.fw_w.add(f"{a.id}|{src}"):
            self._emit("4151", a, {"srcip": src, "dstip": dst, "dstport": dpt, "action": "DROP"}, line, "/var/log/kern.log")
        return True


# ── servers ─────────────────────────────────────────────────────────────────

class _UDP(asyncio.DatagramProtocol):
    def __init__(self, ing: Ingestor):
        self.ing = ing

    def datagram_received(self, data: bytes, addr):
        for line in data.decode("utf-8", "replace").splitlines():
            self.ing.handle(line, addr[0])


async def _tcp_client(ing: Ingestor, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    peer = (writer.get_extra_info("peername") or ("?",))[0]
    buf = b""
    try:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            buf += chunk
            # RFC 6587: newline-delimited, or octet-counted ("<len> <msg>").
            while buf:
                m = re.match(rb"^(\d{1,6}) (<)", buf)
                if m:
                    n = int(m.group(1))
                    start = len(m.group(1)) + 1
                    if len(buf) < start + n:
                        break
                    ing.handle(buf[start:start + n].decode("utf-8", "replace"), peer)
                    buf = buf[start + n:].lstrip(b"\n")
                    continue
                nl = buf.find(b"\n")
                if nl < 0:
                    if len(buf) > 65536:  # runaway line: take it as one message
                        ing.handle(buf.decode("utf-8", "replace"), peer)
                        buf = b""
                    break
                ing.handle(buf[:nl].decode("utf-8", "replace"), peer)
                buf = buf[nl + 1:]
    except (ConnectionError, asyncio.IncompleteReadError):
        pass
    finally:
        if buf.strip():
            ing.handle(buf.decode("utf-8", "replace"), peer)
        writer.close()


async def serve(state: State, port: int):
    ing = Ingestor(state)
    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(lambda: _UDP(ing), local_addr=("0.0.0.0", port))
    server = await asyncio.start_server(lambda r, w: _tcp_client(ing, r, w), "0.0.0.0", port)
    state.narrate("system", f"backup mode: listening for syslog on UDP+TCP :{port}")
    log.info("syslog listener on udp/tcp %d", port)
    async with server:
        await server.serve_forever()
