"""
mock-llm: a stand-in for the NeuralWatch triage model, speaking the Ollama
/api/generate protocol.

It is NOT the fine-tuned model. It is a handful of if-statements that read
the same alert JSON NeuralWatch sends and answer in the same verdict shape,
so the lab runs on any laptop without a GPU or a multi-GB download. Every
verdict's reasoning starts with "[mock-llm]" so nobody mistakes it for the
real thing. Swap it for the real model by pointing OLLAMA_URL at an Ollama
that has neuralwatch-triage loaded (see lab/README.md).
"""
from __future__ import annotations

import asyncio
import json
import os
import random
import re

import uvicorn
from fastapi import FastAPI, Request

DELAY = float(os.environ.get("MOCK_LLM_DELAY_SECONDS", "1.5"))
PORT = int(os.environ.get("MOCK_LLM_PORT", "11434"))

app = FastAPI(title="mock-llm (Ollama-compatible stub)")

SENSITIVE_PATHS = ("/etc/passwd", "/etc/shadow", "/etc/sudoers", "/root/.ssh", "/usr/bin/", "/bin/", "/tmp/", "/dev/shm", "/var/tmp")
NETWORK_ATTACK = {"authentication_failures", "web_scan", "recon", "multiple_drops", "attack", "sql_injection",
                  "authentication_failed", "invalid_login", "firewall_drop"}


def _extract_alert(prompt: str) -> dict:
    m = re.search(r"Alert:\s*(\{.*\})\s*\n\s*Respond with the JSON verdict", prompt, re.S)
    raw = m.group(1) if m else prompt[prompt.rfind("{"):]
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {}


def _repeat_offender(prompt: str, ip: str | None) -> bool:
    """NeuralWatch prepends the source IP's recent history as RAG context."""
    if not ip or f"Source IP: {ip}" not in prompt:
        return False
    m = re.search(r"Alerts from this IP in the last \d+h: (\d+)", prompt)
    return bool(m and int(m.group(1)) >= 3)


def triage(alert: dict, prompt: str) -> dict:
    level = alert.get("rule_level") or 0
    groups = set(alert.get("groups") or [])
    desc = (alert.get("description") or "")
    low = desc.lower()
    ip = alert.get("src_ip")
    path = alert.get("fim_path") or ""

    def v(sev, action, conf, why):
        if ip and _repeat_offender(prompt, ip) and action == "block_ip":
            conf, why = min(conf + 0.04, 0.99), why + " Source IP is a repeat offender."
        return {"severity": sev, "action": action, "confidence": round(conf, 2), "reasoning": f"[mock-llm] {why}"}

    if "vulnerability-detector" in groups or low.startswith("vulnerability"):
        if "severity: critical" in low:
            return v("high", "investigate", 0.86, "Critical CVE on a monitored host needs patching soon.")
        if "severity: high" in low:
            return v("medium", "investigate", 0.8, "High-severity CVE present; schedule a patch.")
        return v("low", "monitor", 0.75, "Lower-severity CVE; track it in the patch cycle.")
    if "active_response" in groups:
        return v("info", "none", 0.97, "Wazuh logging its own firewall-drop execution; no action needed.")
    if groups & {"rootcheck", "malware", "virustotal"} or "rootkit" in low or "malware" in low:
        conf = 0.9 if level >= 11 else 0.78
        return v("critical", "isolate_host", conf, f"Host shows signs of compromise ({desc.split(' [')[0]}); isolate it.")
    if "syscheck" in groups:
        if any(p in path for p in SENSITIVE_PATHS):
            return v("high", "investigate", 0.82, f"Sensitive file {path} changed outside a change window.")
        return v("low", "monitor", 0.72, f"File {path or 'on host'} changed; likely routine but worth watching.")
    if "sudo" in groups:
        if level >= 10:
            return v("high", "investigate", 0.8, "Unauthorized sudo use: a local account is trying to become root.")
        if level >= 5:
            return v("medium", "investigate", 0.7, "Repeated failed sudo attempts on the host.")
        return v("info", "none", 0.93, "Routine administrative sudo by a known user.")
    if ip and groups & NETWORK_ATTACK:
        if level >= 12:
            return v("critical", "block_ip", 0.95, f"External attack from {ip} succeeded against the web tier; contain the source.")
        if level >= 10:
            return v("high", "block_ip", 0.91, f"{desc.split(' [')[0]} from {ip}: an active external attack.")
        if level >= 6:
            return v("medium", "block_ip", 0.74, f"Exploit attempt from {ip}; blocking is reasonable but confirm.")
        return v("low", "monitor", 0.8, f"Single hostile probe from {ip}; watch for escalation.")
    if level <= 3:
        return v("info", "none", 0.95, "Informational event consistent with normal operations.")
    return v("low", "monitor", 0.66, "Unusual but isolated event; keep an eye on it.")


@app.get("/")
async def root():
    return "Ollama is running"


@app.get("/api/tags")
async def tags():
    return {"models": [{"name": "mock-llm:latest", "model": "mock-llm:latest", "size": 0,
                        "details": {"family": "rules", "parameter_size": "0B"}}]}


@app.get("/api/version")
async def version():
    return {"version": "mock-llm"}


@app.post("/api/generate")
async def generate(request: Request):
    body = await request.json()
    prompt = body.get("prompt", "")
    await asyncio.sleep(DELAY * random.uniform(0.6, 1.4))
    verdict = triage(_extract_alert(prompt), prompt) if prompt else {}
    return {"model": body.get("model", "mock-llm"), "response": json.dumps(verdict), "done": True,
            "done_reason": "stop"}


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=PORT, log_level="warning")
