"""Loads config.yaml, then lets environment variables override scalars."""
from __future__ import annotations

import copy
import os
from pathlib import Path

import yaml

_DEFAULTS = {
    "siem": {
        "name": "MiniSIEM",
        "indexer_user": "admin",
        "indexer_pass": "admin",
        "api_user": "wazuh-wui",
        "api_pass": "wazuh-wui",
        "max_alerts": 5000,
        "block_timeout_seconds": 600,
        "neuralwatch_dashboard_url": "http://localhost:8080",
        # demo: attack simulator. backup: real syslog in, no simulation.
        "mode": "demo",
        "host_timeout_seconds": 3600,
    },
    "simulation": {
        "auto": True,
        "interval_seconds": 45,
        "noise_per_minute": 3,
        "persistence_rounds": 6,
        "weights": {"ssh_bruteforce": 1},
    },
    "agents": [
        {"id": "000", "name": "minisiem-manager", "ip": "127.0.0.1", "os": "Ubuntu", "os_version": "22.04", "role": "manager"},
        {"id": "001", "name": "web-01", "ip": "10.10.0.11", "os": "Ubuntu", "os_version": "22.04", "role": "web"},
    ],
    "attackers": ["203.0.113.45"],
}

# env var -> (section, key, type)
_ENV = {
    "SIEM_NAME": ("siem", "name", str),
    "SIEM_INDEXER_USER": ("siem", "indexer_user", str),
    "SIEM_INDEXER_PASS": ("siem", "indexer_pass", str),
    "SIEM_API_USER": ("siem", "api_user", str),
    "SIEM_API_PASS": ("siem", "api_pass", str),
    "SIEM_MAX_ALERTS": ("siem", "max_alerts", int),
    "SIEM_BLOCK_TIMEOUT_SECONDS": ("siem", "block_timeout_seconds", int),
    "SIEM_NEURALWATCH_DASHBOARD_URL": ("siem", "neuralwatch_dashboard_url", str),
    "SIEM_MODE": ("siem", "mode", str),
    "SIEM_HOST_TIMEOUT_SECONDS": ("siem", "host_timeout_seconds", int),
    "SIEM_AUTO_ATTACK": ("simulation", "auto", bool),
    "SIEM_ATTACK_INTERVAL_SECONDS": ("simulation", "interval_seconds", float),
    "SIEM_NOISE_PER_MINUTE": ("simulation", "noise_per_minute", float),
    "SIEM_PERSISTENCE_ROUNDS": ("simulation", "persistence_rounds", int),
}


def _cast(value: str, typ):
    if typ is bool:
        return value.strip().lower() in ("1", "true", "yes", "on")
    return typ(value)


def load() -> dict:
    cfg = copy.deepcopy(_DEFAULTS)
    path = Path(os.environ.get("SIEM_CONFIG", "/config/config.yaml"))
    if path.is_file():
        data = yaml.safe_load(path.read_text()) or {}
        for section in ("siem", "simulation"):
            cfg[section].update(data.get(section) or {})
        for key in ("agents", "attackers"):
            if data.get(key):
                cfg[key] = data[key]
    for env, (section, key, typ) in _ENV.items():
        raw = os.environ.get(env)
        if raw not in (None, ""):
            cfg[section][key] = _cast(raw, typ)
    cfg["siem"]["mode"] = str(cfg["siem"]["mode"]).strip().lower()
    if cfg["siem"]["mode"] not in ("demo", "backup"):
        raise SystemExit(f"SIEM_MODE must be demo or backup, not {cfg['siem']['mode']!r}")
    if cfg["siem"]["mode"] == "backup":
        cfg["simulation"]["auto"] = False  # never mix simulated attacks into real data
    for a in cfg["agents"]:
        a["id"] = str(a["id"]).zfill(3)
    cfg["config_path"] = str(path) if path.is_file() else "(built-in defaults)"
    return cfg
