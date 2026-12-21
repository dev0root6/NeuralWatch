"""
Seed a throwaway NeuralWatch DB with deterministic rows for the e2e suite.

Run from agent/ with the agent venv and DB_PATH pointing at a temp file:

    cd agent && DB_PATH=/tmp/x.db venv/bin/python ../e2e/seed.py <run_id>

Never point DB_PATH at the real agent/neuralwatch.db. The script refuses to.
Prints a JSON manifest of what it created, which e2e.sh exports to the tests.
"""
import json
import os
import sys

if os.path.basename(os.environ.get("DB_PATH", "")) in ("", "neuralwatch.db"):
    sys.exit("seed.py: refusing to run without DB_PATH set to a throwaway database")

sys.path.insert(0, os.getcwd())
import db  # noqa: E402  (agent/ module, imported after the guard on purpose)

run_id = sys.argv[1] if len(sys.argv) > 1 else "local"
db.init_db()


def pending(desc: str, action: str, src_ip: str | None, severity: str, conf: float) -> int:
    raw = {
        "rule": {"id": "990001", "level": 10, "description": desc, "groups": ["e2e"]},
        "agent": {"id": "001", "name": "e2e-host", "ip": "127.0.0.1"},
    }
    if src_ip:
        raw["data"] = {"srcip": src_ip}
    compact = {"description": desc, "rule_id": "990001", "rule_level": 10, "src_ip": src_ip}
    eid = db.insert_event(
        source="test", raw_alert=raw, compact_input=json.dumps(compact),
        agent_id="001", agent_name="e2e-host", agent_ip="127.0.0.1",
        source_module="generic", rule_id="990001", rule_level=10, src_ip=src_ip,
    )
    db.update_verdict(eid, severity, action, conf, f"e2e seeded verdict for {desc}")
    db.update_gate_decision(eid, "pending_approval", "e2e seed: destructive action needs a human")
    return eid


# 203.0.113.0/24 is TEST-NET-3: documentation-only, never a real host.
manifest = {
    "deny": {"id": 0, "desc": f"E2E deny target {run_id}"},
    "approve": {"id": 0, "desc": f"E2E approve target {run_id}"},
    "spare": {"id": 0, "desc": f"E2E spare pending {run_id}"},
}
manifest["deny"]["id"] = pending(manifest["deny"]["desc"], "block_ip", "203.0.113.10", "high", 0.92)
manifest["approve"]["id"] = pending(manifest["approve"]["desc"], "block_ip", "203.0.113.20", "critical", 0.95)
manifest["spare"]["id"] = pending(manifest["spare"]["desc"], "isolate_host", None, "high", 0.70)

# A contained IP for the Release test. Dry run, so it never reached Wazuh.
manifest["block_ip"] = "203.0.113.99"
db.record_ip_block(manifest["block_ip"], "001", manifest["spare"]["id"], "ai", dry_run=True)

print(json.dumps(manifest))
