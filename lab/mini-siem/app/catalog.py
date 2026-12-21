"""
Rule catalog for the simulator. IDs, levels, descriptions and groups follow
the stock Wazuh ruleset closely enough that NeuralWatch's module queries
(syscheck → FIM, rootcheck/malware → Malware, rule.mitre.id → MITRE, ...)
classify them exactly as they would on a real manager.

Served back to NeuralWatch through GET /rules for its RAG context.
"""

RULES: dict[str, dict] = {
    # ── SSH ───────────────────────────────────────────────────────────────
    "5710": {"level": 5, "description": "sshd: Attempt to login using a non-existent user",
             "groups": ["syslog", "sshd", "authentication_failed", "invalid_login"],
             "mitre": ("T1110.001", "Credential Access", "Password Guessing"), "decoder": "sshd"},
    "5712": {"level": 10, "description": "sshd: brute force trying to get access to the system. Non existent user.",
             "groups": ["syslog", "sshd", "authentication_failures"],
             "mitre": ("T1110", "Credential Access", "Brute Force"), "decoder": "sshd",
             "frequency": 8, "timeframe": 120},
    "5716": {"level": 5, "description": "sshd: authentication failed.",
             "groups": ["syslog", "sshd", "authentication_failed"],
             "mitre": ("T1110.001", "Credential Access", "Password Guessing"), "decoder": "sshd"},
    "5720": {"level": 10, "description": "sshd: Multiple authentication failures.",
             "groups": ["syslog", "sshd", "authentication_failures"],
             "mitre": ("T1110", "Credential Access", "Brute Force"), "decoder": "sshd",
             "frequency": 8, "timeframe": 120},
    "5715": {"level": 3, "description": "sshd: authentication success.",
             "groups": ["syslog", "sshd", "authentication_success"],
             "mitre": ("T1078", "Defense Evasion", "Valid Accounts"), "decoder": "sshd"},
    "5501": {"level": 3, "description": "PAM: Login session opened.",
             "groups": ["pam", "syslog", "authentication_success"], "decoder": "pam"},
    # ── sudo / privilege escalation ──────────────────────────────────────
    "5401": {"level": 5, "description": "Three failed attempts to run sudo",
             "groups": ["syslog", "sudo"],
             "mitre": ("T1548.003", "Privilege Escalation", "Sudo and Sudo Caching"), "decoder": "sudo"},
    "5402": {"level": 3, "description": "Successful sudo to ROOT executed.",
             "groups": ["syslog", "sudo"],
             "mitre": ("T1548.003", "Privilege Escalation", "Sudo and Sudo Caching"), "decoder": "sudo"},
    "5405": {"level": 10, "description": "Unauthorized user attempted to use sudo.",
             "groups": ["syslog", "sudo"],
             "mitre": ("T1548.003", "Privilege Escalation", "Sudo and Sudo Caching"), "decoder": "sudo"},
    # ── Web ───────────────────────────────────────────────────────────────
    "31101": {"level": 5, "description": "Web server 400 error code.",
              "groups": ["web", "accesslog", "attack"], "decoder": "web-accesslog"},
    "31103": {"level": 6, "description": "SQL injection attempt.",
              "groups": ["web", "accesslog", "attack", "sql_injection"],
              "mitre": ("T1190", "Initial Access", "Exploit Public-Facing Application"), "decoder": "web-accesslog"},
    "31104": {"level": 6, "description": "Common web attack.",
              "groups": ["web", "accesslog", "attack"],
              "mitre": ("T1190", "Initial Access", "Exploit Public-Facing Application"), "decoder": "web-accesslog"},
    "31105": {"level": 6, "description": "XSS (Cross Site Scripting) attempt.",
              "groups": ["web", "accesslog", "attack"],
              "mitre": ("T1189", "Initial Access", "Drive-by Compromise"), "decoder": "web-accesslog"},
    "31151": {"level": 10, "description": "Multiple web server 400 error codes from same source ip.",
              "groups": ["web", "accesslog", "web_scan", "recon"],
              "mitre": ("T1595.002", "Reconnaissance", "Vulnerability Scanning"), "decoder": "web-accesslog",
              "frequency": 14, "timeframe": 90},
    "31106": {"level": 12, "description": "A web attack returned code 200 (success).",
              "groups": ["web", "accesslog", "attack"],
              "mitre": ("T1190", "Initial Access", "Exploit Public-Facing Application"), "decoder": "web-accesslog"},
    # ── Network ───────────────────────────────────────────────────────────
    "4101": {"level": 5, "description": "Firewall drop event.",
             "groups": ["firewall", "firewall_drop"], "decoder": "iptables"},
    "4151": {"level": 10, "description": "Multiple Firewall drop events from same source.",
             "groups": ["firewall", "multiple_drops"],
             "mitre": ("T1046", "Discovery", "Network Service Discovery"), "decoder": "iptables",
             "frequency": 18, "timeframe": 45},
    # ── FIM ───────────────────────────────────────────────────────────────
    "550": {"level": 7, "description": "Integrity checksum changed.",
            "groups": ["ossec", "syscheck", "syscheck_entry_modified", "syscheck_file"],
            "mitre": ("T1565.001", "Impact", "Stored Data Manipulation"), "decoder": "syscheck_integrity_changed"},
    "554": {"level": 5, "description": "File added to the system.",
            "groups": ["ossec", "syscheck", "syscheck_entry_added", "syscheck_file"], "decoder": "syscheck_new_entry"},
    # ── Malware ───────────────────────────────────────────────────────────
    "510": {"level": 7, "description": "Host-based anomaly detection event (rootcheck).",
            "groups": ["ossec", "rootcheck"], "decoder": "rootcheck"},
    "521": {"level": 11, "description": "Possible kernel level rootkit",
            "groups": ["ossec", "rootcheck"],
            "mitre": ("T1014", "Defense Evasion", "Rootkit"), "decoder": "rootcheck"},
    "87105": {"level": 12, "description": "VirusTotal: Alert - malware detected by 41 engines",
              "groups": ["virustotal", "malware"],
              "mitre": ("T1204.002", "Execution", "Malicious File"), "decoder": "json"},
    # ── Housekeeping / noise ─────────────────────────────────────────────
    "533": {"level": 7, "description": "Listened ports status (netstat) changed (new port opened or closed).",
            "groups": ["ossec"], "decoder": "ossec"},
    "502": {"level": 3, "description": "Wazuh server started.", "groups": ["ossec"], "decoder": "ossec"},
    "651": {"level": 3, "description": "Host Blocked by firewall-drop Active Response",
            "groups": ["ossec", "active_response"], "decoder": "ar_log_json"},
}


def rule_doc(rule_id: str) -> dict:
    """The `rule` block of an alert document."""
    r = RULES[rule_id]
    doc = {"level": r["level"], "description": r["description"], "id": rule_id,
           "groups": list(r["groups"]), "firedtimes": 1, "mail": r["level"] >= 12}
    if "mitre" in r:
        tid, tactic, technique = r["mitre"]
        doc["mitre"] = {"id": [tid], "tactic": [tactic], "technique": [technique]}
    if "frequency" in r:
        doc["frequency"] = r["frequency"]
    return doc


def rule_api_item(rule_id: str) -> dict | None:
    """Shape of one item in the Manager API's GET /rules response."""
    r = RULES.get(rule_id)
    if not r:
        return None
    item = {"id": int(rule_id), "level": r["level"], "description": r["description"],
            "groups": list(r["groups"]), "filename": "0095-sshd_rules.xml" if r.get("decoder") == "sshd" else "mini-siem_rules.xml",
            "status": "enabled", "details": {}, "mitre": []}
    if "mitre" in r:
        item["mitre"] = [r["mitre"][0]]
    if "frequency" in r:
        item["details"] = {"frequency": str(r["frequency"]), "timeframe": str(r["timeframe"])}
    return item
