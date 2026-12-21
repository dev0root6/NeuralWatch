"""
Central config, loaded from .env. Nothing else in this codebase should
read os.environ directly — import `settings` from here.

Runtime-mutable settings (autonomy on/off, mode) live in runtime.py, which
is DB-backed so a kill-switch flip survives a restart. Read those through
runtime.get_mode() / runtime.autonomy_enabled(), never off `settings`
directly, or the kill switch won't be honoured.
"""
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Fetch mode
    neuralwatch_fetch_mode: str = "pull"          # pull | push
    poll_interval_seconds: int = 30
    # Real-time guard: if the saved checkpoint is older than this, the poller
    # fast-forwards to (now - this) on startup instead of replaying the whole
    # gap oldest-first. Without it, a long downtime means the model grinds
    # through weeks of history before it ever reaches a live attack — the feed
    # is no longer real-time. Set to 0 to disable and always replay from the
    # saved checkpoint. Default: 10 minutes of catch-up.
    poller_max_backlog_seconds: int = 600

    # Shared secret required in the X-NeuralWatch-Token header on POST /webhook.
    # Empty = no auth (only safe if the port is unreachable from anywhere you
    # don't control — the webhook injects alerts straight into triage).
    webhook_token: str = ""

    # Wazuh
    wazuh_indexer_url: str = "https://100.69.1.3:9200"
    wazuh_api_url: str = "https://100.69.1.3:55000"
    wazuh_user: str = ""                          # Indexer (OpenSearch) basic auth — e.g. 'admin'
    wazuh_pass: str = ""
    # Manager API (port 55000) uses a SEPARATE local user store from the
    # Indexer — in the official wazuh-docker single-node stack this is the
    # 'wazuh-wui' service account defined in docker-compose.yml, not 'admin'.
    # Falls back to wazuh_user/wazuh_pass if unset, for installs where they
    # really are the same account.
    wazuh_api_user: str = ""
    wazuh_api_pass: str = ""
    wazuh_verify_ssl: bool = False

    # ── Backup SIEM (failover) ───────────────────────────────────────────
    # A second Wazuh-compatible SIEM (e.g. MiniSIEM in backup mode, fed by
    # syslog) that NeuralWatch switches to when the primary stops answering,
    # and switches back from when it recovers. Empty URL = failover disabled.
    # While on the backup, Active Response is paused: the backup can't run
    # commands on your hosts, so block verdicts wait for a human instead.
    wazuh_backup_indexer_url: str = ""
    wazuh_backup_api_url: str = ""
    wazuh_backup_user: str = ""
    wazuh_backup_pass: str = ""
    wazuh_backup_api_user: str = ""
    wazuh_backup_api_pass: str = ""
    # Primary must fail continuously this long before switching over, so a
    # Wazuh restart or one dropped probe doesn't flap the feed.
    failover_after_seconds: int = 90
    # Probe cadence, and how many consecutive good probes bring us back.
    failover_probe_seconds: int = 15
    failback_successes: int = 3

    @property
    def failover_enabled(self) -> bool:
        return bool(self.wazuh_backup_indexer_url.strip())

    @property
    def wazuh_api_user_effective(self) -> str:
        return self.wazuh_api_user or self.wazuh_user

    @property
    def wazuh_api_pass_effective(self) -> str:
        return self.wazuh_api_pass or self.wazuh_pass

    # Wazuh Indexer index patterns — override via env if your instance uses
    # non-standard names (check _cat/indices on the Indexer to confirm).
    wazuh_index_alerts: str = "wazuh-alerts-*"
    wazuh_index_vuln: str = "wazuh-states-vulnerabilities-*"

    # Ollama
    ollama_url: str = "http://localhost:11434"
    ollama_model: str = "neuralwatch-triage"
    # A 3B model on CPU takes 40-70s per call on this box, and the second-pass
    # check doubles that. 60s was cutting real triage off mid-generation and
    # surfacing as "triage failed".
    ollama_timeout_seconds: float = 240.0
    # OVERRIDES the modelfile. neuralwatch-triage ships with repeat_penalty
    # 1.3, which penalises tokens that already appeared in the prompt — and
    # every valid action word (none/monitor/investigate/block_ip/isolate_host)
    # appears in the instruction. The model was answering with action:"" and
    # confidence:0 on almost every alert as a direct result. 1.0 disables the
    # penalty and the model produces complete verdicts again.
    ollama_repeat_penalty: float = 1.0
    # Modelfile default is 2048, which the enrichment context can overflow —
    # a truncated prompt loses the alert itself, since context is prepended.
    ollama_num_ctx: int = 8192

    # Autonomy — baseline gate
    neuralwatch_mode: str = "manual"              # manual | automate
    confidence_threshold: float = 0.9
    min_action_confidence: float = 0.6            # hard floor: below this, never auto-execute, regardless of mode
    destructive_actions: str = "block_ip,isolate_host"
    excluded_rule_groups: str = "sca"             # comma-separated rule groups to drop before triage
    excluded_rule_ids: str = ""                   # comma-separated rule IDs to drop before triage, e.g. "533"
    excluded_fim_paths: str = ""                  # comma-separated exact syscheck paths to drop (FIM noise like /etc/resolv.conf)

    # ── Autonomous response ───────────────────────────────────────────────
    # Master switch: when False, destructive actions ALWAYS wait for a human,
    # which is the original hardcoded behaviour. Turning this on is what lets
    # the model contain a threat by itself. Off by default on purpose.
    autonomous_actions: bool = False
    # Log the decision and record it, but never call Wazuh Active Response.
    # Leave True until you've watched the feed and trust the verdicts.
    autonomous_dry_run: bool = True
    # Which destructive actions the model may take unattended. isolate_host is
    # deliberately NOT in the default — cutting a host off the network is a
    # much worse thing to get wrong than dropping one attacker IP.
    autonomous_allowed_actions: str = "block_ip"
    # Higher bar than confidence_threshold: this gates irreversible-ish actions.
    autonomous_min_confidence: float = 0.85
    # Minimum Wazuh rule.level the alert itself must carry. Stops a confident
    # model verdict on a level-3 informational alert from firewalling anyone.
    autonomous_min_rule_level: int = 7
    # Circuit breaker: refuse (and fall back to human approval) past this many
    # AI-executed destructive actions in a rolling hour.
    autonomous_max_actions_per_hour: int = 10
    # Don't re-issue a block for an IP blocked this recently — Wazuh's
    # firewall-drop already has its own timeout; re-firing just spams the AR queue.
    block_cooldown_seconds: int = 3600

    # ── Blast-radius rails (always enforced, even with autonomy on) ────────
    # Never block anything in these ranges. Defaults cover loopback, the
    # Tailscale CGNAT range (100.64.0.0/10 — your Wazuh box lives at
    # 100.69.1.3), and link-local. Add your own management/VPN subnets.
    never_block_cidrs: str = "127.0.0.0/8,::1/128,100.64.0.0/10,169.254.0.0/16,fe80::/10"
    # Also refuse to block any IP that belongs to a registered Wazuh agent —
    # those are the machines you're protecting, not the attacker.
    never_block_agent_ips: bool = True

    # Dashboard CORS. Wildcard here + no auth on /api/approve means any page
    # your browser loads could fire an Active Response, so this is an explicit
    # allowlist now. Add your Tailscale dashboard origin if you use one.
    dashboard_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Scheduled multi-module scanner & agent inventory
    scan_interval_seconds: int = 60              # seconds between full module sweeps
    wazuh_agent_poll_seconds: int = 60          # seconds between agent inventory polls
    agent_stale_threshold_seconds: int = 120    # threshold to flag stale agent keep-alive
    # Cap on the in-memory dedup set; oldest ids are evicted past this.
    seen_ids_max: int = 50_000

    # RAG context injection (rule definition + host vulnerability lookup)
    rule_cache_ttl_seconds: int = 3600
    vuln_lookup_min_severity: str = "medium"      # info|low|medium|high|critical — gates on alert rule_level, see pipeline.py
    # Window for the source-IP reputation lookup injected ahead of the alert.
    srcip_history_window_seconds: int = 86400

    # Frequency / baseline suppression — repeat benign (rule_id, agent_id) pairs
    # stop reaching the model once they've been triaged benign this many times
    # in the window. Never applies if that pair has ever been high/critical or
    # produced a destructive-action verdict in the window — see pipeline.py.
    suppression_window_seconds: int = 3600
    suppression_threshold: int = 5

    # Two-pass disagreement flag — re-queries high/critical verdicts a second
    # time at a HIGHER temperature (a second call at the same low temperature
    # would just echo the first, telling you nothing about model instability).
    enable_second_pass: bool = True
    second_pass_min_severity: str = "high"        # info|low|medium|high|critical — only re-check at/above this
    second_pass_temperature: float = 0.8
    # A flagged disagreement means the model is unstable on this input. When
    # True, that alone disqualifies the verdict from autonomous execution.
    disagreement_blocks_autonomy: bool = True

    # Discord — approval flow. Runs INSIDE the API process (see main.py
    # lifespan); leave the token empty to disable it entirely.
    discord_bot_token: str = ""
    discord_channel_id: str = ""
    discord_webhook_url: str = ""

    # Discord — high/critical severity alert webhook (separate channel/URL)
    # Leave empty to disable high/critical notifications without breaking anything.
    discord_alert_webhook_url: str = ""

    # Storage
    db_path: str = "./neuralwatch.db"

    # Agent API
    agent_api_host: str = "0.0.0.0"
    agent_api_port: int = 8000

    @property
    def destructive_actions_list(self) -> list[str]:
        return [a.strip() for a in self.destructive_actions.split(",") if a.strip()]

    @property
    def excluded_rule_groups_list(self) -> list[str]:
        return [g.strip().lower() for g in self.excluded_rule_groups.split(",") if g.strip()]

    @property
    def excluded_rule_ids_list(self) -> list[str]:
        return [r.strip() for r in self.excluded_rule_ids.split(",") if r.strip()]

    @property
    def excluded_fim_paths_list(self) -> list[str]:
        return [f.strip() for f in self.excluded_fim_paths.split(",") if f.strip()]

    @property
    def autonomous_allowed_actions_list(self) -> list[str]:
        return [a.strip() for a in self.autonomous_allowed_actions.split(",") if a.strip()]

    @property
    def never_block_cidrs_list(self) -> list[str]:
        return [c.strip() for c in self.never_block_cidrs.split(",") if c.strip()]

    @property
    def dashboard_origins_list(self) -> list[str]:
        return [o.strip() for o in self.dashboard_origins.split(",") if o.strip()]


settings = Settings()
