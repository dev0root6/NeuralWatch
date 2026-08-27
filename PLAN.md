# NeuralWatch — Build Plan

## Tech Stack

| Layer | Choice | Why |
|---|---|---|
| Triage model serving | Ollama (local, GGUF, Q4_K_M) | Free, local, no API cost, matches your 8GB box |
| Agent backend | Python 3.11 + FastAPI | Async, matches your existing stack (Andavar, Zuzumako, Baadhal) |
| Agent DB | SQLite | Zero-infra, matches your other projects' logging pattern |
| Alert source | Wazuh Indexer (OpenSearch API) over Tailscale | Same schema as training data |
| Human approval | Discord bot (discord.py) + webhook | Already planned, fits NetworkNinjas' existing Discord presence |
| Dashboard | React + TypeScript (Vite), no framework CSS | Minimal, fast, no Next.js overhead needed for a local ops dashboard |
| Dashboard <-> Agent | REST (fetch) against FastAPI, polling every few seconds | Simple; swap for WebSocket later if latency matters |
| Process management | plain systemd services or tmux, your call | Matches homelab (Portainer/Beszel already running) |

## Repo Layout

```
neuralwatch/
├── PLAN.md
├── scripts/
│   └── setup_model.sh          # clone HF model -> GGUF -> quantize -> ollama create
├── agent/
│   ├── requirements.txt
│   ├── .env.example
│   ├── config.py                # all env-driven settings
│   ├── db.py                    # sqlite schema + logging helpers
│   ├── ollama_client.py         # calls local Ollama, parses/validates verdict JSON
│   ├── wazuh_client.py          # auth + query against Wazuh Indexer/API
│   ├── decision_gate.py         # manual/automate + confidence + destructive-action logic
│   ├── discord_bot.py           # approval buttons + alert posting
│   ├── fetchers/
│   │   ├── poller.py            # pull mode
│   │   └── webhook.py           # push mode (FastAPI route)
│   └── main.py                  # wires everything, exposes API for dashboard
└── dashboard/
    ├── package.json
    ├── vite.config.ts
    └── src/
        ├── main.tsx
        ├── App.tsx
        └── index.css
```

## Data Flow

1. Fetcher (pull or push, `NEURALWATCH_FETCH_MODE`) gets raw Wazuh alert.
2. `wazuh_client.py` normalizes it to the same compact shape used in training
   (timestamp, agent, rule_id, rule_level, description, groups, full_log).
3. `ollama_client.py` sends it to `neuralwatch-triage` model, gets back
   `severity / action / confidence / reasoning`, validated against a strict
   schema (bad JSON = discarded + logged, never acted on).
4. `decision_gate.py` decides: auto-execute, or send to Discord for approval.
   Destructive actions (`block_ip`, `isolate_host`) always need approval,
   regardless of mode — this is not configurable, by design.
5. Every alert, verdict, gate decision, and outcome (including human
   overrides) is written to SQLite.
6. Dashboard polls the agent's REST API (`/api/alerts`, `/api/stats`) and
   renders a live triage feed + pending-approval queue + basic stats.

## Dashboard Scope (kept minimal on purpose)

- **Live feed**: recent alerts with severity, action, confidence, reasoning
- **Pending approvals**: destructive actions awaiting a human decision, with
  approve/deny buttons that call the agent API directly (in addition to
  Discord — dashboard is a second surface, not a replacement)
- **Stats strip**: alerts today, auto-executed count, pending count, model
  status (reachable/unreachable)
- No auth built in yet — this is a local/homelab tool. Flag before exposing
  beyond localhost/Tailscale.

## What's Deliberately Out of Scope for This Pass

- Wazuh Active Response wiring (the actual `iptables`/isolate execution) —
  stubbed as a function you fill in once you've decided exact mechanism
- Feedback-loop export script (SQLite -> retraining JSONL) — separate task
- Auth/multi-user on the dashboard
