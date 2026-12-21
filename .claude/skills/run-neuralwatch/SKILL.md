---
name: run-neuralwatch
description: Build, run, and drive NeuralWatch (the FastAPI triage agent + React dashboard). Use when asked to start NeuralWatch, run the agent, run the dashboard, smoke-test the API, screenshot the dashboard, or exercise the approve/deny flow.
---

NeuralWatch is a FastAPI agent (port 8000, also serves the dashboard's REST API) plus a Vite/React dashboard (port 5173) that proxies `/api` to it. Drive both via `.claude/skills/run-neuralwatch/driver.sh` — it starts/stops both processes, curl-smoke-tests every dashboard route, screenshots the dashboard with headless Chromium, and can exercise the approve/deny flow against real data with an automatic revert. All paths below are relative to `neuralwatch/` (repo root).

The repo ships a real, populated `agent/neuralwatch.db` with live triage history (auto-executed events, ~67 pending approvals from an actual Wazuh feed) and a real `agent/.env` with a live Discord webhook and real Wazuh credentials for a homelab at `100.69.1.3`. That box is unreachable from this kind of container — the agent runs fine anyway (see Gotchas) — but never touch `deny-cycle` casually: it mutates real triage rows, even though it reverts them.

## Prerequisites

Already satisfied in this container — nothing to install:

```bash
python3 --version   # 3.14.7, agent venv already created at agent/venv
node --version       # via mise, dashboard/node_modules already installed
which sqlite3        # 3.53.4 — needed for the deny-cycle revert
which chromium        # /usr/bin/chromium — needed for screenshot
```

If starting from a fresh clone instead:

```bash
cd agent && python3 -m venv venv && source venv/bin/activate && pip install -r requirements.txt
cp .env.example .env   # then fill in WAZUH_*, DISCORD_* — see Gotchas if you don't have real creds
cd ../dashboard && npm install
```

## Run (agent path)

```bash
.claude/skills/run-neuralwatch/driver.sh start       # launches agent:8000 + dashboard:5173, waits for both to answer
.claude/skills/run-neuralwatch/driver.sh smoke        # curls every dashboard API route, exits non-zero on any non-200
.claude/skills/run-neuralwatch/driver.sh screenshot [path]   # headless-chromium screenshot, default /tmp/neuralwatch-dashboard.png
.claude/skills/run-neuralwatch/driver.sh deny-cycle   # denies the oldest pending event via the real API, verifies the count drops, reverts the DB row — safe even if interrupted mid-flow (trap-guarded)
.claude/skills/run-neuralwatch/driver.sh stop         # kills both by port (SIGTERM)
```

Logs land at `/tmp/neuralwatch-driver/{agent,dashboard}.log`.

| command | what it does |
|---|---|
| `start` | boots agent + dashboard, polls both ports until they answer (30s timeout each) |
| `smoke` | GET `/api/{health,alerts,pending,stats,top-noisy,wazuh-agents,host-status-events}`, asserts 200 |
| `screenshot [path]` | headless Chromium screenshot of `localhost:5173`; takes ~80-90s (see Gotchas), 100s hard timeout |
| `deny-cycle` | proves the approve/deny flow: POST `/api/deny/{id}` on the oldest pending row, confirms `pending_approval` count drops by 1, then `UPDATE events SET human_decision=NULL` to restore it — the revert runs in a `trap ... EXIT` so it fires even on Ctrl-C or a mid-script crash |
| `stop` | `lsof -ti:PORT -sTCP:LISTEN \| xargs kill` for both 8000 and 5173 |

Direct invocation without the driver, if you only need the API:

```bash
cd agent && source venv/bin/activate && uvicorn main:app --host 0.0.0.0 --port 8000 --reload
curl http://localhost:8000/api/health   # {"status":"ok","wazuh_connected":false}
```

## Run (human path)

```bash
cd agent && source venv/bin/activate && uvicorn main:app --host 0.0.0.0 --port 8000 --reload
cd dashboard && npm run dev   # -> http://localhost:5173, proxies /api to :8000
```

Discord approvals (separate process, needs a real `DISCORD_BOT_TOKEN` — not started by the driver, not smoke-tested, since it connects to a live bot):

```bash
cd agent && source venv/bin/activate && python3 discord_bot.py
```

## Test

Playwright e2e suite in `e2e/`, run via `scripts/e2e.sh`. Default mode boots an isolated agent (:8110, temp seeded DB, Wazuh/Discord blanked, dry run forced) plus dashboard (:5180) and tears both down on exit, so it never touches the real DB or stack.

```bash
scripts/e2e.sh                    # full suite (~35s with --no-model, ~1.5min with real Ollama)
scripts/e2e.sh --no-model         # skip Ollama, realtime test expects "triage failed"
scripts/e2e.sh --headed | --ui    # watch it / Playwright UI mode
scripts/e2e.sh --live [--loop 60] # read-only @readonly checks against the running :8000/:5173
```

`smoke` and `deny-cycle` above still work against the real stack.

## Gotchas

- **Wazuh at `100.69.1.3` is unreachable from a generic container** (it's a Tailscale-only homelab box). The agent starts and serves the API fine regardless — `wazuh_connected` just reports `false`, and the background poller/scheduler log periodic errors (`Poller error:`, `Failed to fetch Wazuh agents from Indexer:`, `Scheduler: module 'X' fetch failed`) every 30-60s. That's expected, not a crash — don't chase it.
- **Dashboard screenshot takes ~80-90s, not ~5s.** The page itself finishes loading in ~2s (verified with `--enable-logging=stderr`), but this container's Chromium blocks its own exit on GCM push-registration retries (`Registration response error message: DEPRECATED_ENDPOINT`, exponential backoff at t=7s, t=35s, ...). `--disable-background-networking` / `--disable-sync` do **not** suppress this in this build — tried both, still hung. The only real fix is a long enough timeout; the driver uses 100s. Don't shrink it without re-verifying.
- **`.env` has live secrets** (real `WAZUH_PASS`, a real `DISCORD_WEBHOOK_URL`). Never commit it, never print it, never route test traffic through the real Discord webhook — it's currently only reachable because `DISCORD_ALERT_WEBHOOK_URL` is empty (disabled) and no real Wazuh alerts can flow in from this container, so nothing pings it during a normal `start`/`smoke`/`screenshot` run. Don't set `DISCORD_ALERT_WEBHOOK_URL` or point `WAZUH_INDEXER_URL` at a reachable Wazuh instance while testing unless you mean to fire real notifications.
- **`deny-cycle` mutates real production rows.** It reverts via SQLite `UPDATE`, and that revert is `trap`-guarded so it still runs if the script is killed mid-flow (verified: `kill -TERM` between the deny POST and the revert still restores the row). But don't run it in a loop or against a repo whose `neuralwatch.db` you care about without understanding this.
- **This repo has no `.git`.** It's not version-controlled at all yet — worth flagging to whoever owns this, separately from this skill.

## Troubleshooting

- **`deny-cycle` prints "no pending events to test against — skip deny-cycle"**: the real `pending_approval` queue is empty. Not an error — nothing to safely test against, so it exits 0 without touching anything.
- **`screenshot` returns before the file exists / file is 0 bytes**: something ate the 100s timeout budget (e.g. dashboard not actually up yet). Run `start` first and confirm `curl http://localhost:5173/` returns 200 before calling `screenshot`.
- **`start` hangs on "waiting for agent on :8000"**: usually a stale process already holding the port from a previous run that didn't get `stop`'d. Run `stop` first, or `lsof -ti:8000 -sTCP:LISTEN | xargs kill` manually, then retry.
