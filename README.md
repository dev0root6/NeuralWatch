# NeuralWatch

An agent that sits between Wazuh and a local LLM: it pulls alerts, gives the
model the context it needs to judge them, and — when you let it — carries out
the containment the model decides on, without waiting for a human.

See `PLAN.md` for the original architecture. This README covers running it and,
more importantly, arming it.


**Product demo (3:42, with narration):** [docs/media/NeuralWatch-product-demo.mp4](docs/media/NeuralWatch-product-demo.mp4).
It covers the concept, the architecture, a live SSH brute force from detection to
containment, and Wazuh failover to the backup SIEM.

## The console

![Arming state and decision pipeline](media/1st.png)

The top of the console answers the two questions that matter at a glance. The **arming bar**
states the agent's authority in words rather than leaving it to a toggle position — here it
reads *Armed · live*, and the hazard striping appears only when actions are genuinely reaching
Wazuh, never in dry run. The **decision pipeline** below it is the signature panel: four stages
with the drop-off under each one, so you can see where alerts are dying. In this capture, 60
ingested, 15 suppressed as repeat-benign, 1 triage failure, 32 routed to a human, and 3
containment actions issued.

![Response ledger and contained IPs](media/2nd.png)

The **response ledger** records every action *and every refusal*, which is the more useful half.
Row `#59` is the rail doing its job: the model asked to block `100.69.1.2`, and the executor
refused because that address sits inside the protected Tailscale range. Row `#52` is a dry-run
decision — recorded in full, never sent. Below it, **contained source IPs** with a release
control per address.

![Approval queue](media/3rd.png)

Each queued card carries the model's own reasoning, then a `gate` line saying exactly why it
was queued instead of executed — `confidence 0.55 below MIN_ACTION_CONFIDENCE 0.6`, or
`destructive action needs a human — confidence 0.79 below autonomous floor 0.85`. That line is
the fastest way to tune your thresholds: it tells you which precondition was binding.

![Monitored hosts and noise profile](media/4th.png)

**Monitored hosts** from the cached Wazuh inventory, and the **noise profile** ranking source
IPs, hosts, and rules over 24h — what to tune or suppress next.

![Triage feed](media/5th.png)

The **triage feed** is the chronological record. `AGENT ACTED` marks verdicts the agent carried
out itself, `LOW CONF` marks those below the action floor, and the source IP is shown inline so
brute-force patterns are visible without opening anything.

Full documentation lives at `/docs.html` when the dashboard is running, or in
[`dashboard/public/docs.html`](dashboard/public/docs.html).

## Docker

- **Run NeuralWatch against your Wazuh:** [deploy/README.md](deploy/README.md).
  Agent + dashboard as containers, configured from your existing `agent/.env`:

  ```bash
  cd deploy && docker compose up -d --build     # dashboard on http://localhost:8090
  ```

- **Demo without a Wazuh:** [lab/README.md](lab/README.md). The whole stack plus
  MiniSIEM, a simulated Wazuh-compatible SIEM with an attack launcher:

  ```bash
  cd lab && docker compose up -d --build        # console :5601 · dashboard :8080
  ```

Both work the same on Windows, macOS and Linux.

## 1. Set up the model (once, on your local serving box)

```bash
cd scripts
chmod +x setup_model.sh
./setup_model.sh
```

This clones `dev0root6/neuralwatch-triage-3b` from Hugging Face, converts it
to GGUF, quantizes (Q4_K_M by default), and loads it into Ollama as
`neuralwatch-triage`.

> **The shipped modelfile sets `repeat_penalty 1.3`, and that value breaks the
> model's output.** Every valid action word (`none`, `monitor`, `investigate`,
> `block_ip`, `isolate_host`) appears in the instruction prompt, so a repeat
> penalty punishes the model for emitting any of them. The result was
> `action: ""` and `confidence: 0` on the overwhelming majority of alerts —
> 696 of the first 1015 triaged events in this repo's database. The agent now
> overrides it per request via `OLLAMA_REPEAT_PENALTY=1.0`, so you do not need
> to rebuild the model, but fix it in the Modelfile if you ever recreate it.

## 2. Run the agent

```bash
cd agent
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# edit .env: WAZUH_USER, WAZUH_PASS, WAZUH_API_USER, WAZUH_API_PASS, DISCORD_*

uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

One process now runs everything: the API, the poller, the multi-module
scheduler, and the Discord approval bot. There is no second terminal — the bot
used to be started separately, which meant the API process held a `Bot` that
had never logged in and silently dropped every approval request.

## 3. Run the dashboard

```bash
cd dashboard
npm install
npm run dev
```

Open http://localhost:5173 — it proxies `/api` to the agent on port 8000.

## Autonomy

The point of the agent is that the model acts. Wazuh flags a brute force, the
model decides `block_ip`, and the agent issues the Active Response itself.

It ships **off**. Turning it on is deliberate, and reversible from the
dashboard's control bar at any moment.

```bash
# arm it, still in dry run — decisions are made and logged, nothing reaches Wazuh
curl -X POST localhost:8000/api/control -H 'Content-Type: application/json' \
     -d '{"autonomy_enabled": true, "mode": "automate", "dry_run": true}'

# watch the ledger for a while
curl localhost:8000/api/actions

# go live
curl -X POST localhost:8000/api/control -H 'Content-Type: application/json' \
     -d '{"dry_run": false}'

# kill switch — takes effect immediately, survives a restart
curl -X POST localhost:8000/api/control -H 'Content-Type: application/json' \
     -d '{"autonomy_enabled": false, "mode": "manual"}'
```

### What has to line up before the model acts alone

All seven, or it degrades to human approval (`decision_gate.py`):

1. `AUTONOMOUS_ACTIONS=true`
2. mode is `automate`
3. the action is in `AUTONOMOUS_ALLOWED_ACTIONS` — `block_ip` by default;
   `isolate_host` is excluded, because cutting a host off the network is a much
   worse thing to get wrong than dropping one attacker IP
4. confidence ≥ `AUTONOMOUS_MIN_CONFIDENCE` (0.85, above the normal bar)
5. the Wazuh alert's own `rule.level` ≥ `AUTONOMOUS_MIN_RULE_LEVEL` (7) — a
   confident verdict on a trivial alert still doesn't firewall anyone
6. the two-pass re-check agreed with itself; a model that can't reproduce its
   own answer doesn't act unsupervised
7. there is a source IP to act on

### Blast-radius rails

Enforced at execution time in `actions.py`, after the gate, because they depend
on live state. A rail refusal doesn't drop the alert — it routes it to human
approval with the reason attached.

| Rail | Default |
|---|---|
| `NEVER_BLOCK_CIDRS` | loopback, **`100.64.0.0/10` (Tailscale)**, link-local |
| `NEVER_BLOCK_AGENT_IPS` | never firewall a registered Wazuh agent |
| `AUTONOMOUS_MAX_ACTIONS_PER_HOUR` | 10, then everything falls back to approval |
| `BLOCK_COOLDOWN_SECONDS` | 3600 — don't re-issue a block for an IP already contained |

The Tailscale range is in there because your Wazuh box is at `100.69.1.3` and
this agent's host is `100.69.1.2`. Without that rail, a model that decides your
own management IP is brute-forcing you locks you out of the box remotely. Add
your own management and VPN subnets.

`POST /api/unblock/{ip}` clears an IP from the ledger. It does **not** push an
unblock to Wazuh — stock `firewall-drop` has `timeout_allowed: yes` and expires
on its own. If you run it without a timeout, remove the rule on the agent.

## API

| Route | Purpose |
|---|---|
| `GET /api/alerts`, `/api/pending`, `/api/stats` | dashboard feed |
| `GET /api/actions` | every action taken or refused, AI and human |
| `GET /api/blocks`, `POST /api/unblock/{ip}` | block ledger |
| `GET/POST /api/control` | autonomy state + kill switch |
| `POST /api/approve/{id}`, `/api/deny/{id}` | human decisions |
| `POST /api/test-alert` | run a synthetic alert through the real pipeline |
| `GET /api/export-feedback` | reviewed events as retraining JSONL |

`POST /api/test-alert` accepts `src_ip`, so you can exercise the containment
path without waiting for a real attack. Rails still apply — aim it at a
`100.x` address and it will be refused on purpose. Discord notifications are
suppressed for test-sourced alerts.

## Notes

- **No auth on the API.** `DASHBOARD_ORIGINS` is now an explicit CORS
  allowlist rather than `*`, which closes the cross-origin path, but anything
  that can reach port 8000 directly can still approve an action. Keep it on
  localhost/Tailscale, and set `WEBHOOK_TOKEN` if you run push mode.
- **`agent/.cred` holds a plaintext SSH password.** Nothing in the codebase
  reads it. Delete it or move it into a password manager.
- Timestamps in Indexer queries are epoch **milliseconds** (`wazuh_client._gt`).
  They were being sent as seconds, which OpenSearch read as a 1970 date, so
  every query matched every document and the poller re-triaged the same oldest
  200 alerts forever. If you add a query, use `_gt()`.
- A triage call takes 40–70s on this hardware, and the second pass doubles it
  for high/critical verdicts. `OLLAMA_TIMEOUT_SECONDS` is 240 for that reason.
- `.gitignore` covers `.env`, `.cred`, the database, and the venv. This repo is
  not under version control yet — check it before the first `git add .`.
