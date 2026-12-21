# NeuralWatch Lab

A self-contained demo of NeuralWatch, in Docker. It runs the real NeuralWatch
agent and dashboard against **MiniSIEM**, a small simulated SIEM that speaks
the same APIs as Wazuh. You launch attacks in MiniSIEM, NeuralWatch triages
them, and when you approve a block, MiniSIEM's firewall drops the attacker.

The same commands work on Windows, macOS and Linux.

```
 ┌─────────────── MiniSIEM ───────────────┐      ┌──────────── NeuralWatch ─────────────┐
 │ attack simulator                       │      │                                      │
 │    │ Wazuh-shaped alerts               │ pull │ poller + 5-module scheduler          │
 │    ▼                                   │◀─────│    │ enrich: rule, CVEs, IP history  │
 │ Indexer API                     :9200  │      │    ▼                                 │
 │ Manager API                     :55000 │      │ triage model (mock-llm or Ollama)    │
 │   agents, rules, active-response       │      │    ▼                                 │
 │    ▲                                   │      │ decision gate ──▶ dashboard  :8080   │
 │    │ firewall-drop                     │ PUT  │    │ approved or autonomous          │
 │ firewall ◀─────────────────────────────│◀─────│ Active Response                      │
 │ console                         :5601  │      │                                      │
 └────────────────────────────────────────┘      └──────────────────────────────────────┘
```

## Requirements

- **Windows / macOS:** [Docker Desktop](https://www.docker.com/products/docker-desktop/).
  On Windows use the WSL 2 backend (the default).
- **Linux:** Docker Engine 24+ with the Compose plugin (`docker compose version`).
- About 1 GB of free disk for building the images (about 400 MB once built). No GPU needed with the default model.

## Start

From the repository root:

```bash
cd lab
docker compose up -d --build
```

The first build takes a few minutes. Then open:

| What | URL |
|---|---|
| MiniSIEM console: launch attacks, watch containment | http://localhost:5601 |
| NeuralWatch dashboard: triage, approve, deny | http://localhost:8080 |
| NeuralWatch API | http://localhost:8100/api/health |
| MiniSIEM API docs | http://localhost:5601/sim/docs |

Stop it with `docker compose down`. Add `-v` to also wipe NeuralWatch's
database and start the next run fresh.

## Running a demo

1. Open both pages side by side.
2. In MiniSIEM, click **Run the demo story**. Over about 3 minutes it plays a
   quiet network, an SSH brute force, the same attacker hitting the web tier,
   a tampered system file, malware on a workstation, and a vulnerable package.
3. Watch each alert get a **✓ pulled** mark as NeuralWatch reads it, then
   appear in NeuralWatch's triage feed with a verdict.
4. In NeuralWatch, find the `block_ip` card for the attacker under
   **Awaiting your decision** and click **Approve · execute**.
5. Back in MiniSIEM, the IP appears under **Containment**. The attacker keeps
   retrying, but its traffic is now dropped and no new alerts appear.
6. Optional: in NeuralWatch, turn **Autonomy on** and switch to **automate**.
   The next high-confidence brute force is blocked with no click at all.

Other things to try:

- Launch single scenarios with the buttons, aimed at a chosen host or attacker IP.
- Turn on **Repeat network attacks until blocked** to keep an attacker coming back.
- Click **Disconnect** on an agent. NeuralWatch shows it under **Host status**
  within about 15 seconds.
- **Deny** a verdict. NeuralWatch records it as a false positive for retraining
  (`/api/export-feedback`).

Automatic attacks and background noise run by default. Turn them off with the
toggle in the console, or `SIEM_AUTO_ATTACK=false` in `.env`, for a fully
scripted demo.

## Configuration

Everything has a working default. To change anything, copy the example file
and edit it:

```bash
cp .env.example .env        # Windows: copy .env.example .env
docker compose up -d        # apply
```

The main settings in `.env`:

| Setting | Default | What it does |
|---|---|---|
| `DASHBOARD_PORT`, `SIEM_UI_PORT`, ... | 8080, 5601, ... | Host ports |
| `LAB_BIND_ADDR` | `127.0.0.1` | `0.0.0.0` to open the lab to your LAN (also set `EXTRA_DASHBOARD_ORIGINS`) |
| `OLLAMA_URL` | `http://mock-llm:11434` | Which model triages alerts (see below) |
| `SIEM_AUTO_ATTACK` | `true` | Random attacks and noise on their own |
| `SIEM_ATTACK_INTERVAL_SECONDS` | `45` | Mean gap between automatic attacks |
| `SIEM_BLOCK_TIMEOUT_SECONDS` | `600` | How long a firewall-drop lasts |
| `NEURALWATCH_MODE` / `AUTONOMOUS_ACTIONS` | `manual` / `false` | Start with every block waiting for a human |
| `AUTONOMOUS_DRY_RUN` | `false` | `true` makes NeuralWatch decide but never call the SIEM |
| `POLL_INTERVAL_SECONDS` | `5` | How often NeuralWatch polls (production uses 30) |
| `DISCORD_*` | empty | Optional Discord approvals and alerts |

The simulated network lives in **`mini-siem/config.yaml`**: the agents (names,
IPs, OS, roles), the attacker IP pool, and the odds of each attack scenario.
Edit it, then run `docker compose restart mini-siem`.

NeuralWatch's autonomy settings are stored in its database once you change
them in the dashboard, so they survive restarts. `docker compose down -v`
resets them to the `.env` values.

### Choosing the triage model

**A. mock-llm (default).** A few rules that answer in the same format as the
real model. It needs no GPU and returns a verdict in about 1.5 s. Its reasoning
always starts with `[mock-llm]`. Use it to demo the workflow on any machine.

**B. The real NeuralWatch model on your machine.** Load it into Ollama with
`scripts/setup_model.sh`, then in `.env`:

```
OLLAMA_URL=http://host.docker.internal:11434
OLLAMA_MODEL=neuralwatch-triage
```

On Linux, Ollama listens on localhost only. Start it with
`OLLAMA_HOST=0.0.0.0 ollama serve` (or set that in its systemd unit) so the
container can reach it. Expect 40-70 s per alert on CPU.

**C. Ollama inside Docker** with a general model pulled on first start:

```
COMPOSE_PROFILES=ollama
OLLAMA_URL=http://ollama:11434
OLLAMA_MODEL=qwen2.5:3b
```

The first start downloads the model (about 2 GB). A general model was not
trained on NeuralWatch's triage data, so its verdicts are rougher than B's.

### Pointing NeuralWatch at a real Wazuh

Set `WAZUH_INDEXER_URL`, `WAZUH_API_URL` and the four `WAZUH_*` credentials
in `.env`. Be careful: with `AUTONOMOUS_DRY_RUN=false`, an approved block then
runs a real `firewall-drop` on your agents.

### Backup mode

`SIEM_MODE=backup` turns MiniSIEM from a demo into a real, if small, SIEM. The
simulator is off and its endpoints return 403. MiniSIEM listens for syslog on
UDP and TCP `SIEM_SYSLOG_PORT` (5514), decodes the lines into Wazuh-style
alerts, and refuses Active Response with HTTP 501. NeuralWatch's Docker deploy
runs it this way as a fallback for when Wazuh is down. See
[`deploy/README.md`](../deploy/README.md#backup-siem-when-wazuh-is-down).

## What MiniSIEM implements

| API | Endpoints | Used by NeuralWatch for |
|---|---|---|
| Indexer :9200 | `/_cluster/health`, `/<index>/_search` (bool, range, term(s), exists, wildcard, sort), `/_cat/indices` | Pulling alerts, FIM, malware, MITRE, vulnerability state, host CVEs, agent fallback |
| Manager :55000 | `/security/user/authenticate`, `/agents`, `/rules`, `PUT /active-response` | Agent inventory, rule context, containment |
| Console :5601 | `/`, `/sim/state`, `/sim/scenario/<name>`, `/sim/story`, `/sim/agents/<id>/status`, `/sim/unblock/<ip>`, `/sim/reset` | You |

Alerts use stock Wazuh rule IDs (5710/5712 sshd, 31101/31151/31103/31106 web,
4101/4151 firewall, 550/554 syscheck, 510/521 rootcheck, 87105 VirusTotal,
5401/5405 sudo) with MITRE mappings, so NeuralWatch classifies them exactly
as it would on a real manager. A block also writes rule 651 ("Host Blocked by
firewall-drop Active Response"), as Wazuh does.

Everything is in memory: restarting `mini-siem` clears its alerts and blocks.
Nothing leaves your machine. Attacker addresses are IANA documentation ranges
(`203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24`), and "blocking" only
updates MiniSIEM's own list.

## Troubleshooting

- **Port already in use:** change the port in `.env`, e.g. `DASHBOARD_PORT=8081`.
- **Approve does nothing / "origin not allowed":** you opened the dashboard on
  an address other than `localhost:<DASHBOARD_PORT>`. Add it to
  `EXTRA_DASHBOARD_ORIGINS`.
- **Every alert says "triage failed":** NeuralWatch can't reach the model.
  Check `OLLAMA_URL`, and `docker compose logs agent`.
- **"NeuralWatch: not connected yet" in the console:** wait about 10 s after
  start, then check `docker compose logs agent`.
- **Logs:** `docker compose logs -f agent` (or `mini-siem`, `dashboard`, `mock-llm`).
