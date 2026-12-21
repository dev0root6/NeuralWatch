# NeuralWatch in Docker

Runs the current NeuralWatch (agent + dashboard) as containers against your
real Wazuh. The same commands work on Linux, macOS and Windows.

Just want to see it work, without a Wazuh? Use [`../lab`](../lab/README.md)
instead: it adds a simulated SIEM and a stand-in model.

## What you need

- Docker: [Docker Desktop](https://www.docker.com/products/docker-desktop/) on
  Windows/macOS (WSL 2 backend on Windows), or Docker Engine 24+ with the
  Compose plugin on Linux.
- A Wazuh manager + indexer the machine can reach (directly, or over
  Tailscale/VPN on the host: containers use the host's routes).
- The triage model in Ollama, either already on the host
  (`scripts/setup_model.sh`) or built in Docker (step 3, option B).

## 1. Configure NeuralWatch

NeuralWatch reads **`agent/.env`**, the same file a native install uses. If
you already run NeuralWatch, you are done with this step.

Otherwise create it from the template and fill in at least the Wazuh URLs
and credentials:

```bash
cp agent/.env.example agent/.env          # Windows: copy agent\.env.example agent\.env
```

Leave `DB_PATH`, `OLLAMA_URL` and `DASHBOARD_ORIGINS` as they are: the
container sets its own values for those (see `docker-compose.yml`).

## 2. Configure Docker (optional)

```bash
cd deploy
cp .env.example .env                      # Windows: copy .env.example .env
```

Defaults: dashboard on `http://localhost:8090`, reachable only from this
machine; model at the host's Ollama; data in a Docker volume.

## 3. The model

**A. Ollama on the host (default).** Load the model with
`scripts/setup_model.sh`. On Linux, Ollama must listen on all interfaces so
the container can reach it:

```bash
sudo systemctl edit ollama   # add: [Service]  Environment="OLLAMA_HOST=0.0.0.0"
sudo systemctl restart ollama
```

Docker Desktop (Windows/macOS) needs nothing extra.

**B. Ollama in Docker.** In `deploy/.env`:

```
COMPOSE_PROFILES=ollama
OLLAMA_URL=http://ollama:11434
```

Then build the fine-tuned model into it once. This downloads the model from
Hugging Face, converts and quantizes it, and loads it into the Ollama
container. Plan on about 15 GB of temporary disk and 20-40 minutes:

```bash
docker compose run --rm model-setup
```

It can be re-run safely; finished steps are skipped. For a GPU, uncomment the
`deploy:` block under `ollama` in `docker-compose.yml`.

## 4. Start

```bash
cd deploy
docker compose up -d --build
```

Open **http://localhost:8090**. The header pill shows "Wazuh linked" once the
agent reaches your Wazuh.

| Task | Command |
|---|---|
| Status | `docker compose ps` |
| Logs | `docker compose logs -f agent` |
| Stop | `docker compose down` (data is kept) |
| Update to the latest code | `git pull` then `docker compose up -d --build` |
| Apply a change to `agent/.env` | `docker compose up -d` |

## Your data

The SQLite database (triage history, approvals, block ledger, autonomy
switches) lives in the `neuralwatch-data` volume and survives restarts,
rebuilds and updates. `docker compose down -v` deletes it.

To keep it in a normal folder instead, for backups or to bring over the
database from a native install:

```bash
mkdir data
cp ../agent/neuralwatch.db data/          # optional: keep your existing history
```

and in `deploy/.env`:

```
NEURALWATCH_DATA=./data
PUID=1000        # Linux: output of `id -u`, so the files stay yours
PGID=1000        #        output of `id -g`
```

Stop any native NeuralWatch first. Two agents on one Wazuh would triage
every alert twice.

## Reaching the dashboard from another device

The dashboard has no login, and **Approve** runs a real Active Response, so
it binds to `127.0.0.1` by default. To open it over Tailscale, for example:

```
BIND_ADDR=100.64.12.34                    # this machine's Tailscale IP
EXTRA_DASHBOARD_ORIGINS=http://100.64.12.34:8090
```

`EXTRA_DASHBOARD_ORIGINS` must hold the exact URL you type in the browser.
Without it, the agent rejects approvals with "origin not allowed".

## Backup SIEM (when Wazuh is down)

The stack includes a backup SIEM, `backup-siem`. It is MiniSIEM from `lab/`
running in backup mode: no simulator, only real syslog. Your hosts send their
logs to it as well as to Wazuh, and it turns them into Wazuh-style alerts
with the same rule IDs. If Wazuh stops answering for `FAILOVER_AFTER_SECONDS`
(90 by default), NeuralWatch switches to the backup. It switches back once
Wazuh answers `FAILBACK_SUCCESSES` probes in a row (3 by default). Each switch
posts to Discord and shows in the dashboard.

**While on the backup, detection continues but containment is paused.** The
backup can't run commands on your hosts. Any block verdict, from the AI or
from you, waits in the queue. Approve it again once Wazuh is back, and it
runs through Wazuh as normal.

**1. Set a password** in `deploy/.env`: `BACKUP_SIEM_PASS=...`.

**2. List your hosts** in `deploy/backup-siem.yaml`. Use the same agent IDs and
IPs Wazuh uses, and the hostname each host writes in its syslog lines. If the
IDs match, a held block can be approved against the right Wazuh agent after
failback. Hosts you don't list are added automatically with IDs from 900 up.
Wazuh doesn't know those IDs, so a held block for one of them will fail
against Wazuh.

**3. Forward logs from each Linux host** (rsyslog, TCP):

```bash
sudo tee /etc/rsyslog.d/90-neuralwatch-backup.conf <<'CONF'
auth,authpriv.*   @@NEURALWATCH-HOST:5514
kern.*            @@NEURALWATCH-HOST:5514
CONF
sudo systemctl restart rsyslog
```

For web servers, nginx can send its access log as well:
`access_log syslog:server=NEURALWATCH-HOST:5514,tag=nginx combined;`.

To check it works, run `logger -p authpriv.notice -t sshd "Invalid user test
from 192.0.2.1 port 22"` on a host. The alert should appear in the backup
console at <http://localhost:5602>.

What it decodes: sshd (invalid users, failed and accepted logins, brute
force), sudo (not in sudoers, failed attempts, root commands), web access logs
(SQL injection, XSS, path traversal, 4xx floods, attacks that returned 200),
and kernel/UFW firewall drops (port scans). What it doesn't: file integrity,
rootcheck/malware and vulnerability data. Those need a Wazuh agent. Windows
hosts need a syslog forwarder such as NXLog, and the decoders above are
Linux-format only.

The syslog port listens on every interface by default, since hosts need to
reach it. On a host with a public IP, set `SYSLOG_BIND_ADDR` to your LAN or
Tailscale address, or firewall the port. Syslog has no authentication:
anyone who can reach the port can inject alerts.

To turn failover off, add `WAZUH_BACKUP_INDEXER_URL=` to `deploy/.env`. You
can also stop the `backup-siem` service.

## Push mode

For `NEURALWATCH_FETCH_MODE=push`, Wazuh's integration posts to
`http://<this host>:8000/webhook`. Set `BIND_ADDR` to an address Wazuh can
reach, and set `WEBHOOK_TOKEN` in `agent/.env`.

## Troubleshooting

- **"Wazuh unreachable":** run
  `docker compose exec agent python -c "import urllib.request,ssl;print(urllib.request.urlopen('https://<wazuh>:9200',context=ssl._create_unverified_context()).status)"`.
  A connection error means the container can't route to Wazuh. A 401 means
  it can, and the credentials in `agent/.env` are wrong.
- **Every alert "triage failed":** the agent can't reach the model. Check
  `OLLAMA_URL` in `deploy/.env`. On Linux with host Ollama, see step 3A.
- **`env file ../agent/.env not found`:** do step 1.
