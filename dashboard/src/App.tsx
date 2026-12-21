import { useEffect, useState, useCallback } from "react";

type Severity = "info" | "low" | "medium" | "high" | "critical";
type GateDecision =
  | "auto_execute"
  | "pending_approval"
  | "triage_failed"
  | "suppressed"
  | null;

interface EventRow {
  id: number;
  received_at: number;
  severity: Severity | null;
  action: string | null;
  confidence: number | null;
  reasoning: string | null;
  gate_decision: GateDecision;
  gate_reason: string | null;
  human_decision: "approved" | "denied" | null;
  compact_input: string | null;
  error: string | null;
  agent_id: string | null;
  agent_name: string | null;
  agent_ip: string | null;
  src_ip: string | null;
  rule_level: number | null;
  source_module: string | null;
  enrichment_context: string | null;
  disagreement_flag: number | null;
  executed: number | null;
  executed_by: "ai" | "human" | null;
  action_target: string | null;
}

interface ActionRow {
  id: number;
  event_id: number;
  created_at: number;
  actor: "ai" | "human";
  action: string;
  target: string | null;
  agent_id: string | null;
  status: "executed" | "dry_run" | "refused" | "failed" | "noop" | "skipped";
  detail: string | null;
}

interface IpBlock {
  ip: string;
  first_blocked_at: number;
  last_blocked_at: number;
  block_count: number;
  agent_id: string | null;
  event_id: number | null;
  actor: string | null;
  dry_run: number;
}

interface Control {
  mode: string;
  autonomy_enabled: boolean;
  dry_run: boolean;
  allowed_autonomous_actions: string[];
  autonomous_min_confidence: number;
  autonomous_min_rule_level: number;
  max_actions_per_hour: number;
}

interface Stats extends Control {
  alerts_today: number;
  auto_executed: number;
  pending_approval: number;
  suppressed_today: number;
  low_confidence_today: number;
  disagreements_today: number;
  ai_actions_today: number;
  ai_refusals_today: number;
  triage_failed_today: number;
  awaiting_verdict: number;
  human_approved_today: number;
  human_denied_today: number;
  active_ip_blocks: number;
  min_action_confidence: number;
  fetch_mode: string;
  wazuh_connected?: boolean;
  siem?: {
    enabled: boolean;
    active: "primary" | "backup";
    primary_down_seconds: number | null;
    backup_ok: boolean | null;
    failover_after_seconds: number;
  };
}

interface WazuhAgent {
  id: string;
  name: string;
  ip: string | null;
  status: string;
  os: string;
  version: string;
  last_keep_alive: string | null;
  is_stale?: boolean;
}

interface HostStatusEvent {
  id: number;
  detected_at: number;
  agent_id: string;
  agent_name: string | null;
  agent_ip: string | null;
  status: string;
  event_type: string;
  last_keep_alive: string | null;
}

interface TopNoisyData {
  top_hosts: Array<{ name: string; count: number }>;
  top_rules: Array<{ description: string; count: number }>;
  top_source_ips: Array<{ ip: string; count: number }>;
}

const POLL_MS = 4000;
const PENDING_SHOWN = 8;

function timeAgo(epochSeconds: number): string {
  const diff = Date.now() / 1000 - epochSeconds;
  if (diff < 60) return `${Math.floor(diff)}s`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h`;
  return `${Math.floor(diff / 86400)}d`;
}

function parseKeepAliveAgo(lastKeepAlive: string | null): string {
  if (!lastKeepAlive) return "never";
  try {
    const epoch = new Date(lastKeepAlive).getTime() / 1000;
    if (isNaN(epoch)) return lastKeepAlive;
    // Wazuh reports the manager's own lastKeepAlive as a year-9999 sentinel,
    // which rendered as "-251614446549s ago". Any future timestamp is a
    // sentinel, not a real heartbeat.
    if (epoch > Date.now() / 1000) return "n/a";
    return timeAgo(epoch) + " ago";
  } catch {
    return lastKeepAlive;
  }
}

function alertDesc(compactInput: string | null): string {
  if (!compactInput) return "—";
  try {
    return JSON.parse(compactInput).description || "—";
  } catch {
    return "—";
  }
}

const MODULE_LABEL: Record<string, string> = {
  fim: "FIM",
  malware: "Malware",
  vulnerability: "Vuln",
  mitre: "MITRE",
  threat_hunting: "Hunting",
  generic: "Generic",
};
const MODULE_COLOR: Record<string, string> = {
  fim: "#8b7cf6",
  malware: "#f04b52",
  vulnerability: "#e0a33c",
  mitre: "#4aa8c9",
  threat_hunting: "#3ddc97",
  generic: "#55637a",
};

function ModuleBadge({ module }: { module: string | null }) {
  if (!module) return null;
  const color = MODULE_COLOR[module] ?? "#55637a";
  return (
    <span
      className="badge module"
      style={{ background: color + "1e", color, borderColor: color + "66" }}
      title={module}
    >
      {MODULE_LABEL[module] ?? module}
    </span>
  );
}

function SectionHead({
  title,
  count,
  warn,
}: {
  title: string;
  count?: number;
  warn?: boolean;
}) {
  return (
    <div className={`section-head${warn ? " warn" : ""}`}>
      <h2>{title}</h2>
      {count !== undefined && <span className="count">[{count}]</span>}
      <span className="rule" />
    </div>
  );
}

/* The signature element. An alert travels ingest → triage → gate → act and can
 * die at every step; a grid of totals hides that, a funnel makes the drop-offs
 * the loudest thing on the page. Bar widths are proportional to real volume,
 * so the stage eating the traffic is obvious before you read a number. */
function Pipeline({ stats }: { stats: Stats | null }) {
  if (!stats) return null;

  const ingested = stats.alerts_today;
  const suppressed = stats.suppressed_today;
  const failed = stats.triage_failed_today;
  const waiting = stats.awaiting_verdict;
  const triaged = Math.max(0, ingested - suppressed - failed - waiting);
  const auto = stats.auto_executed;
  const pending = stats.pending_approval;
  const acted = stats.ai_actions_today;
  const refused = stats.ai_refusals_today;

  const segments = [
    { key: "suppressed", value: suppressed, color: "var(--sev-info)", label: "suppressed" },
    { key: "failed", value: failed, color: "var(--sev-critical)", label: "triage failed" },
    { key: "pending", value: pending, color: "var(--signal)", label: "awaiting human" },
    { key: "auto", value: auto, color: "var(--violet)", label: "agent decided" },
  ].filter((s) => s.value > 0);
  const segTotal = segments.reduce((a, s) => a + s.value, 0) || 1;

  return (
    <div className="section">
      <SectionHead title="Decision pipeline · 24h" />
      <div className="panel funnel">
        <div className="funnel-stages">
          <div className="stage ingest">
            <div className="stage-label">01 · Ingested</div>
            <div className="stage-value">{ingested}</div>
            <div className="stage-note">
              from Wazuh
              {suppressed > 0 && (
                <div className="drop">
                  − <b>{suppressed}</b> suppressed as repeat-benign
                </div>
              )}
            </div>
          </div>

          <div className="stage triage">
            <div className="stage-label">02 · Model triaged</div>
            <div className="stage-value">{triaged}</div>
            <div className="stage-note">
              verdict returned
              {failed > 0 && (
                <div className="drop">
                  − <b>{failed}</b> triage failed
                </div>
              )}
              {waiting > 0 && (
                <div className="drop">
                  − <b>{waiting}</b> still in flight
                </div>
              )}
            </div>
          </div>

          <div className="stage gate">
            <div className="stage-label">03 · Gate</div>
            <div className="stage-value">{auto}</div>
            <div className="stage-note">
              cleared to execute
              {pending > 0 && (
                <div className="drop">
                  − <b>{pending}</b> routed to a human
                </div>
              )}
            </div>
          </div>

          <div className="stage act">
            <div className="stage-label">04 · Agent acted</div>
            <div className="stage-value">{acted}</div>
            <div className="stage-note">
              containment issued
              {refused > 0 && (
                <div className="drop">
                  − <b>{refused}</b> refused by rails
                </div>
              )}
            </div>
          </div>
        </div>

        {segments.length > 0 && (
          <>
            <div className="funnel-bar">
              {segments.map((s) => (
                <div
                  key={s.key}
                  className="funnel-seg"
                  style={{ flexGrow: s.value / segTotal, background: s.color }}
                  title={`${s.label}: ${s.value}`}
                />
              ))}
            </div>
            <div className="funnel-legend">
              {segments.map((s) => (
                <span key={s.key}>
                  <i style={{ background: s.color }} />
                  {s.label} {s.value}
                </span>
              ))}
            </div>
          </>
        )}
      </div>
    </div>
  );
}

function ArmingPanel({
  control,
  onChange,
  busy,
}: {
  control: Control | null;
  onChange: (patch: Partial<Control>) => void;
  busy: boolean;
}) {
  if (!control) return null;

  const armed = control.autonomy_enabled && control.mode === "automate";
  const live = armed && !control.dry_run;

  const headline = !control.autonomy_enabled
    ? "Safe — autonomy off, every action waits for a human"
    : control.mode !== "automate"
    ? "Safe — autonomy allowed but mode is manual, nothing executes on its own"
    : control.dry_run
    ? "Armed · dry run — decisions made and logged, nothing reaches Wazuh"
    : "Armed · live — the agent can firewall an IP with no approval";

  function toggleLive() {
    if (control!.dry_run) {
      const ok = window.confirm(
        "Turn OFF dry run?\n\n" +
          "The agent will start issuing real Wazuh Active Response commands — " +
          "firewalling source IPs without asking anyone first.\n\n" +
          "Blast-radius rails stay on: never-block ranges, your own agent IPs, " +
          `and a ceiling of ${control!.max_actions_per_hour} actions per hour.`
      );
      if (!ok) return;
    }
    onChange({ dry_run: !control!.dry_run });
  }

  return (
    <div className={`arming${live ? " live" : armed ? " armed" : ""}`}>
      <div className="arming-state">
        <span className={`lamp ${live ? "live" : armed ? "armed" : "off"}`} />
        <div>
          <div className="arming-headline">{headline}</div>
          <div className="arming-sub">
            allowed {control.allowed_autonomous_actions.join(" ") || "none"} · conf ≥{" "}
            {control.autonomous_min_confidence} · rule.level ≥ {control.autonomous_min_rule_level} ·
            max {control.max_actions_per_hour}/h
          </div>
        </div>
      </div>
      <div className="arming-controls">
        <button
          className={`sw${control.autonomy_enabled ? " on" : ""}`}
          disabled={busy}
          onClick={() => onChange({ autonomy_enabled: !control.autonomy_enabled })}
        >
          Autonomy {control.autonomy_enabled ? "on" : "off"}
        </button>
        <button
          className={`sw${control.mode === "automate" ? " on" : ""}`}
          disabled={busy}
          onClick={() => onChange({ mode: control.mode === "automate" ? "manual" : "automate" })}
        >
          {control.mode}
        </button>
        <button className={`sw${control.dry_run ? "" : " hot"}`} disabled={busy} onClick={toggleLive}>
          {control.dry_run ? "Dry run" : "Live fire"}
        </button>
        {armed && (
          <button
            className="sw kill"
            disabled={busy}
            onClick={() => onChange({ autonomy_enabled: false, mode: "manual" })}
          >
            Disarm
          </button>
        )}
      </div>
    </div>
  );
}

function Ribbon({ events }: { events: EventRow[] }) {
  const sevColor: Record<string, string> = {
    info: "var(--sev-info)",
    low: "var(--sev-low)",
    medium: "var(--sev-medium)",
    high: "var(--sev-high)",
    critical: "var(--sev-critical)",
  };
  const sevHeight: Record<string, string> = {
    info: "22%",
    low: "38%",
    medium: "58%",
    high: "80%",
    critical: "100%",
  };
  const bars = events.slice(0, 60).reverse();
  const filler = Math.max(0, 60 - bars.length);

  return (
    <div className="ribbon" title="Most recent 60 alerts, oldest at left">
      {Array.from({ length: filler }).map((_, i) => (
        <div key={`e${i}`} className="ribbon-bar" style={{ height: "12%" }} />
      ))}
      {bars.map((e) => (
        <div
          key={e.id}
          className="ribbon-bar"
          title={`#${e.id} ${e.severity ?? "—"} · ${e.action ?? "—"}`}
          style={{
            height:
              e.gate_decision === "triage_failed"
                ? "100%"
                : e.severity
                ? sevHeight[e.severity]
                : "12%",
            background:
              e.gate_decision === "triage_failed"
                ? "var(--sev-critical)"
                : e.severity
                ? sevColor[e.severity]
                : "var(--line-bright)",
            opacity: e.gate_decision === "suppressed" ? 0.3 : 1,
          }}
        />
      ))}
    </div>
  );
}

const ACTION_STATUS_LABEL: Record<string, string> = {
  executed: "executed",
  dry_run: "dry run",
  refused: "refused",
  failed: "failed",
  noop: "no-op",
  skipped: "skipped",
};

function RankBox({
  title,
  items,
  mono,
}: {
  title: string;
  items: Array<{ name: string; count: number }>;
  mono?: boolean;
}) {
  const max = items.reduce((a, i) => Math.max(a, i.count), 0) || 1;
  return (
    <div className="rank-box">
      <div className="rank-title">{title}</div>
      {items.length === 0 ? (
        <div className="rank-item">
          <span className="rank-name">no activity</span>
        </div>
      ) : (
        items.map((it, i) => (
          <div key={i} className="rank-item">
            <span className="rank-n">{String(i + 1).padStart(2, "0")}</span>
            <span className={`rank-name${mono ? " mono" : ""}`} title={it.name}>
              {it.name}
            </span>
            <span className="rank-meter">
              <i style={{ width: `${(it.count / max) * 100}%` }} />
            </span>
            <span className="rank-count">{it.count}</span>
          </div>
        ))
      )}
    </div>
  );
}

export default function App() {
  const [events, setEvents] = useState<EventRow[]>([]);
  const [pending, setPending] = useState<EventRow[]>([]);
  const [stats, setStats] = useState<Stats | null>(null);
  const [control, setControl] = useState<Control | null>(null);
  const [actionLog, setActionLog] = useState<ActionRow[]>([]);
  const [blocks, setBlocks] = useState<IpBlock[]>([]);
  const [agents, setAgents] = useState<WazuhAgent[]>([]);
  const [hostStatusEvents, setHostStatusEvents] = useState<HostStatusEvent[]>([]);
  const [topNoisy, setTopNoisy] = useState<TopNoisyData | null>(null);
  const [online, setOnline] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const fetchAll = useCallback(async () => {
    try {
      const [eventsRes, pendingRes, statsRes, agentsRes, noisyRes, actionsRes, blocksRes] =
        await Promise.all([
          fetch("/api/alerts?limit=60"),
          fetch("/api/pending"),
          fetch("/api/stats"),
          fetch("/api/wazuh-agents"),
          fetch("/api/top-noisy"),
          fetch("/api/actions?limit=40"),
          fetch("/api/blocks"),
        ]);
      const statsData: Stats = await statsRes.json();
      setEvents(await eventsRes.json());
      setPending(await pendingRes.json());
      setStats(statsData);
      setControl({
        mode: statsData.mode,
        autonomy_enabled: statsData.autonomy_enabled,
        dry_run: statsData.dry_run,
        allowed_autonomous_actions: statsData.allowed_autonomous_actions ?? [],
        autonomous_min_confidence: statsData.autonomous_min_confidence,
        autonomous_min_rule_level: statsData.autonomous_min_rule_level,
        max_actions_per_hour: statsData.max_actions_per_hour,
      });
      const agentsData = await agentsRes.json();
      setAgents(agentsData.agents || []);
      setHostStatusEvents(agentsData.host_status_events || []);
      setTopNoisy(await noisyRes.json());
      setActionLog(await actionsRes.json());
      setBlocks(await blocksRes.json());
      setOnline(true);
    } catch {
      setOnline(false);
    }
  }, []);

  useEffect(() => {
    fetchAll();
    const id = setInterval(fetchAll, POLL_MS);
    return () => clearInterval(id);
  }, [fetchAll]);

  async function respond(id: number, decision: "approve" | "deny") {
    setBusy(true);
    try {
      const res = await fetch(`/api/${decision}/${id}`, { method: "POST" });
      const body = await res.json();
      if (!res.ok) {
        setNotice(body.detail || `Could not ${decision} event #${id}`);
      } else if (decision === "approve" && body.executed === false) {
        // The rails can refuse an action a human approved. Say so, instead of
        // letting the row quietly leave the queue as if it had run.
        setNotice(`Approved #${id} but NOT executed — ${body.detail}`);
      } else {
        setNotice(null);
      }
    } catch {
      setNotice(`Request failed for event #${id}`);
    } finally {
      setBusy(false);
      fetchAll();
    }
  }

  async function updateControl(patch: Partial<Control>) {
    setBusy(true);
    try {
      const res = await fetch("/api/control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(patch),
      });
      const body = await res.json();
      if (!res.ok) setNotice(body.detail || "Control change rejected");
      else setControl(body);
    } catch {
      setNotice("Could not reach the agent to change autonomy settings");
    } finally {
      setBusy(false);
      fetchAll();
    }
  }

  async function unblock(ip: string) {
    if (!window.confirm(`Release ${ip} from the block ledger?`)) return;
    setBusy(true);
    try {
      const res = await fetch(`/api/unblock/${encodeURIComponent(ip)}`, { method: "POST" });
      const body = await res.json();
      setNotice(res.ok ? body.note : body.detail);
    } finally {
      setBusy(false);
      fetchAll();
    }
  }

  const sortedAgents = [...agents].sort((a, b) => {
    const score = (x: WazuhAgent) => (x.status !== "active" ? 2 : 0) + (x.is_stale ? 1 : 0);
    return score(b) - score(a);
  });

  const onBackup = stats?.siem?.active === "backup";
  const ledgerRows = actionLog.filter((a) => a.status !== "noop");
  const threshold = stats?.min_action_confidence ?? 0.6;

  return (
    <div className="app">
      <div className="header">
        <div className="brand">
          <span className={`reactor${online ? "" : " offline"}`} />
          <h1>NEURALWATCH</h1>
          <span className="version">AGENT</span>
        </div>
        <div className="header-readout">
          <span className={`pill ${stats?.wazuh_connected ? "ok" : "bad"}`}>
            Wazuh {stats?.wazuh_connected ? "linked" : "unreachable"}
          </span>
          {stats?.siem?.enabled && (
            <span
              className={`pill ${onBackup ? "bad" : stats.siem.backup_ok ? "ok" : ""}`}
              title="Backup SIEM used when Wazuh is down"
            >
              {onBackup ? "on backup SIEM" : `backup ${stats.siem.backup_ok ? "standing by" : "unreachable"}`}
            </span>
          )}
          <span className="pill">fetch {stats?.fetch_mode ?? "—"}</span>
          <span className="pill">model neuralwatch-triage</span>
          <a className="pill link" href="/docs.html" target="_blank" rel="noreferrer">
            Docs
          </a>
        </div>
      </div>

      <ArmingPanel control={control} onChange={updateControl} busy={busy} />

      {notice && (
        <div className="notice" onClick={() => setNotice(null)} title="click to dismiss">
          <span>▲</span>
          <span>{notice}</span>
        </div>
      )}

      {stats && onBackup && (
        <div className="banner">
          <span>⚠</span>
          <div>
            <strong>Running on the backup SIEM</strong> — Wazuh has been unreachable for{" "}
            {stats.siem?.primary_down_seconds ?? "?"}s. Detection continues from syslog, but
            containment is paused: block verdicts wait here until Wazuh is back, then approve them
            again.
          </div>
        </div>
      )}

      {stats && !onBackup && stats.wazuh_connected === false && (
        <div className="banner">
          <span>⚠</span>
          <div>
            <strong>Wazuh unreachable</strong> — cannot connect to the Manager or Indexer.{" "}
            {stats.siem?.enabled && stats.siem.backup_ok
              ? `Switching to the backup SIEM after ${stats.siem.failover_after_seconds}s of downtime.`
              : "Alert ingestion is suspended; nothing below is updating."}
          </div>
        </div>
      )}

      <Ribbon events={events} />

      <Pipeline stats={stats} />

      <div className="tiles">
        <div className="tile">
          <div className="tile-label">Ingested 24h</div>
          <div className="tile-value">{stats?.alerts_today ?? "—"}</div>
        </div>
        <div className="tile">
          <div className="tile-label">Agent actions</div>
          <div className="tile-value violet">{stats?.ai_actions_today ?? "—"}</div>
        </div>
        <div className="tile">
          <div className="tile-label">Rails refused</div>
          <div className="tile-value dim">{stats?.ai_refusals_today ?? "—"}</div>
        </div>
        <div className="tile">
          <div className="tile-label">IPs contained</div>
          <div className="tile-value hot">{stats?.active_ip_blocks ?? "—"}</div>
        </div>
        <div className="tile">
          <div className="tile-label">Awaiting human</div>
          <div className="tile-value signal">{stats?.pending_approval ?? "—"}</div>
        </div>
        <div className="tile">
          <div className="tile-label">Low confidence</div>
          <div className="tile-value dim">{stats?.low_confidence_today ?? "—"}</div>
        </div>
        <div className="tile">
          <div className="tile-label">Self-inconsistent</div>
          <div className="tile-value dim">{stats?.disagreements_today ?? "—"}</div>
        </div>
        <div className="tile">
          <div className="tile-label">Hosts online</div>
          <div className="tile-value phosphor">
            {agents.length ? agents.filter((a) => a.status === "active").length : "—"}
          </div>
        </div>
      </div>

      {hostStatusEvents.length > 0 && (
        <div className="section">
          <SectionHead title="Host status" count={hostStatusEvents.length} warn />
          {hostStatusEvents.map((evt) => (
            <div key={evt.id} className="host-alert">
              <span className="badge sev-medium">{evt.event_type}</span>
              <div>
                <strong>{evt.agent_name || evt.agent_id}</strong> ({evt.agent_ip || "no IP"}) is{" "}
                <span className="hl">{evt.status}</span>
                {evt.last_keep_alive && ` · last keep-alive ${parseKeepAliveAgo(evt.last_keep_alive)}`}
              </div>
            </div>
          ))}
        </div>
      )}

      <div className="section">
        <SectionHead title="Response ledger" count={ledgerRows.length} />
        {ledgerRows.length === 0 ? (
          <div className="empty">
            No containment actions yet — every action and every refusal lands here.
          </div>
        ) : (
          <div className="ledger">
            {ledgerRows.map((a) => (
              <div key={a.id} className={`ledger-row ${a.status}`}>
                <span className="ledger-time">{timeAgo(a.created_at)}</span>
                <span className={`badge actor ${a.actor}`}>{a.actor === "ai" ? "agent" : "human"}</span>
                <span className="badge action">{a.action}</span>
                <span className="ledger-target">{a.target || "—"}</span>
                <span className={`badge status-${a.status}`}>
                  {ACTION_STATUS_LABEL[a.status] ?? a.status}
                </span>
                <span className="ledger-detail" title={a.detail || undefined}>
                  {a.detail}
                </span>
                <span className="ledger-ref">#{a.event_id}</span>
              </div>
            ))}
          </div>
        )}
      </div>

      {blocks.length > 0 && (
        <div className="section">
          <SectionHead title="Contained source IPs" count={blocks.length} />
          <div className="ledger">
            {blocks.map((b) => (
              <div key={b.ip} className="ledger-row">
                <span className="ledger-target strong">{b.ip}</span>
                <span className={`badge actor ${b.actor === "ai" ? "ai" : "human"}`}>
                  {b.actor === "ai" ? "agent" : "human"}
                </span>
                {b.dry_run ? <span className="badge status-dry_run">dry run</span> : null}
                <span className="ledger-detail">
                  blocked {timeAgo(b.last_blocked_at)} ago
                  {b.block_count > 1 ? ` · ${b.block_count}×` : ""}
                  {b.event_id ? ` · event #${b.event_id}` : ""}
                </span>
                <button className="sw tiny" disabled={busy} onClick={() => unblock(b.ip)}>
                  Release
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="section">
        <SectionHead title="Awaiting your decision" count={pending.length} />
        {pending.length === 0 ? (
          <div className="empty">Queue clear — nothing is waiting on you.</div>
        ) : (
          pending.slice(0, PENDING_SHOWN).map((e) => (
            <div key={e.id} className={`approval sev-${e.severity ?? "info"}`}>
              <div className="approval-head">
                <div className="approval-title">{alertDesc(e.compact_input)}</div>
                <div className="approval-badges">
                  {e.severity && <span className={`badge sev-${e.severity}`}>{e.severity}</span>}
                  {e.action && <span className="badge action">{e.action}</span>}
                  {e.src_ip && (
                    <span className="badge target" title="source IP">
                      {e.src_ip}
                    </span>
                  )}
                  <ModuleBadge module={e.source_module} />
                  {e.confidence != null && e.confidence < threshold && (
                    <span className="badge low-confidence">low conf</span>
                  )}
                  {!!e.disagreement_flag && (
                    <span
                      className="badge inconsistent"
                      title="Second pass disagreed with the first — possible false positive"
                    >
                      unstable
                    </span>
                  )}
                </div>
              </div>

              {e.reasoning && <div className="approval-reason">{e.reasoning}</div>}

              <div className="trace">
                <b>host</b> {e.agent_name || "?"} {e.agent_ip ? `(${e.agent_ip})` : ""} ·{" "}
                <b>rule.level</b> {e.rule_level ?? "—"} · <b>confidence</b>{" "}
                {e.confidence != null ? e.confidence.toFixed(2) : "—"} · <b>seen</b>{" "}
                {timeAgo(e.received_at)} ago
                {e.gate_reason && (
                  <>
                    <br />
                    <b>gate</b> {e.gate_reason}
                  </>
                )}
              </div>
              {e.error && <div className="trace error">{e.error}</div>}

              {e.enrichment_context && (
                <details className="context-toggle">
                  <summary>Context the model saw</summary>
                  <pre className="context-block">{e.enrichment_context}</pre>
                </details>
              )}

              <div className="approval-actions">
                <button className="btn-approve" disabled={busy} onClick={() => respond(e.id, "approve")}>
                  Approve · execute
                </button>
                <button className="btn-deny" disabled={busy} onClick={() => respond(e.id, "deny")}>
                  Deny
                </button>
              </div>
            </div>
          ))
        )}
        {/* A backlog of hundreds would otherwise bury every panel below this
            one under an unscrollable wall of cards. */}
        {pending.length > PENDING_SHOWN && (
          <div className="empty">
            showing {PENDING_SHOWN} oldest of {pending.length} — clear these to see the rest
          </div>
        )}
      </div>

      <div className="section">
        <SectionHead title="Monitored hosts" count={sortedAgents.length} />
        {sortedAgents.length === 0 ? (
          <div className="empty">No agents registered, or inventory still loading.</div>
        ) : (
          <div className="hosts">
            {sortedAgents.map((a) => (
              <div
                key={a.id}
                className={`host ${a.status !== "active" ? "down" : ""} ${a.is_stale ? "stale" : ""}`}
              >
                <div className="host-head">
                  <span className="host-name">{a.name}</span>
                  <span className="host-ip">{a.ip || "—"}</span>
                </div>
                <div className="host-meta">
                  <div>
                    <span className="k">agent id</span> {a.id}
                  </div>
                  <div>
                    <span className="k">status</span> {a.status}
                  </div>
                  <div>
                    <span className="k">os</span> {a.os}
                  </div>
                  <div>
                    <span className="k">keep-alive</span> {parseKeepAliveAgo(a.last_keep_alive)}
                  </div>
                </div>
                {a.is_stale && <span className="host-flag">STALE HEARTBEAT</span>}
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="section">
        <SectionHead title="Noise profile · 24h" />
        <div className="rank-grid">
          <RankBox
            title="Top source IPs"
            mono
            items={(topNoisy?.top_source_ips ?? []).map((r) => ({ name: r.ip, count: r.count }))}
          />
          <RankBox
            title="Top firing hosts"
            items={(topNoisy?.top_hosts ?? []).map((r) => ({ name: r.name, count: r.count }))}
          />
          <RankBox
            title="Top firing rules"
            items={(topNoisy?.top_rules ?? []).map((r) => ({
              name: r.description,
              count: r.count,
            }))}
          />
        </div>
      </div>

      <div className="section">
        <SectionHead title="Triage feed" count={events.length} />
        <div className="feed">
          <div className="feed-row head">
            <div>Age</div>
            <div>Severity</div>
            <div className="col-module">Module</div>
            <div className="col-action">Action</div>
            <div>Alert</div>
            <div style={{ textAlign: "right" }}>Conf</div>
          </div>
          {events.map((e) => (
            <div className="feed-row" key={e.id}>
              <div className="feed-time">{timeAgo(e.received_at)}</div>
              <div>
                {e.gate_decision === "triage_failed" ? (
                  <span className="badge triage-failed">failed</span>
                ) : e.severity ? (
                  <span className={`badge sev-${e.severity}`}>{e.severity}</span>
                ) : (
                  <span className="agent-tag">—</span>
                )}
              </div>
              <div className="col-module">
                <ModuleBadge module={e.source_module} />
              </div>
              <div className="feed-action col-action">{e.action ?? "—"}</div>
              <div className="feed-desc">
                {alertDesc(e.compact_input)}
                {!!e.executed && e.executed_by && (
                  <span
                    className={`badge actor ${e.executed_by}`}
                    title={
                      e.action_target
                        ? `${e.executed_by} · target ${e.action_target}`
                        : `executed by ${e.executed_by}`
                    }
                  >
                    {e.executed_by === "ai" ? "agent acted" : "human"}
                  </span>
                )}
                {e.confidence != null && e.confidence < threshold && (
                  <span className="badge low-confidence">low conf</span>
                )}
                {!!e.disagreement_flag && <span className="badge inconsistent">unstable</span>}
                {e.src_ip && <span className="agent-tag"> from {e.src_ip}</span>}
              </div>
              <div className="feed-conf">
                {e.confidence != null ? e.confidence.toFixed(2) : "—"}
              </div>
            </div>
          ))}
          {events.length === 0 && <div className="empty">No alerts yet.</div>}
        </div>
      </div>

      <div className="foot">
        <span>NEURALWATCH · WAZUH ⇄ OLLAMA AUTONOMOUS TRIAGE</span>
        <span>
          POLLING {POLL_MS / 1000}s · {online ? "LINK OK" : "LINK DOWN"}
        </span>
      </div>
    </div>
  );
}
