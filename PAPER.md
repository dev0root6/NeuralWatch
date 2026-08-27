# NeuralWatch: Closing the Loop from LLM Alert Interpretation to Gated Autonomous Response in a Wazuh SIEM

*Working paper — draft for submission preparation*

---

> **Verification notice for the author.** The related-work positioning in §3 is written
> against the one-line summaries supplied for each cited work, not against full readings of
> those papers. Every comparative claim marked **[VERIFY]** must be checked against the
> primary source before submission. Several citation entries in the supplied list also carry
> mismatched venue/source metadata (e.g. an IJSRCSEIT entry tagged *arxiv*, an arXiv entry
> tagged *Scribd*, a REMUNOM entry linking to *ijamjournal*); these need to be resolved to
> canonical bibliographic records. Numbers reported in §6 are measurements taken from this
> system's own production database and are reproducible; numbers attributed to other works
> are not, because none were read.

---

## Abstract

Rule-based SIEM platforms such as Wazuh detect reliably and decide nothing. Recent work has
begun applying machine learning, deep learning, and large language models to the interpretation
layer above such platforms, producing systems that classify, contextualize, and explain alerts.
Those systems terminate at interpretation: a human still performs every containment action.

We present **NeuralWatch**, a locally-hosted agent that closes the remaining loop. A fine-tuned
3B-parameter language model, served on commodity CPU hardware via Ollama, triages Wazuh alerts
enriched with live SIEM state, and its verdicts drive real Wazuh Active Response commands with
no analyst in the loop. The contribution is not that an LLM can select a containment action —
prior work establishes that it can — but the architecture that makes acting on that selection
defensible in a production environment.

Three design commitments carry that argument. First, a strict separation between *proposal* and
*authorization*: the model proposes an action, and a deterministic, side-effect-free gate decides
whether it may execute, so the model is never permitted to authorize its own action. Second,
blast-radius rails evaluated at execution time against live infrastructure state, which can and
do refuse actions the gate already approved. Third, operational reversibility — a persisted
kill switch and a dry-run mode in which every decision is made and recorded but no command
reaches the SIEM.

We additionally report a deployment-fidelity failure mode of independent interest. A single
inference-time sampling parameter in the model's serving configuration — `repeat_penalty = 1.3`
— silently destroyed structured output in a fine-tuned model, causing empty action fields in
**696 of 1015** triaged alerts (68.6%) and zero containment recommendations across the entire
deployment history. The model was never retrained; correcting one serving parameter restored
well-formed verdicts. We argue that end-to-end deployment validation, not offline benchmark
accuracy, is the binding constraint on small-model SOC automation.

**Keywords:** SIEM, Wazuh, autonomous incident response, small language models, alert triage,
LLM agency, guardrail architecture, active response

---

## 1. Introduction

### 1.1 The decision gap

A Wazuh deployment of any realistic size produces alerts faster than any analyst can read them.
Its detection logic is static and rule-based: rule 5763 fires on SSH brute force whether the
source is a botnet in another hemisphere or a misconfigured internal backup job. The rule is
correct in both cases and useful in only one. The judgment that separates them — *is this worth
acting on, and what action* — is left entirely to a human.

This is the decision gap. Alert fatigue is its most visible symptom, but the underlying problem
is architectural: the detection layer emits facts, and nothing in the platform converts facts
into decisions.

Our primary reference, *Enhancing Wazuh-Based Intrusion Detection with ML, DL, and LLMs*
[1], addresses precisely this limitation, integrating machine learning, deep learning, and
large language models into an anomaly detection and interpretation framework layered over
Wazuh's static rules. **[VERIFY]** It is, to our knowledge, the closest published work to the
stack described here.

### 1.2 What remains open

Interpretation narrows the gap without closing it. A system that classifies an alert as a
genuine brute-force attack with high confidence, explains its reasoning, and then waits for a
human to click a button has moved the analyst's work from *reading* to *approving* — valuable,
but not autonomous. The alert is still open, the attacker is still connected, and the mean time
to containment is still bounded below by human availability.

Closing the loop requires answering a question interpretation-only systems never have to face:
**under what conditions is a probabilistic model permitted to take an irreversible action on
production infrastructure?**

That question is not primarily about model accuracy. A model with excellent aggregate accuracy
that occasionally recommends firewalling the administrator's own management address is
operationally unusable, because the cost distribution over its errors is wildly asymmetric.
Blocking one attacker IP incorrectly costs almost nothing. Blocking the wrong IP once can sever
remote access to the machine running the agent.

### 1.3 Contributions

1. **A gated autonomy architecture** separating model proposal from deterministic
   authorization, with seven independently checkable preconditions (§5.2).
2. **Execution-time blast-radius rails** that constrain the *consequence* of an action rather
   than the confidence of the verdict producing it, including protection of the operator's own
   management network and monitored hosts (§5.3).
3. **Self-consistency as a gating signal.** High-severity verdicts are re-queried at elevated
   temperature; disagreement between passes disqualifies a verdict from autonomous execution
   rather than merely annotating it (§5.4).
4. **Live-state retrieval augmentation** grounding each verdict in current SIEM state — rule
   definitions, host CVE inventory, and per-source-IP behavioural history (§4.3).
5. **A deployment-fidelity failure mode** in which a serving-layer sampling parameter silently
   nullified a fine-tuned model's structured output, with quantified impact and remedy (§6.2).
6. **A complete audit substrate** recording refusals as first-class events, on the argument
   that when a model is permitted to act, the actions it was *stopped from taking* are the more
   important record (§4.5).

---

## 2. Background

### 2.1 Wazuh

Wazuh comprises agents on monitored hosts, a Manager that evaluates rules, and an
OpenSearch-derived Indexer storing alert documents. Two interfaces matter here. The **Indexer
API** (port 9200) serves alert documents for retrieval. The **Manager API** (port 55000)
exposes rule definitions, agent inventory, and — critically — **Active Response**, the mechanism
by which the Manager instructs an agent to execute a containment script. The stock
`firewall-drop` command inserts a firewall rule dropping traffic from a specified source
address, and supports a timeout after which the rule expires.

Active Response is the actuation surface. Any system claiming autonomous containment on Wazuh
must ultimately issue a command through it, and everything upstream is a question of whether it
*should*.

### 2.2 Small language models under local constraint

The deployment target is a homelab-class machine: no GPU, ~8 GB usable memory, and a hard
requirement that no alert data leave the network. This rules out frontier hosted models and
imposes a 3B-parameter quantized model (Q4_K_M GGUF) served through Ollama.

The consequences are concrete and shape the entire design. A single inference takes **40–70
seconds** on this hardware. Requests must be serialized — concurrent inference on a CPU-bound
box caused mutual timeouts in early deployment. Any design that calls the model more than
strictly necessary is not merely inefficient but operationally infeasible, which directly
motivates the suppression mechanism of §4.4.

---

## 3. Related work and positioning

### 3.1 Primary reference

**[1] Enhancing Wazuh-Based Intrusion Detection with ML, DL, and LLMs** (IJAM, 2025) is our
baseline. It combines ML, DL, and LLM components into an integrated anomaly-detection and
interpretation framework explicitly targeting Wazuh's static rule-based limitations.
**[VERIFY: confirm the framework's terminal output — classification and explanation, or does it
extend to response actuation? The distinction is the entire basis of our claimed delta.]**

Our relationship to it is *extension, not replacement*. We adopt the premise — that a language
model layered over Wazuh materially improves alert interpretation — and carry it one stage
further, into gated actuation. Where [1] answers "what is this alert," NeuralWatch answers
"what should be done, and may it be done without asking."

### 3.2 Autonomous triage and agentic investigation

**[2] Autonomous Security Alert Triage Using LLM-Based Agentic Investigation with Tool-Augmented
Reasoning** (IJSRCSEIT, 2026) proposes zero-shot agentic triage requiring no training data.
This is the sharpest methodological contrast with our approach: [2] achieves generality through
a large model's reasoning and tool use; we achieve specificity through a small fine-tuned model
constrained to a fixed output schema. The trade is legibility and locality against flexibility.
Our verdicts are four fields validated against an enumerated schema, which is what makes a
deterministic gate possible at all — a free-form agentic investigation report cannot be gated by
a pure function. **[VERIFY: whether [2] executes containment or terminates at classification.]**

**[6] Design and Implementation of an Autonomous AI-Agent SOC for Alert Triage** (2025) is the
closest architectural parallel: five specialized agents (Triage, Detector, Hunter, Responder,
Coordinator) over a shared knowledge store, executing containment playbooks. NeuralWatch
collapses this to a single triage model plus deterministic orchestration. We consider the
multi-agent decomposition an open question rather than a settled improvement — each additional
agent is another 40–70 second inference on our hardware, and a Responder agent that decides
whether to act reintroduces exactly the proposal/authorization conflation §5 is built to avoid.
**[VERIFY: whether [6]'s ResponderAgent has unmediated actuation authority, and what guardrails
sit between it and the infrastructure. This is the most important comparison in the paper.]**

**[3] Policy-Guided Threat Hunting: An LLM-Enabled Framework with Splunk SOC Triage** (arXiv,
2026) applies the same architectural pattern to a different SIEM, with operational threat
validation. Useful as evidence that the pattern generalizes across SIEM platforms; the
Wazuh-specific Active Response semantics are where our implementations necessarily diverge.

### 3.3 Small specialized models

**[5] A Small Language Model That Specializes in Cyberattacks with Autonomous Fine-Tuning
Supervision** (REMUNOM, 2026) is the closest methodological match: local fine-tuning of a small
model for semantic log screening, using an LLM-judge paradigm to generate synthetic training
data. Our model is likewise small, local, and fine-tuned. We differ in the downstream half —
[5] terminates at screening; we make the screening output load-bearing for actuation, which
raises the reliability bar substantially. A screening false positive costs an analyst's
attention; an actuation false positive costs a firewall rule.

Our §6.2 finding is directly relevant to this line of work: a small model can pass offline
evaluation and still emit unusable output in deployment because of a serving-layer parameter.
Work in this area should report serving configuration alongside training configuration.

### 3.4 Surveys and evaluation

**[4] AI-Driven Security Alert Screening and Alert Fatigue Mitigation in SOCs** (arXiv, 2026),
**[7] Network Intrusion Detection: Evolution from Conventional Approaches to LLM Collaboration
and Emerging Risks** (arXiv 2510.23313, 2025), and **[9] Large Language Models for Security
Operations Centers: A Comprehensive Survey** (arXiv 2509.10858, 2025) frame the field.

[9] is the most directly load-bearing for our limitations discussion, covering prompt injection,
**excessive agency**, and hallucination risk. Excessive agency is the precise failure mode §5
is engineered against, and we treat that survey's framing as the specification our guardrail
architecture is attempting to satisfy. **[VERIFY: extract [9]'s taxonomy of excessive-agency
mitigations and map our seven preconditions and five rails onto it — this mapping would
materially strengthen §5.]**

**[8] LLMs, You Can Evaluate It! Design of Multi-Perspective Report Evaluation for SOCs** (arXiv
2601.03013, 2026) supplies the evaluation methodology we currently lack. Our verdicts include a
free-text rationale that is displayed to operators and exported for retraining, and we have not
assessed its quality by any formal criterion. §9 adopts [8]'s multi-perspective framing as the
planned evaluation protocol.

**[10] Advancing Autonomous Incident Response: Leveraging LLMs and CTI** (arXiv 2508.10677,
2024) describes RAG-driven response using threat intelligence. Our retrieval is deliberately
*internal* — Wazuh rule definitions, host CVE state, local source-IP history — with no external
CTI dependency, consistent with the air-gapped design constraint. External IoC correlation is
the natural extension (§9.3).

### 3.5 Summary of positioning

| Dimension | Prior work | NeuralWatch |
|---|---|---|
| Terminal output | Classification, explanation, report | Executed containment command |
| Model role | Detect and interpret | **Propose only**; authorization is deterministic |
| Authorization | Human approval, or agent self-authorized | Pure-function gate, seven preconditions |
| Consequence control | Not typically separated from confidence | Execution-time rails, independent of verdict |
| Reversibility | Not typically discussed | Persisted kill switch + dry-run mode |
| Self-consistency | Reported, if measured | **Gating signal** — blocks autonomy |
| Audit surface | Actions taken | Actions taken **and refused** |
| Deployment | Often GPU / hosted | CPU-only, local, no data egress |

---

## 4. System architecture

### 4.1 Overview

```
Wazuh Indexer ──┐
                ├─► ingest ─► normalize ─► suppress? ─► enrich ─► MODEL ─► gate ─► rails ─► Active Response
Wazuh Manager ──┘                                                            │        │
                                                                             └────────┴─► SQLite audit + console
```

Ingest runs in two modes. **Pull** polls the Indexer on a fixed cadence with a persisted
timestamp checkpoint. **Push** exposes an authenticated webhook for Wazuh's native integration.
Independently, a scheduler sweeps five Wazuh modules — threat hunting, file integrity
monitoring, malware/rootcheck, vulnerability detection, and MITRE ATT&CK-mapped alerts — with
per-module cursors so a slow vulnerability scan does not stall the FIM cursor. Both paths share
a bounded deduplication registry, since the generic and module-specific queries overlap by
design.

### 4.2 Normalization and verdict schema

Raw Wazuh documents are reduced to a compact representation matching the fine-tuning
distribution: timestamp, rule id, rule level, description, groups, truncated log line, and —
added in this work — the **source IP**. The model returns exactly four fields, validated before
use:

```json
{"severity": "high", "action": "block_ip", "confidence": 0.9,
 "reasoning": "Sustained brute force from a single external source IP."}
```

`severity` and `action` are validated against closed enumerations and `confidence` against
[0, 1]. Output failing validation is retried, and on exhaustion recorded as `triage_failed`.
It is never coerced into a usable verdict — a design point with direct empirical consequences
(§6.2).

The schema's narrowness is deliberate. It is the interface that permits §5's gate to be a pure
function of typed values rather than a heuristic over prose.

### 4.3 Retrieval augmentation from live SIEM state

Three context blocks precede the alert in the prompt. All are best-effort: a failed lookup
yields less context, never a blocked triage.

**Rule definition** from the Manager API (cached, with negative caching), giving the model the
rule's level, groups, MITRE mapping, and whether it is a frequency-based rule.

**Source-IP behavioural history**, computed over the local event store:

```
--- Source IP History ---
Source IP: 203.0.113.77
Alerts from this IP in the last 24h: 47
Distinct rules triggered: 3
Distinct hosts targeted: 2
Highest Wazuh rule level seen from this IP: 10
NOTE: this IP is already blocked (blocked 1x before).
```

This block is what makes autonomous containment defensible. A single failed SSH login and the
forty-seventh failure from the same address against a third host are the same Wazuh rule and
the same alert text. They are not the same event, and the distinction is exactly the one that
should determine `block_ip` versus `monitor`. The model cannot draw it without the count.

**Host vulnerability inventory** — known CVEs for the targeted agent, retrieved only when the
alert's own rule level clears a configured floor, so cheap alerts do not trigger expensive
lookups.

### 4.4 Inference-cost suppression

At 40–70 seconds per inference, triaging every alert is infeasible. A `(rule_id, agent_id)`
pair triaged benign (`info` or `low`) at least *k* times within a window bypasses the model
entirely and is recorded as `suppressed`.

The safety condition is that the pair is never suppressed if it has *ever*, within the window,
produced a high/critical severity or a destructive action. Only rows that actually reached the
model count toward the benign tally: a previously suppressed row carries no verdict and cannot
vouch for anything, which would otherwise make suppression self-reinforcing.

### 4.5 Audit substrate

Two tables carry the record. `events` holds one row per alert, updated through its lifecycle,
including the gate's written reason for its decision. `actions` holds every attempted response —
by the agent or by a human — with status in {executed, dry_run, refused, failed, noop, skipped}.

Recording **refusals** as first-class rows is a deliberate stance. When a probabilistic system
is permitted to act on infrastructure, the actions it proposed and was prevented from taking are
the more diagnostic record: they are where the model's judgment and the operator's constraints
actually disagreed, and they are the only evidence that the guardrails are load-bearing rather
than decorative.

---

## 5. The autonomy architecture

This section is the paper's substantive contribution.

### 5.1 Separating proposal from authorization

The model outputs a *proposal*. Whether that proposal executes is decided by
`decision_gate.py`, a pure function over typed values performing no I/O, invoking no model, and
consulting no network. It returns a decision and a human-readable reason that is persisted and
surfaced in the operator console.

The invariant: **a language model is never permitted to authorize its own action.** It can
recommend containment with maximal confidence and still be routed to a human, and no
model-produced text can alter the conditions under which that happens. Prompt injection through
alert content — a live risk, since `full_log` is attacker-influenced and reaches the prompt —
can at most produce a well-formed high-confidence verdict. It cannot relax a gate condition,
because the gate does not read model output beyond four typed fields.

### 5.2 Seven preconditions

Unattended destructive action requires all of:

| # | Precondition | Rationale |
|---|---|---|
| 1 | Master autonomy switch enabled | Explicit, deliberate arming; off by default |
| 2 | Mode is `automate` | Second independent switch; the fast kill path |
| 3 | Action ∈ allowed autonomous set | `block_ip` only by default; `isolate_host` excluded |
| 4 | Confidence ≥ autonomous floor (0.85) | Strictly above the general threshold |
| 5 | Alert's own `rule.level` ≥ floor (7) | Model confidence alone cannot promote a trivial alert |
| 6 | Two-pass re-check agreed | §5.4 |
| 7 | An actionable target exists | No source IP, nothing to contain |

Failure of any condition degrades to human approval with the failing condition recorded. The
default for an unrecognized mode value is approval: the system fails safe, never open.

Condition 5 deserves note. It grounds the decision in a Wazuh-assigned severity that exists
prior to and independently of the model. A model that becomes systematically overconfident
cannot promote a level-3 informational alert into a firewall rule, because the alert's own
level is not something the model produces.

Condition 3's default is a claim about asymmetric cost. Dropping one attacker IP is cheap to
get wrong and self-expiring. Isolating a production host is neither. `isolate_host` is
therefore excluded from autonomous execution by default and requires deliberate opt-in.

### 5.3 Blast-radius rails

The gate reasons about *whether the verdict is trustworthy*. The rails reason about *what
happens if it is wrong*. They are separate because they answer separate questions and depend on
different information: the rails require live infrastructure state the pure-function gate
cannot access.

| Rail | Default | Behaviour |
|---|---|---|
| Protected CIDRs | loopback, `100.64.0.0/10`, link-local | Refuse — **applies to human approvals too** |
| Registered agent IPs | enabled | Refuse to firewall a monitored host |
| Hourly action ceiling | 10 | Circuit breaker; falls back to approval |
| Per-IP cooldown | 3600 s | Skip — already contained |
| Target validity | — | Malformed or absent address refused |

Rails execute *after* the gate and can refuse an action the gate approved. Such a refusal does
not discard the alert: it is routed to human approval carrying the rail's reason.

The protected-CIDR default includes the Tailscale CGNAT range because in this deployment both
the Wazuh manager and the agent host reside on the tailnet. Without that rail, a single
false-positive verdict on internal traffic could sever the operator's remote access to the
machine running the agent. That the rail also binds human approvals is intentional: if an action
would be catastrophic, *who authorized it* is not the relevant variable.

### 5.4 Self-consistency as a gate condition

Verdicts at or above a severity floor are re-queried at **elevated** temperature. Re-querying at
the original low temperature would largely echo the first response and measure nothing; raising
it probes whether the verdict is stable under sampling perturbation.

Disagreement in severity or action between passes flags the verdict, and the flag *blocks
autonomous execution*. The reasoning is direct: a model that cannot reproduce its own judgment
across two samples of the same input has not demonstrated the reliability that unattended
action requires. The cost is one additional inference on high-severity alerts only — the ones
where the cost is worth paying.

This mechanism fired during validation, correctly diverting a high-confidence `block_ip` verdict
to human review after the second pass diverged (§6.3).

### 5.5 Reversibility

Two mechanisms, both runtime-mutable and persisted to the database.

**Dry run** — every decision is made, gated, railed, and written to the ledger, but no command
reaches Wazuh. This is the intended operating mode for initial deployment: it produces a
complete record of what the agent *would* have done, evaluable without consequence.

**Kill switch** — autonomy and mode are settable at runtime via the API and the console. State
persists across restarts, so a process restart cannot silently re-arm a system an operator
disabled during an incident.

Dry run applies to human approvals as well as autonomous action. An earlier revision scoped it
to autonomous execution only, and a human approval consequently issued a live Active Response
while the console reported dry-run status. Deployment-mode semantics must not depend on actor
identity.

---

## 6. Preliminary empirical observations

We report measurements from the running system. **No controlled accuracy evaluation has been
performed**; §6.4 states this limitation precisely and §9 specifies the protocol required.

### 6.1 Deployment scale

Over the observation period the system persisted **2,506 alert events**, of which **1,015**
reached the model (the remainder suppressed, excluded, or awaiting verdict) across five Wazuh
modules and two monitored hosts.

### 6.2 A serving-configuration failure mode

The most consequential empirical finding is a deployment-fidelity failure, not a model-quality
one.

Across all 1,015 triaged events, the distribution of recommended actions was:

| Action | Count | Mean confidence |
|---|---|---|
| `none` | 831 | 0.121 |
| `investigate` | 175 | 0.637 |
| `monitor` | 9 | 0.733 |
| `block_ip` | **0** | — |
| `isolate_host` | **0** | — |

**No containment action was ever recommended.** Additionally, **696 of 1,015 (68.6%)** verdicts
carried `confidence` exactly 0.0, and **489 of 1,015 (48.2%)** carried empty reasoning text.

The cause was a single parameter in the Ollama modelfile: `repeat_penalty = 1.3`. Every valid
action token — `none`, `monitor`, `investigate`, `block_ip`, `isolate_host` — appears in the
instruction prompt. A repetition penalty therefore penalizes the model for emitting *any*
syntactically valid action, and the model resolved this by emitting an empty string.

Controlled comparison on an identical brute-force alert, same model, same prompt, varying only
this parameter:

| `repeat_penalty` | Output |
|---|---|
| 1.3 | `{"severity":"low","action":"","confidence":0,"reasoning":""}` |
| 1.0 | `{"severity":"high","action":"block_ip","confidence":0.9,"reasoning":"Repeated brute-force attack from a known malicious source IP with a high Wazuh rule level."}` |

The model was not retrained. Correcting one inference-time parameter restored well-formed,
correctly-actioned verdicts.

An aggravating factor was in our own code: an empty action string was silently rewritten to
`none` during parsing. This converted *"the model failed to answer"* into *"the model judged
this benign"* — a semantically inverted default that concealed a total output failure behind a
plausible-looking verdict distribution for the entire deployment history. The coercion has been
removed; empty actions are now treated as parse failures, retried, and surfaced as
`triage_failed`.

**We consider this the most transferable result in this paper.** A fine-tuned small model can
satisfy offline evaluation and emit structurally unusable output in production because of a
sampling parameter in the serving layer. Work reporting small-model SOC automation should
report serving configuration — sampling parameters, context length, quantization, prompt
template — alongside training configuration, and should validate structured-output integrity
end-to-end in the deployed serving path rather than in the training harness.

### 6.3 Guardrail behaviour under validation

Post-correction, the gate and rails were exercised against the live Wazuh instance with autonomy
armed in dry-run mode.

| Scenario | Verdict | Outcome |
|---|---|---|
| Brute force, external IP, level 10, autonomy off | high / `block_ip` / 0.90 | Queued — "autonomous actions disabled" |
| Same, autonomy armed | high / `block_ip` / 0.90 | **Auto-executed** (dry run), target recorded |
| Same, source IP inside protected tailnet range | high / `block_ip` / 0.90 | **Rail refused** — protected range, routed to human |
| Same, second pass diverged | high / `block_ip` / 0.90 | **Blocked** — self-inconsistent, routed to human |
| Rate limit exceeded (12 actions/hour, ceiling 10) | — | **Refused** — circuit breaker |
| Repeat block within cooldown | — | Skipped — already contained |

Every guardrail refused when it should and permitted when it should. The kill switch was
verified to persist across a process restart.

Notably, all twelve source-IP-bearing events in the original dataset originated from the
operator's own tailnet address — the deployment's own brute-force testing. Under the shipped
configuration, every one of them would have been refused by the protected-range rail. This is
correct behaviour, and it illustrates why consequence-based rails cannot be derived from verdict
confidence: the verdicts were accurate, and acting on them would still have been wrong.

### 6.4 Ingestion correctness

An unrelated defect materially affected the dataset and is reported for reproducibility. Alert
retrieval sent timestamp filters as epoch **seconds** where OpenSearch interprets a bare numeric
as epoch **milliseconds**, resolving every query to a 1970 date and matching the entire index.
The poller consequently re-retrieved and re-triaged the same oldest window continuously: a
single alert document was processed **167 times**, and 17,931 alerts sat within the erroneous
retrieval window.

This inflated the event count and interacted with the suppression mechanism, which absorbed much
of the duplication and thereby masked it — 1,443 of 2,506 events (57.6%) were suppressed. **Any
frequency-derived statistic from the pre-correction dataset is unreliable**, which is a further
reason §6 reports no accuracy figures.

---

## 7. What we improved over the primary reference

Stated directly, against [1] as baseline. **[VERIFY each row against the full text of [1].]**

| # | Dimension | [1] as summarized | NeuralWatch |
|---|---|---|---|
| 1 | Terminal output | Anomaly detection and interpretation | Executed Wazuh Active Response command |
| 2 | Model authority | Produces classification/interpretation | Produces a *proposal*; authorization is deterministic and separate |
| 3 | Authorization logic | Not a stated component | Pure-function gate, seven preconditions, fails safe |
| 4 | Consequence control | Not a stated component | Five execution-time rails independent of model confidence |
| 5 | Reversibility | Not a stated component | Persisted kill switch, dry-run mode, per-IP release |
| 6 | Consistency handling | Not a stated component | Elevated-temperature second pass gating autonomy |
| 7 | Context grounding | ML/DL features + LLM interpretation | Live SIEM retrieval: rule definitions, host CVEs, source-IP history |
| 8 | Inference economy | Not a stated constraint | Repeat-benign suppression; 57.6% of events bypassed the model |
| 9 | Auditability | Detection logging | Full lifecycle including refusals, with written gate reasoning |
| 10 | Feedback loop | Not a stated component | Human decisions exported as retraining JSONL, denials as negatives |
| 11 | Deployment fidelity | Not addressed | Serving-parameter failure mode identified and quantified (§6.2) |

The honest summary: **[1] establishes that a language model improves Wazuh alert interpretation.
We take that as given and contribute the architecture required to let those interpretations act
on infrastructure without an analyst, together with evidence that the guardrails in that
architecture are load-bearing rather than nominal.**

We do not claim improved detection or classification accuracy over [1]. We have not measured it,
and §6.4 explains why our existing dataset cannot support such a claim.

---

## 8. Limitations

1. **No controlled accuracy evaluation.** No precision, recall, F1, or false-positive rate is
   reported. The pre-correction dataset is contaminated by the duplication defect of §6.4, and
   the post-correction observation window is too short.

2. **No labelled ground truth.** No annotated corpus of Wazuh alerts with expert containment
   decisions exists for this deployment. Human approve/deny decisions accumulate toward one but
   are currently sparse.

3. **Single-deployment, small scale.** Two monitored hosts, one homelab network. Generalization
   to enterprise scale, alert diversity, and adversarial pressure is unestablished.

4. **Reasoning quality unassessed.** The free-text rationale is displayed to operators and
   exported for retraining, and has never been formally evaluated. [8] provides the appropriate
   methodology.

5. **Prompt injection is mitigated, not eliminated.** Attacker-influenced fields reach the
   prompt. Schema validation and the deterministic gate bound the damage — injected content
   cannot relax a gate condition — but it can influence severity and confidence, and so can
   plausibly suppress a true positive into `none`. The gate constrains false *action*; it does
   not constrain false *inaction*. Consistent with [9]'s treatment of injection risk. **[VERIFY]**

6. **`isolate_host` is unimplemented in practice.** No stock Active Response command maps to it
   on a default Wazuh installation, so the action always refuses at the executor.

7. **Unblocking is ledger-only.** Release clears local state; the firewall rule expires via
   Wazuh's own Active Response timeout. No verified API path for explicit rule removal was
   established.

8. **Latency.** 40–70 seconds per inference, doubled for high-severity alerts by the second
   pass. Acceptable against human response times, but it bounds throughput and would not
   survive enterprise alert volume without hardware change.

9. **No authentication on the agent API.** CORS is restricted to an explicit allowlist, but any
   host with direct network access to the API port can approve an action. Deployment assumes a
   trusted local or tailnet-only network.

---

## 9. Future work

### 9.1 Evaluation protocol

The immediate priority, addressing §8.1–8.2:

- **Labelled corpus.** Annotate a stratified sample of Wazuh alerts with expert containment
  decisions; report precision/recall per action class, weighted by asymmetric error cost —
  a false `block_ip` and a missed `block_ip` are not equivalent errors and should not be
  scored as such.
- **Guardrail efficacy.** Report, over an extended window, how often each gate precondition and
  each rail is the binding constraint. A rail that never fires is either unnecessary or
  untested, and the distinction matters.
- **Reasoning quality** via [8]'s multi-perspective protocol.
- **Ablation.** Quantify the contribution of each enrichment block — particularly source-IP
  history, which we hypothesize is the dominant signal for the `monitor` vs `block_ip`
  distinction, but have not isolated.
- **Serving-configuration sensitivity.** Systematically vary `repeat_penalty`, temperature,
  context length, and quantization level, reporting structured-output integrity. §6.2 suggests
  this is under-reported across the small-model literature generally.

### 9.2 Closing the retraining loop

Human approvals and denials are already exported in the fine-tuning input/output format, with
the full enrichment context the model actually saw. Denials are confirmed false positives and
constitute directly usable negative examples. The loop is instrumented but has not been closed;
[5]'s autonomous fine-tuning supervision is the natural methodology.

### 9.3 External threat intelligence

Following [10], source-IP enrichment could incorporate external CTI and IoC reputation. This
conflicts with the current no-egress constraint and would require either a local mirror or an
explicit, operator-acknowledged relaxation of that constraint.

### 9.4 Multi-agent decomposition

[6]'s five-agent architecture is a plausible extension, gated on the inference-cost problem.
Any decomposition must preserve §5.1's invariant: a Responder agent with unmediated actuation
authority would reintroduce precisely the proposal/authorization conflation this architecture
exists to prevent.

### 9.5 Broader action vocabulary

Beyond `block_ip`: rate limiting, session termination, credential revocation, targeted host
isolation. Each requires its own cost analysis and its own rails. The asymmetry argument of
§5.2 suggests they should be individually opt-in rather than enabled as a class.

---

## 10. Conclusion

Language models have been shown to improve SIEM alert interpretation. The step from
interpretation to action is not primarily a modelling problem but an architectural one: it
requires deciding, in code rather than in prose, when a probabilistic system may act on
infrastructure.

NeuralWatch's answer separates proposal from authorization, constrains consequence independently
of confidence, treats self-inconsistency as disqualifying, and keeps a persisted brake within
one click of the operator. Validation confirms each guardrail refuses when it should — including
against the operator's own management network, where the verdicts were accurate and acting on
them would still have been wrong.

We also report that a single serving-layer sampling parameter silently nullified a fine-tuned
model's structured output across an entire deployment history, concealed by a well-intentioned
parsing default that read failure as benignity. For local small-model SOC automation, we suggest
end-to-end deployment validation deserves at least the attention currently given to offline
benchmark accuracy.

---

## References

1. **Enhancing Wazuh-Based Intrusion Detection with ML, DL, and LLMs.** *International Journal
   of Applied Mathematics*, 2025.
   https://ijamjournal.org/ijam/publication/index.php/ijam/article/view/542 — *primary
   reference.*
2. **Autonomous Security Alert Triage Using LLM-Based Agentic Investigation with Tool-Augmented
   Reasoning.** IJSRCSEIT, 2026. *[Resolve venue: supplied entry also tagged arXiv.]*
3. **Policy-Guided Threat Hunting: An LLM-Enabled Framework with Splunk SOC Triage.** arXiv,
   2026. *[Resolve: supplied entry tagged Scribd.]*
4. **AI-Driven Security Alert Screening and Alert Fatigue Mitigation in SOCs: A Comprehensive
   Survey.** arXiv, 2026. *[Resolve: supplied entry tagged D3 Security.]*
5. **A Small Language Model That Specializes in Cyberattacks with Autonomous Fine-Tuning
   Supervision.** REMUNOM, 2026. *[Resolve: supplied entry links to ijamjournal.]*
6. **Design and Implementation of an Autonomous AI-Agent SOC for Alert Triage.** 2025.
   *[Resolve venue and full citation.]*
7. **Network Intrusion Detection: Evolution from Conventional Approaches to LLM Collaboration
   and Emerging Risks.** arXiv:2510.23313, 2025.
8. **LLMs, You Can Evaluate It! Design of Multi-Perspective Report Evaluation for SOCs.**
   arXiv:2601.03013, 2026.
9. **Large Language Models for Security Operations Centers: A Comprehensive Survey.**
   arXiv:2509.10858, 2025.
10. **Advancing Autonomous Incident Response: Leveraging LLMs and CTI.** arXiv:2508.10677, 2024.

---

## Appendix A — Reproducibility

| Component | Configuration |
|---|---|
| Model | 3B parameters, GGUF Q4_K_M, fine-tuned for Wazuh triage |
| Serving | Ollama; `repeat_penalty` 1.0, `num_ctx` 8192, temperature 0.2 (first pass) / 0.8 (second) |
| Hardware | CPU-only commodity host, no GPU |
| Latency | 40–70 s per inference, serialized |
| SIEM | Wazuh single-node (Docker), Indexer 9200, Manager API 55000 |
| Agent | Python 3.11+, FastAPI, SQLite (WAL) |
| Console | React + TypeScript, Vite |

**Serving-parameter caveat.** `repeat_penalty` must be 1.0. The distributed modelfile specifies
1.3, which nullifies structured output (§6.2). Any attempt to reproduce these results must
override it.

## Appendix B — Verdict schema

```
severity   ∈ {info, low, medium, high, critical}
action     ∈ {none, monitor, investigate, block_ip, isolate_host}
confidence ∈ [0.0, 1.0]
reasoning  : free text, one sentence
```

Output failing validation is retried; on exhaustion it is recorded as `triage_failed` and never
acted upon. An empty `action` is a validation failure, not a `none` verdict.
