"""
Calls the local Ollama-served triage model and validates its output against
a strict schema. Malformed responses are never passed downstream as if they
were a real verdict.
"""
import asyncio
import json
import logging

import httpx
from pydantic import BaseModel, ValidationError, field_validator

from config import settings

logger = logging.getLogger("neuralwatch.ollama")

VALID_SEVERITIES = {"info", "low", "medium", "high", "critical"}
VALID_ACTIONS = {"none", "monitor", "investigate", "block_ip", "isolate_host"}

INSTRUCTION = (
    "You are a security triage assistant. You may be given reference context "
    "(a Wazuh rule definition, known host vulnerabilities, and the recent "
    "history of the source IP) before the alert — use it to inform your "
    "judgment, but the thing to triage is the Alert JSON. Given a Wazuh alert, "
    "respond ONLY with a JSON object containing: severity "
    "(info|low|medium|high|critical), "
    "action (none|monitor|investigate|block_ip|isolate_host), confidence (0-1), "
    "and reasoning (one sentence).\n"
    "\n"
    "Choose the action by this policy:\n"
    "- none: benign or purely informational; nothing to watch.\n"
    "- monitor: suspicious but isolated; keep an eye on it.\n"
    "- investigate: needs a human analyst to look, but not containment.\n"
    "- block_ip: an external source IP is actively attacking. Use this for "
    "brute force and repeated authentication failures, credential stuffing, "
    "port or vulnerability scanning, and exploit attempts. If the alert "
    "describes a brute-force attack and src_ip is present, block_ip is the "
    "correct action. Requires src_ip to be non-null.\n"
    "- isolate_host: the monitored host itself is compromised (confirmed "
    "malware execution, rootkit, active intrusion). This cuts the machine off "
    "the network — reserve it for confirmed compromise, not suspicion.\n"
    "\n"
    "Set confidence honestly: it gates whether the action is taken "
    "automatically or queued for a human. Be confident when the evidence is "
    "unambiguous (a high rule level plus a repeat-offender source IP), and "
    "less confident when you are inferring. "
    "Respond with JSON only, no other text."
)


class Verdict(BaseModel):
    severity: str
    action: str
    confidence: float
    reasoning: str

    @field_validator("severity")
    @classmethod
    def check_severity(cls, v):
        if v not in VALID_SEVERITIES:
            raise ValueError(f"invalid severity: {v}")
        return v

    @field_validator("action")
    @classmethod
    def check_action(cls, v):
        if v not in VALID_ACTIONS:
            raise ValueError(f"invalid action: {v}")
        return v

    @field_validator("confidence")
    @classmethod
    def check_confidence(cls, v):
        if not (0.0 <= v <= 1.0):
            raise ValueError(f"confidence out of range: {v}")
        return v


class TriageError(Exception):
    pass


# Poller, scheduler (5 modules), and /api/test-alert all call get_verdict()
# concurrently via separate asyncio tasks. This box runs a 3B model on CPU —
# concurrent requests were observed timing out each other (triage_failed)
# under real load. Serializing keeps every call within its own timeout
# instead of racing for the same CPU.
_ollama_lock = asyncio.Lock()


async def _call_ollama(prompt: str, temperature: float = 0.2) -> str:
    async with _ollama_lock:
        async with httpx.AsyncClient(timeout=settings.ollama_timeout_seconds) as client:
            resp = await client.post(
                f"{settings.ollama_url}/api/generate",
                json={
                    "model": settings.ollama_model,
                    "prompt": prompt,
                    "format": "json",
                    "stream": False,
                    "options": {
                        "temperature": temperature,
                        # Both of these override the modelfile on purpose —
                        # see the comments in config.py. repeat_penalty in
                        # particular is why this model used to return an empty
                        # action on nearly every alert.
                        "repeat_penalty": settings.ollama_repeat_penalty,
                        "num_ctx": settings.ollama_num_ctx,
                    },
                },
            )
            resp.raise_for_status()
        return resp.json().get("response", "")


def _try_parse(raw_text: str) -> Verdict | None:
    """Best-effort: try the whole string as JSON, then fall back to
    extracting the first balanced {...} block (handles cases where the
    model appends extra text after a valid JSON object)."""
    candidates = [raw_text]

    start = raw_text.find("{")
    if start != -1:
        depth = 0
        for i in range(start, len(raw_text)):
            if raw_text[i] == "{":
                depth += 1
            elif raw_text[i] == "}":
                depth -= 1
                if depth == 0:
                    candidates.append(raw_text[start:i + 1])
                    break

    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
        except json.JSONDecodeError:
            continue

        # An empty action used to be rewritten to "none" here. That turned
        # "the model failed to answer" into "the model said nothing is wrong"
        # — 696 of 1015 triaged events in this DB carried action:"" and
        # confidence:0 and were silently recorded as clean verdicts. Treat it
        # as an invalid candidate so the retry loop gets another attempt and a
        # persistent failure lands in triage_failed where it is visible.
        if isinstance(parsed, dict) and not (parsed.get("action") or "").strip():
            continue

        try:
            return Verdict(**parsed)
        except ValidationError:
            continue
    return None


async def get_verdict(
    compact_alert_json: str,
    context: str = "",
    max_retries: int = 2,
    temperature: float = 0.2,
) -> Verdict:
    """Send a compact alert JSON string to the model, return a validated Verdict.
    `context` (optional) is pre-fetched RAG context — rule definition / host
    vulnerabilities — rendered ahead of the alert so the model reasons over
    current Wazuh state, not just what it memorized at training time.
    `temperature` lets a second (disagreement-check) pass sample differently
    from the first — see pipeline.py's two-pass check; at the default 0.2 a
    second call would just echo the first, telling you nothing.
    Retries on empty/echoed/malformed output before giving up — small models
    are occasionally flaky on a single call, so one bad sample shouldn't be
    treated the same as the model actually being broken.
    Raises TriageError only after all retries are exhausted — caller must
    handle this, never act on a failed call."""
    context_block = f"{context}\n\n" if context else ""
    prompt = (
        f"{INSTRUCTION}\n\n"
        f"{context_block}"
        f"Alert:\n{compact_alert_json}\n\n"
        f"Respond with the JSON verdict now:"
    )

    last_error = "unknown"
    for attempt in range(max_retries + 1):
        try:
            raw_text = await _call_ollama(prompt, temperature=temperature)
        except (httpx.TimeoutException, httpx.NetworkError) as e:
            # Transient: a loaded CPU box times out or drops a connection.
            # This used to raise immediately, so one slow generation failed the
            # whole triage. httpx exceptions often stringify to "" — include
            # the type so the DB error column isn't just "errored: ".
            last_error = f"{type(e).__name__}: {e or 'no detail'}"
            logger.warning("Attempt %s: Ollama call failed (%s), retrying", attempt + 1, last_error)
            continue
        except httpx.HTTPError as e:
            raise TriageError(f"Ollama unreachable or errored: {type(e).__name__}: {e}") from e

        if not raw_text.strip() or raw_text.strip() == "{}":
            last_error = "empty response"
            logger.warning(f"Attempt {attempt + 1}: empty/blank model output, retrying")
            continue

        verdict = _try_parse(raw_text)
        if verdict is not None:
            return verdict

        last_error = f"unparseable or invalid output: {raw_text[:200]!r}"
        logger.warning(f"Attempt {attempt + 1}: {last_error}, retrying")

    raise TriageError(f"All {max_retries + 1} attempts failed. Last error: {last_error}")
