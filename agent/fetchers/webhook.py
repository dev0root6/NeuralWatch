"""
Push-mode fetcher: FastAPI router exposing /webhook for Wazuh's built-in
integration feature to POST alerts to directly.

Authenticated with a shared secret (WEBHOOK_TOKEN) in the X-NeuralWatch-Token
header. This route feeds straight into triage, and triage can now act on what
it's told — an unauthenticated endpoint here means anyone who can reach port
8000 can fabricate a "brute force from 1.2.3.4" alert and have the agent
firewall an address of their choosing. Leave WEBHOOK_TOKEN empty only if the
port is genuinely unreachable from anywhere you don't control.

Wazuh-side config (ossec.conf), for reference:

    <integration>
      <name>custom-neuralwatch</name>
      <hook_url>http://<agent-host>:8000/webhook</hook_url>
      <level>7</level>
      <alert_format>json</alert_format>
    </integration>

Wazuh's stock integration script doesn't send custom headers, so pair this
with a wrapper script that adds the header, or terminate it behind a proxy
that does.
"""
import hmac
import logging

from fastapi import APIRouter, Header, HTTPException, Request

from config import settings
from pipeline import process_alert

logger = logging.getLogger("neuralwatch.webhook")

router = APIRouter()


def _authorized(token: str | None) -> bool:
    expected = settings.webhook_token
    if not expected:
        return True  # explicitly unauthenticated — see module docstring
    # compare_digest so a wrong token can't be recovered by timing the response
    return bool(token) and hmac.compare_digest(token, expected)


@router.post("/webhook")
async def receive_alert(
    request: Request,
    x_neuralwatch_token: str | None = Header(default=None),
):
    if not _authorized(x_neuralwatch_token):
        logger.warning("Rejected /webhook POST from %s — bad or missing token",
                       request.client.host if request.client else "unknown")
        raise HTTPException(status_code=401, detail="invalid webhook token")

    payload = await request.json()
    await process_alert(payload, source="push")
    return {"status": "received"}
