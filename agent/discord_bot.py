"""
Discord approval flow — buttons that approve or deny a queued verdict.

Runs INSIDE the FastAPI process (started from main.py's lifespan), not as a
separate `python discord_bot.py`. It used to be separate, and that quietly
broke the whole feature: pipeline.py imported this module in the uvicorn
process and called post_approval_request() on a Bot object that had never
logged in there, so bot.get_channel() returned None every single time and
every approval request was dropped with a "channel not found" warning.

Buttons are persistent (discord.ui.DynamicItem with the event id encoded in
the custom_id), so a restart doesn't leave dead buttons on old messages —
without that, every approval posted before a restart becomes unclickable.

Clicking Approve now performs the real action through actions.approve_event(),
the same path the dashboard uses. Previously it called mark_executed() and
replied "Approved and executed" while never contacting Wazuh at all.

Disabled entirely when DISCORD_BOT_TOKEN is empty — which is the current state
of this deployment, so the dashboard is the working approval surface and
discord_notifier.py's webhook is what actually reaches a human.
"""
import asyncio
import logging
import re

import discord

import actions
from config import settings

logger = logging.getLogger("neuralwatch.discord")

_bot: discord.Client | None = None
_task: asyncio.Task | None = None


def enabled() -> bool:
    return bool(settings.discord_bot_token and settings.discord_channel_id)


def is_ready() -> bool:
    return _bot is not None and _bot.is_ready()


async def _decide(interaction: discord.Interaction, event_id: int, approve: bool):
    """Shared button handler. Runs the real action, reports what happened —
    including refusals, which used to be invisible here."""
    await interaction.response.defer()
    who = f"{interaction.user} ({interaction.user.id})"
    try:
        if approve:
            result = await actions.approve_event(event_id, actor="human")
            if result.get("executed"):
                verb = "Approved" if not result.get("dry_run") else "Approved (dry run)"
                text = f"✅ {verb} by {interaction.user.mention} — event #{event_id}\n{result['detail']}"
            else:
                text = (
                    f"⚠️ Approved by {interaction.user.mention} but NOT executed — "
                    f"event #{event_id}\n{result['detail']}"
                )
        else:
            actions.deny_event(event_id, actor="human")
            text = f"❌ Denied by {interaction.user.mention} — event #{event_id} (logged for retraining)"
    except actions.ApprovalError as exc:
        text = f"⚠️ Cannot decide event #{event_id}: {exc}"
    except Exception as exc:
        logger.exception("Discord decision failed for event #%s", event_id)
        text = f"⚠️ Error handling event #{event_id}: {exc}"

    logger.info("Discord decision on #%s by %s: %s", event_id, who, text.splitlines()[0])
    await interaction.edit_original_response(content=text, view=None, embed=None)


class ApproveButton(discord.ui.DynamicItem[discord.ui.Button], template=r"nw:approve:(?P<event_id>\d+)"):
    def __init__(self, event_id: int):
        self.event_id = event_id
        super().__init__(
            discord.ui.Button(
                label="Approve · execute",
                style=discord.ButtonStyle.danger,
                custom_id=f"nw:approve:{event_id}",
            )
        )

    @classmethod
    async def from_custom_id(cls, interaction, item, match: re.Match):
        return cls(int(match["event_id"]))

    async def callback(self, interaction: discord.Interaction):
        await _decide(interaction, self.event_id, approve=True)


class DenyButton(discord.ui.DynamicItem[discord.ui.Button], template=r"nw:deny:(?P<event_id>\d+)"):
    def __init__(self, event_id: int):
        self.event_id = event_id
        super().__init__(
            discord.ui.Button(
                label="Deny",
                style=discord.ButtonStyle.secondary,
                custom_id=f"nw:deny:{event_id}",
            )
        )

    @classmethod
    async def from_custom_id(cls, interaction, item, match: re.Match):
        return cls(int(match["event_id"]))

    async def callback(self, interaction: discord.Interaction):
        await _decide(interaction, self.event_id, approve=False)


def _approval_view(event_id: int) -> discord.ui.View:
    view = discord.ui.View(timeout=None)
    view.add_item(ApproveButton(event_id))
    view.add_item(DenyButton(event_id))
    return view


async def post_approval_request(event_id: int, verdict, compact_alert: str) -> bool:
    """Post an approval request. Returns False (without raising) whenever the
    bot isn't usable, so pipeline.py can fall back to the plain webhook."""
    if not enabled():
        return False
    if not is_ready():
        logger.warning("Discord bot not ready yet — skipping approval post for #%s", event_id)
        return False

    channel = _bot.get_channel(int(settings.discord_channel_id))
    if channel is None:
        logger.error("Discord channel %s not found — check DISCORD_CHANNEL_ID",
                     settings.discord_channel_id)
        return False

    embed = discord.Embed(
        title=f"NeuralWatch — approval needed (#{event_id})",
        description=f"```json\n{compact_alert[:3900]}\n```",
        color=0xE5484D if verdict.severity == "critical" else 0xE8A33D,
    )
    embed.add_field(name="Severity", value=verdict.severity, inline=True)
    embed.add_field(name="Recommended action", value=verdict.action, inline=True)
    embed.add_field(name="Confidence", value=f"{verdict.confidence:.2f}", inline=True)
    embed.add_field(name="Reasoning", value=verdict.reasoning[:1024], inline=False)

    await channel.send(embed=embed, view=_approval_view(event_id))
    return True


async def start() -> None:
    """Launch the bot on the running event loop. No-op without a token."""
    global _bot, _task
    if not enabled():
        logger.info("Discord bot disabled (DISCORD_BOT_TOKEN / DISCORD_CHANNEL_ID not set)")
        return
    if _task is not None:
        return

    intents = discord.Intents.default()
    _bot = discord.Client(intents=intents)
    # Registering the dynamic items is what makes buttons on messages posted
    # before this restart still work.
    _bot.add_dynamic_items(ApproveButton, DenyButton)

    @_bot.event
    async def on_ready():
        logger.info("Discord bot logged in as %s", _bot.user)

    async def _runner():
        try:
            await _bot.start(settings.discord_bot_token)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Discord bot stopped with an error — approvals fall back to webhook")

    _task = asyncio.create_task(_runner())


async def stop() -> None:
    global _bot, _task
    if _bot is not None and not _bot.is_closed():
        await _bot.close()
    if _task is not None:
        _task.cancel()
        try:
            await _task
        except (asyncio.CancelledError, Exception):
            pass
    _bot, _task = None, None
