import asyncio
from collections.abc import AsyncGenerator
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI

from .core.config import get_voice_settings
from .routes.router import router
from .services.live_updates import LiveUpdates
from .services.voice_maintenance import maintain


@asynccontextmanager
async def lifespan(_application: FastAPI) -> AsyncGenerator[dict[str, LiveUpdates], None]:
    live_updates = LiveUpdates()
    # Keep the docs-only entry point usable without database settings.
    cleanup: asyncio.Task[None] | None = None
    if os.getenv("SERVER_DATABASE_URL") and os.getenv("SERVER_BROWSER_ORIGIN"):
        # Reject invalid limits during startup instead of losing the cleanup task later.
        _ = get_voice_settings()
        cleanup = asyncio.create_task(maintain())
    try:
        yield {"live_updates": live_updates}
    finally:
        if cleanup is not None:
            _ = cleanup.cancel()
            _ = await asyncio.gather(cleanup, return_exceptions=True)
        await live_updates.close()


app = FastAPI(
    lifespan=lifespan,
    title="Forward-Secure Group Chat",
    description=(
        "Register peer WebSocket listeners, approve group invitations, "
        "publish group rosters, and archive encrypted messages. Use Authorize with "
        "your issued API token. Clients notify their peers and decrypt archived messages."
    ),
    openapi_tags=[
        {"name": "Users", "description": "Peer discovery and one-time public key packages."},
        {"name": "Invitations", "description": "Approve and claim signed packages for group membership."},
        {"name": "Groups", "description": "Group registration and founder-published epoch rosters."},
        {"name": "Messages", "description": "Ciphertext storage and membership-scoped transcripts."},
        {"name": "Voice", "description": (
            "Approved browser sessions with current group and encryption roster membership. "
            "POST requires the configured Origin and X-Chat-CSRF: 1. Send no request body. "
            "Start or join, then bind the generation on /api/browser/live with the voice.v1 subprotocol."
        )},
        {"name": "Attachments", "description": "Resumable encrypted uploads and authorized ciphertext downloads."},
    ],
)
app.include_router(router)
