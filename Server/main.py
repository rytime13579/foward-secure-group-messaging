from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from .routes.router import router
from .services.live_updates import LiveUpdates


@asynccontextmanager
async def lifespan(_application: FastAPI) -> AsyncGenerator[dict[str, LiveUpdates], None]:
    live_updates = LiveUpdates()
    try:
        yield {"live_updates": live_updates}
    finally:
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
        {"name": "Attachments", "description": "Resumable encrypted uploads and authorized ciphertext downloads."},
    ],
)
app.include_router(router)
