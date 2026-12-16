from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Query, Response

from ..schemas.voice import ActiveCalls, CallView, TurnCredentials, VoiceError, VoicePeer
from ..services import turn, voice
from .browser_auth import BrowserRoute, Cookie
from .groups import Database, GroupId

router = APIRouter(
    tags=["Voice"], route_class=BrowserRoute,
    responses={
        401: {"model": VoiceError, "description": "Invalid or expired browser session"},
        403: {"model": VoiceError, "description": "Approved group device and same-origin writes required"},
        404: {"model": VoiceError, "description": "Unknown or inaccessible call"},
        409: {"model": VoiceError, "description": "Call ended, slot occupied or participation limit reached"},
        422: {"model": VoiceError, "description": "Invalid path or query parameter"},
        429: {"model": VoiceError, "description": "Voice request budget exhausted",
              "headers": {"Retry-After": {"description": "Seconds until retry", "schema": {"type": "integer"}}}},
        503: {"model": VoiceError, "description": "Voice service temporarily unavailable"},
    },
)


@router.post("/groups/{group_id}/calls")
def start_call(group_id: GroupId, db: Database, token: Cookie, slot: Annotated[int, Query(ge=1, le=8)] = 1) -> CallView:
    """Start and join. A retry by the same participating creator returns the active call."""
    with voice.access(db, token, group_id, admission="start") as caller:
        return voice.start(db, caller, slot)


@router.get("/groups/{group_id}/calls/active")
def active_calls(group_id: GroupId, db: Database, token: Cookie) -> ActiveCalls:
    """Return active slots, this device's dismissal state and this session's participation."""
    with voice.access(db, token, group_id) as caller:
        return voice.active(db, caller)


@router.post("/calls/{call_id}/join")
def join_call(call_id: UUID, db: Database, token: Cookie) -> VoicePeer:
    """Reserve a device lease, or return this session's existing generation."""
    with voice.access(db, token, call_id, admission="join") as caller:
        return voice.join(db, caller, voice.require_call(db, caller, call_id))


@router.post("/calls/{call_id}/leave", status_code=204)
def leave_call(call_id: UUID, generation: UUID, db: Database, token: Cookie) -> Response:
    """Leave this generation only. An old retry cannot terminate a later participation."""
    with voice.access(db, token, call_id) as caller:
        voice.leave(db, caller, voice.require_call(db, caller, call_id, allow_ended=True), generation)
    return Response(status_code=204)


@router.post("/calls/{call_id}/decline", status_code=204)
def decline_call(call_id: UUID, db: Database, token: Cookie) -> Response:
    """Dismiss on this device until it joins or the call ends."""
    with voice.access(db, token, call_id) as caller:
        voice.decline(db, caller, voice.require_call(db, caller, call_id))
    return Response(status_code=204)


@router.get("/calls/{call_id}/participants")
def participants(call_id: UUID, db: Database, token: Cookie) -> list[VoicePeer]:
    """List current authorized participants and their signaling readiness."""
    with voice.access(db, token, call_id) as caller:
        return voice.roster(db, caller, voice.require_call(db, caller, call_id))


@router.post("/calls/{call_id}/turn-credentials", response_model_exclude_none=True)
def turn_credentials(call_id: UUID, db: Database, token: Cookie, relay_only: bool = False) -> TurnCredentials:
    """Issue or renew temporary ICE credentials only for this session's active device lease."""
    with voice.access(db, token, call_id, credentials=True) as caller:
        return turn.credentials(db, caller, voice.require_call(db, caller, call_id), relay_only)
