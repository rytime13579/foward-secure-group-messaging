import asyncio
from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime
from time import monotonic
from typing import cast
from uuid import UUID, uuid4

from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool

from ..core.config import get_settings, get_voice_settings
from ..core import dependencies
from ..models import BrowserDevice, BrowserSession
from ..schemas.voice_signal import parse_frame
from ..services import browser_auth, browser_presence, voice_access, voice_signaling
from ..services.delivery_retention import lock_revocation
from ..services.group_access import is_approved
from ..services.live_updates import LiveUpdates, Subscription, VoiceInbox, account_topic, device_topic

router = APIRouter()
VOICE_PROTOCOL = "voice.v1"


@dataclass(frozen=True)
class LiveIdentity:
    device_id: str
    account_id: UUID
    expires_at: datetime


def session_identity(session: BrowserSession | None) -> LiveIdentity | None:
    if session is None or session.device_id is None:
        return None
    return LiveIdentity(session.device_id, session.account_id, session.expires_at)


def identity(token: str | None, renewal: UUID | None = None, voice: bool = False) -> LiveIdentity | None:
    with dependencies.get_session_factory().begin() as db:
        verified = session_identity(browser_auth.find_session(db, token))
        if verified is not None and renewal is not None:
            at = browser_auth.now()
            if not browser_presence.refresh(db, renewal, at):
                return None
            if voice:
                if not is_approved(db.get(BrowserDevice, verified.device_id)):
                    return None
                voice_signaling.refresh(db, renewal, at)
        return verified


def open_connection(token: str | None, expected: LiveIdentity, connection_id: UUID, voice: bool = False) -> bool:
    with dependencies.get_session_factory().begin() as db:
        lock_revocation(db)
        session = browser_auth.find_session(db, token, lock=voice)
        if session is None or session_identity(session) != expected:
            return False
        if voice:
            if not is_approved(db.get(BrowserDevice, expected.device_id)):
                return False
            try:
                voice_access.charge(db, session.account_id, browser_auth.now())
            except HTTPException:
                return False
        return browser_presence.connect(db, session, connection_id, browser_auth.now(), voice=voice)


def close_connection(device_id: str, connection_id: UUID, voice: bool = False) -> None:
    with dependencies.get_session_factory().begin() as db:
        at = browser_auth.now()
        browser_presence.disconnect(db, device_id, connection_id, at)
        if voice:
            voice_signaling.refresh(db, connection_id, at, disconnected=True)


async def deliver(
    websocket: WebSocket, token: str | None, current: LiveIdentity, subscription: Subscription, connection_id: UUID,
) -> int:
    # One writer preserves ordering, including when control replies race live notices.
    await websocket.send_text("sync")
    loop = asyncio.get_running_loop()
    heartbeat_at = loop.time() + browser_presence.HEARTBEAT_SECONDS
    inbox = subscription.voice
    while True:
        remaining = (current.expires_at - browser_auth.now()).total_seconds()
        timeout = max(0, min(heartbeat_at - loop.time(), remaining))
        try:
            _ = await asyncio.wait_for(subscription.changed.wait(), timeout)
        except TimeoutError:
            pass
        subscription.changed.clear()
        if subscription.interrupted:
            return 1012
        if inbox is not None and inbox.overflow:
            return 1013
        heartbeat_due = loop.time() >= heartbeat_at
        if heartbeat_due or subscription.sync_requested or current.expires_at <= browser_auth.now():
            changed = subscription.sync_requested
            subscription.sync_requested = False
            verified = await run_in_threadpool(identity, token, connection_id if heartbeat_due else None, inbox is not None)
            if verified is None or (verified.device_id, verified.account_id) != (current.device_id, current.account_id):
                return 1008
            current = verified
            if heartbeat_due:
                heartbeat_at = loop.time() + browser_presence.HEARTBEAT_SECONDS
            await asyncio.wait_for(websocket.send_text("sync" if changed else "heartbeat"), 5)
        if inbox is not None and inbox.queue:
            body = inbox.pop()
            if await run_in_threadpool(voice_signaling.deliverable, body, connection_id, current.device_id, token):
                await asyncio.wait_for(websocket.send_text(body), 5)


async def receive(
    websocket: WebSocket, token: str | None, current: LiveIdentity, inbox: VoiceInbox | None, socket_id: UUID,
) -> int | None:
    settings = get_voice_settings()
    deadline = monotonic() + 60
    frames = size = 0
    while True:
        message = await websocket.receive()
        if message["type"] == "websocket.disconnect":
            return None
        body = message.get("text")
        if inbox is None or not isinstance(body, str):
            return 1008
        length = len(body.encode())
        if length > settings.frame_bytes:
            return 1009
        # Bound work before JSON, signatures or database access, even for invalid senders.
        if monotonic() >= deadline:
            deadline = monotonic() + 60
            frames = size = 0
        frames += 1
        size += length
        if frames > settings.signals_per_minute + settings.actions_per_minute or size > settings.signal_bytes_per_minute:
            return 1008
        try:
            frame = parse_frame(body)
        except (ValueError, RecursionError, TypeError):
            return 1008
        reply = await run_in_threadpool(
            voice_signaling.accept_frame, token, socket_id, current.account_id, current.device_id, frame,
        )
        if reply is not None:
            inbox.put(reply.model_dump_json())


@router.websocket("/browser/live")
async def browser_live(websocket: WebSocket) -> None:
    origin = get_settings().browser_origin
    if origin is None or websocket.headers.get("origin") != origin:
        await websocket.close(code=1008)
        return
    token = websocket.cookies.get(browser_auth.COOKIE)
    hub = cast(object, getattr(websocket.state, "live_updates", None))
    if not isinstance(hub, LiveUpdates):
        await websocket.close(code=1013)
        return
    voice = VOICE_PROTOCOL in (p.strip() for p in websocket.headers.get("sec-websocket-protocol", "").split(","))
    connection_id = uuid4()
    try:
        current = await run_in_threadpool(identity, token)
        if current is None:
            await websocket.close(code=1008)
            return
        async with hub.subscribe(device_topic(current.device_id), account_topic(current.account_id),
                                 voice_socket=connection_id if voice else None) as subscription:
            # Authentication can change while the database listener is coming up.
            if not await run_in_threadpool(open_connection, token, current, connection_id, voice):
                await websocket.close(code=1008)
                return
            try:
                await websocket.accept(subprotocol=VOICE_PROTOCOL if voice else None)
                sender = asyncio.create_task(deliver(websocket, token, current, subscription, connection_id))
                receiver = asyncio.create_task(receive(websocket, token, current, subscription.voice, connection_id))
                try:
                    done, _ = await asyncio.wait((sender, receiver), return_when=asyncio.FIRST_COMPLETED)
                    code = await sender if sender in done else await receiver
                finally:
                    for task in (sender, receiver):
                        _ = task.cancel()
                    _ = await asyncio.gather(sender, receiver, return_exceptions=True)
                if code is not None:
                    await websocket.close(code=code)
            finally:
                # A failed cleanup still loses eligibility when the lease expires.
                with suppress(SQLAlchemyError):
                    await run_in_threadpool(close_connection, current.device_id, connection_id, voice)
    except (TimeoutError, SQLAlchemyError):
        await websocket.close(code=1013)
    except WebSocketDisconnect:
        pass
