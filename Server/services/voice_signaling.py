"""Bind one live socket to a lease and relay signed, current peer traffic."""

from dataclasses import dataclass
from datetime import datetime, timedelta
import json
from uuid import UUID, uuid4

from fastapi import HTTPException
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from SecurityPY import TrustedIdentity, VoiceContext, verify_voice_signal, voice_connection_id
from ..core import dependencies
from ..core.config import get_voice_settings
from ..models import (
    BrowserDevice, BrowserLiveConnection, ChatGroup, VoiceCall, VoiceDismissal, VoiceParticipant,
)
from ..models.api_credential import digest_api_token
from ..schemas.public_key_package import decode_binary
from ..schemas.voice import CallNotice, DepartureNotice, PeerNotice
from ..schemas.voice_signal import Bind, Bound, Inbound, OUTBOUND, Rejected, SignedSignal
from . import browser_auth, browser_presence, voice, voice_access
from .delivery_retention import lock_revocation
from .voice_events import notify_peers, notify_socket


def _expiry(at: datetime, *, disconnected: bool = False) -> datetime:
    grace = get_voice_settings().reconnect_seconds
    return at + timedelta(seconds=grace + (0 if disconnected else browser_presence.HEARTBEAT_SECONDS))


def refresh(db: Session, socket_id: UUID, at: datetime, *, disconnected: bool = False) -> None:
    """Stale sockets cannot renew or shorten a replacement's lease, or revive an expired one."""
    _ = db.execute(update(VoiceParticipant).where(
        VoiceParticipant.socket_id == socket_id, VoiceParticipant.expires_at > at,
    ).values(last_activity_at=at, expires_at=_expiry(at, disconnected=disconnected)))


def bind(db: Session, token: str | None, socket_id: UUID, request: Bind) -> Bound:
    with voice.access(db, token, request.call_id) as caller:
        call = voice.require_call(db, caller, request.call_id)
        participant = voice.own_participant(db, caller, call)
        socket = db.get(BrowserLiveConnection, socket_id)
        if (participant is None or participant.generation != request.generation or socket is None or not socket.voice_enabled
                or socket.session_id != caller.session_id or socket.device_id != caller.device_id
                or voice_access.utc(socket.expires_at) <= caller.at or token is None
                or socket.token_digest != digest_api_token(token)):
            raise HTTPException(403, "Voice lease unavailable")
        old = participant.socket_id
        if old != socket_id:
            if old is not None:
                removal = DepartureNotice(type="voice.participant.removed", call_id=call.call_id,
                                          group_id=caller.group_id, device_id=caller.device_id,
                                          generation=participant.generation)
                notify_socket(db, old, json.dumps(removal.model_dump(mode="json"), separators=(",", ":")))
                participant.generation = uuid4()
                participant.last_sequence = 0
            participant.socket_id = socket_id
            participant.last_activity_at = caller.at
            participant.expires_at = _expiry(caller.at)
            db.flush()
            notify_peers(db, PeerNotice(
                type="voice.participant.ready" if old is None else "voice.participant.reconnected",
                call_id=call.call_id, group_id=caller.group_id, participant=voice.peer(participant, caller.username, True),
            ), exclude=caller.device_id)
        return Bound(call_id=call.call_id, participant=voice.peer(participant, caller.username, True))


@dataclass(frozen=True)
class AuthorizedPair:
    sender: VoiceParticipant
    recipient: VoiceParticipant
    identity: TrustedIdentity
    expected: VoiceContext


def _pair(db: Session, frame: SignedSignal, socket_id: UUID, *, outbound: bool,
          at: datetime) -> AuthorizedPair | None:
    """One query for both leases, group and roster, session digests and current presence."""
    ctx = frame.signal.context
    rows = db.execute(
        voice_access.connected(ctx.group_id, at)
        .with_only_columns(VoiceParticipant, BrowserDevice.signing_public_key, ChatGroup.group_id)
        .where(VoiceParticipant.call_id == UUID(ctx.call_id),
               VoiceParticipant.device_id.in_((ctx.sender_device_id, ctx.recipient_device_id)))
    ).tuples()
    pair = {p.device_id: (p, key, group_id) for p, key, group_id in rows}
    if len(pair) != 2:
        return None
    sender, key, group_id = pair[ctx.sender_device_id]
    recipient = pair[ctx.recipient_device_id][0]
    if (recipient.socket_id if outbound else sender.socket_id) != socket_id:
        return None
    expected = VoiceContext(
        group_id, str(sender.call_id), str(sender.account_id), sender.device_id, str(sender.generation),
        str(recipient.account_id), recipient.device_id, str(recipient.generation),
        voice_connection_id(str(sender.generation), str(recipient.generation)),
    )
    if ctx != expected:
        return None
    return AuthorizedPair(sender, recipient, TrustedIdentity(sender.device_id.encode(), key), expected)


def relay(db: Session, socket_id: UUID, account_id: UUID, device_id: str, frame: SignedSignal) -> bool:
    signal = frame.signal
    ctx = signal.context
    if ctx.sender_device_id != device_id or ctx.sender_account_id != str(account_id):
        return False
    wire = frame.wire()
    with db.begin():
        lock_revocation(db)
        voice_access.charge(db, account_id, browser_auth.now(), signal_bytes=len(wire))
        # Same lock order as admissions. Shared group locks allow other
        # senders to negotiate simultaneously but exclude roster changes.
        if db.get(ChatGroup, ctx.group_id, with_for_update={"read": True}) is None:
            return False
        at = browser_auth.now()
        pair = _pair(db, frame, socket_id, outbound=False, at=at)
        if pair is None:
            return False
        if not verify_voice_signal(signal, decode_binary(frame.signature), pair.identity, pair.expected,
                                   last_sequence=pair.sender.last_sequence, now=int(at.timestamp())):
            return False
        pair.sender.last_sequence = signal.sequence
        assert pair.recipient.socket_id is not None
        notify_socket(db, pair.recipient.socket_id, wire)
        return True


def accept_frame(token: str | None, socket_id: UUID, account_id: UUID, device_id: str,
                 frame: Inbound) -> Bound | Rejected | None:
    try:
        with dependencies.get_session_factory()() as db:
            if isinstance(frame, Bind):
                return bind(db, token, socket_id, frame)
            if relay(db, socket_id, account_id, device_id, frame):
                return None
    except HTTPException as exc:
        if exc.status_code == 429:
            return Rejected(code="rate_limited")
    return Rejected(code="rejected")


def deliverable(body: str, socket_id: UUID, device_id: str, token: str | None) -> bool:
    """Reauthorize after queueing. Never deliver an old socket's media negotiation to a new lease."""
    event = OUTBOUND.validate_json(body)
    if isinstance(event, Rejected):
        return True
    with dependencies.get_session_factory()() as db:
        at = browser_auth.now()
        if isinstance(event, SignedSignal):
            pair = _pair(db, event, socket_id, outbound=True, at=at)
            if pair is None:
                return False
            return (
                pair.recipient.device_id == device_id and pair.sender.last_sequence >= event.signal.sequence
                and abs(int(at.timestamp()) - event.signal.issued_at) <= 60
            )
        session = browser_auth.find_session(db, token)
        if session is None or session.device_id != device_id:
            return False
        if isinstance(event, DepartureNotice) and event.device_id == device_id:
            # This is a private instruction to forget the old generation.
            return True
        if isinstance(event, CallNotice):
            if event.type == "voice.call.ended" and db.get(ChatGroup, event.group_id) is None:
                # The group-delete trigger addressed only former participants' sockets.
                return True
            if db.scalar(voice_access.members(event.group_id).where(BrowserDevice.device_id == device_id)) is None:
                return False
            if event.type == "voice.call.started":
                return (db.get(VoiceDismissal, (event.call_id, device_id)) is None and db.scalar(
                    select(VoiceCall.active).where(VoiceCall.call_id == event.call_id, VoiceCall.group_id == event.group_id)
                ) is True)
            return True
        if isinstance(event, Bound):
            group_id = db.scalar(select(VoiceCall.group_id).where(VoiceCall.call_id == event.call_id))
            if group_id is None:
                return False
        else:
            group_id = event.group_id
        current = db.scalar(voice_access.connected(group_id, at).where(
            VoiceParticipant.socket_id == socket_id, VoiceParticipant.call_id == event.call_id,
            VoiceParticipant.session_id == session.session_id,
        ))
        if current is None:
            return False
        if isinstance(event, Bound):
            return current.generation == event.participant.generation
        if isinstance(event, PeerNotice):
            return db.scalar(voice_access.participants(group_id, at).where(
                VoiceParticipant.call_id == event.call_id, VoiceParticipant.generation == event.participant.generation,
                VoiceParticipant.device_id == event.participant.device_id,
            )) is not None
        return True
