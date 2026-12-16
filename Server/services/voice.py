"""Hostless group calls. All lifecycle writes share the roster publication lock."""

from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal
from uuid import UUID, uuid4

from fastapi import HTTPException
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from ..core.config import get_voice_settings
from ..models import BrowserAccount, BrowserDevice, ChatGroup, VoiceCall, VoiceDismissal, VoiceParticipant
from ..schemas.voice import ActiveCalls, CallView, PeerNotice, VoiceLimits, VoicePeer
from . import browser_auth, voice_access
from .delivery_retention import lock_revocation
from .voice_access import utc
from .voice_cleanup import depart, end_if_empty, reconcile
from .voice_events import notify_call, notify_peers


@dataclass(frozen=True)
class Caller:
    account_id: UUID
    device_id: str
    session_id: UUID
    username: str
    group_id: str
    at: datetime


@contextmanager
def access(db: Session, token: str | None, target: str | UUID, *,
           admission: Literal["start", "join"] | None = None, credentials: bool = False) -> Generator[Caller, None, None]:
    """Lock order: revocation, session, account budget, then sorted groups.

    The budget row prevents two devices racing in different groups from
    claiming the same account slot. A failed operation still charges the
    budget and commits expiry, without committing a partial admission.
    """
    failure: HTTPException | None = None
    with db.begin():
        lock_revocation(db)
        session = browser_auth.require_session(db, token, lock=True)
        assert session.device_id is not None
        voice_access.charge(db, session.account_id, browser_auth.now(), starting=admission == "start", credentials=credentials)
        try:
            group_id = target if isinstance(target, str) else db.scalar(
                select(VoiceCall.group_id).where(VoiceCall.call_id == target)
            )
            if group_id is None or len(group_id.encode()) > 512:
                raise HTTPException(404, "Voice call unavailable")
            groups = {group_id}
            if admission:
                groups.update(db.scalars(select(VoiceCall.group_id).join(VoiceParticipant).where(
                    VoiceParticipant.account_id == session.account_id,
                )))
            locked = list(db.scalars(select(ChatGroup.group_id).where(ChatGroup.group_id.in_(groups))
                                     .order_by(ChatGroup.group_id).with_for_update()))
            at = browser_auth.now()
            if utc(session.expires_at) <= at:
                raise HTTPException(401, "Browser session expired or invalid")
            username = db.scalar(voice_access.members(group_id).with_only_columns(BrowserAccount.username).where(
                BrowserDevice.device_id == session.device_id, BrowserDevice.account_id == session.account_id,
            ))
            if username is None:
                if isinstance(target, UUID):
                    raise HTTPException(404, "Voice call unavailable")
                raise HTTPException(403, "An approved current group device is required")
            for locked_group in locked:
                reconcile(db, locked_group, at)
            with db.begin_nested():
                yield Caller(session.account_id, session.device_id, session.session_id, username, group_id, at)
        except HTTPException as exc:
            failure = exc
    if failure is not None:
        raise failure


def require_call(db: Session, caller: Caller, call_id: UUID, *, allow_ended: bool = False) -> VoiceCall:
    call = db.get(VoiceCall, call_id)
    if call is None or call.group_id != caller.group_id:
        raise HTTPException(404, "Voice call unavailable")
    if call.ended_at is not None and not allow_ended:
        raise HTTPException(409, "Voice call has ended")
    return call


def own_participant(db: Session, caller: Caller, call: VoiceCall) -> VoiceParticipant | None:
    participant = db.get(VoiceParticipant, caller.device_id)
    if participant is None or participant.call_id != call.call_id or participant.session_id != caller.session_id:
        return None
    return participant


def peer(participant: VoiceParticipant, username: str, connected: bool) -> VoicePeer:
    return VoicePeer(account_id=participant.account_id, username=username, device_id=participant.device_id,
                     generation=participant.generation, joined_at=utc(participant.joined_at), connected=connected)


def _connected_devices(db: Session, caller: Caller) -> set[str]:
    return set(db.scalars(voice_access.connected(caller.group_id, caller.at).with_only_columns(
        VoiceParticipant.device_id,
    )))


def roster(db: Session, caller: Caller, call: VoiceCall) -> list[VoicePeer]:
    connected = _connected_devices(db, caller)
    rows = db.execute(
        voice_access.participants(caller.group_id, caller.at).with_only_columns(VoiceParticipant, BrowserAccount.username)
        .where(VoiceParticipant.call_id == call.call_id).order_by(VoiceParticipant.joined_at, VoiceParticipant.device_id)
    ).tuples()
    return [peer(p, username, p.device_id in connected) for p, username in rows]


def _count(db: Session, call: VoiceCall) -> int:
    return db.scalar(select(func.count()).select_from(VoiceParticipant).where(
        VoiceParticipant.call_id == call.call_id,
    )) or 0


def view(db: Session, caller: Caller, call: VoiceCall) -> CallView:
    current = own_participant(db, caller, call)
    return CallView(
        call_id=call.call_id, group_id=call.group_id, slot=call.slot, created_at=utc(call.created_at),
        creator_device_id=call.creator_device_id,
        participant_count=_count(db, call), participant_limit=get_voice_settings().max_participants,
        dismissed=db.get(VoiceDismissal, (call.call_id, caller.device_id)) is not None,
        participation=peer(current, caller.username, caller.device_id in _connected_devices(db, caller)) if current else None,
    )


def active(db: Session, caller: Caller) -> ActiveCalls:
    calls = db.scalars(select(VoiceCall).where(
        VoiceCall.group_id == caller.group_id, VoiceCall.ended_at.is_(None),
    ).order_by(VoiceCall.slot))
    settings = get_voice_settings()
    return ActiveCalls(calls=[view(db, caller, call) for call in calls], call_limit=settings.max_calls_per_group,
                       limits=VoiceLimits.model_validate(settings, from_attributes=True))


def start(db: Session, caller: Caller, slot: int) -> CallView:
    limit = get_voice_settings().max_calls_per_group
    if slot > limit:
        raise HTTPException(409, "Group call limit reached")
    current = list(db.scalars(select(VoiceCall).where(
        VoiceCall.group_id == caller.group_id, VoiceCall.ended_at.is_(None),
    )))
    for existing in current:
        if existing.slot == slot:
            if existing.creator_device_id == caller.device_id and own_participant(db, caller, existing):
                return view(db, caller, existing)
            raise HTTPException(409, "Call already active. Retrieve the active calls and join.")
    if len(current) >= limit:
        raise HTTPException(409, "Group call limit reached")
    call = VoiceCall(call_id=uuid4(), group_id=caller.group_id, slot=slot, created_at=caller.at,
                     creator_account_id=caller.account_id, creator_device_id=caller.device_id)
    db.add(call)
    db.flush()
    _ = join(db, caller, call)
    notify_call(db, call)
    return view(db, caller, call)


def join(db: Session, caller: Caller, call: VoiceCall) -> VoicePeer:
    settings = get_voice_settings()
    current = own_participant(db, caller, call)
    if current is not None:
        return peer(current, caller.username, current.device_id in _connected_devices(db, caller))
    if _count(db, call) >= settings.max_participants:
        raise HTTPException(409, "Call is full")
    devices = dict(db.execute(select(VoiceParticipant.device_id, VoiceParticipant.account_slot).where(
        VoiceParticipant.account_id == caller.account_id,
    )).tuples().all())
    if caller.device_id in devices or len(devices) >= settings.max_devices_per_account:
        raise HTTPException(409, "Account or device is already participating")
    slot = next(i for i in range(1, settings.max_devices_per_account + 1) if i not in devices.values())
    participant = VoiceParticipant(
        account_id=caller.account_id, device_id=caller.device_id, session_id=caller.session_id, account_slot=slot,
        call_id=call.call_id, joined_at=caller.at, last_activity_at=caller.at, generation=uuid4(),
        expires_at=caller.at + timedelta(seconds=settings.reconnect_seconds),
    )
    _ = db.execute(delete(VoiceDismissal).where(
        VoiceDismissal.call_id == call.call_id, VoiceDismissal.device_id == caller.device_id,
    ))
    db.add(participant)
    db.flush()
    joined = peer(participant, caller.username, False)
    notify_peers(db, PeerNotice(type="voice.participant.joined", group_id=caller.group_id, call_id=call.call_id,
                                participant=joined), exclude=caller.device_id)
    return joined


def decline(db: Session, caller: Caller, call: VoiceCall) -> None:
    if own_participant(db, caller, call) is None and db.get(VoiceDismissal, (call.call_id, caller.device_id)) is None:
        db.add(VoiceDismissal(call_id=call.call_id, device_id=caller.device_id))


def leave(db: Session, caller: Caller, call: VoiceCall, generation: UUID) -> None:
    current = own_participant(db, caller, call)
    if current is not None and current.generation == generation:
        depart(db, call, current, removed=False)
        end_if_empty(db, call, caller.at)
