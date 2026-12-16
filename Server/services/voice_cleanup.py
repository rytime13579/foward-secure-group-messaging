"""Group-locked termination and bounded lease maintenance across API workers."""

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import delete, exists, select
from sqlalchemy.orm import Session

from ..models import (
    BrowserDevice, ChatGroup, VoiceCall, VoiceDismissal, VoiceParticipant,
)
from ..schemas.voice import DepartureNotice
from .voice_access import participants, utc
from .voice_events import notify_call, notify_peers


def end_if_empty(db: Session, call: VoiceCall, at: datetime) -> None:
    # A scalar EXISTS without an ORM entity does not trigger autoflush.
    db.flush()
    if call.ended_at is not None or db.scalar(select(exists().where(VoiceParticipant.call_id == call.call_id))):
        return
    _ = db.execute(delete(VoiceDismissal).where(VoiceDismissal.call_id == call.call_id))
    call.ended_at = max(utc(call.created_at), at)
    db.flush()
    notify_call(db, call, ended=True)


def depart(db: Session, call: VoiceCall, participant: VoiceParticipant, *, removed: bool) -> None:
    notify_peers(db, DepartureNotice(
        type="voice.participant.removed" if removed else "voice.participant.left",
        group_id=call.group_id, call_id=call.call_id, device_id=participant.device_id, generation=participant.generation,
    ))
    db.delete(participant)


def reconcile(db: Session, group_id: str, at: datetime) -> None:
    """Caller holds the ChatGroup row lock. Recheck after waiting for other writers."""
    calls = {row.call_id: row for row in db.scalars(select(VoiceCall).where(
        VoiceCall.group_id == group_id, VoiceCall.ended_at.is_(None),
    ))}
    if not calls:
        return
    eligible = participants(group_id, at).with_only_columns(VoiceParticipant.device_id)
    invalid = list(db.scalars(select(VoiceParticipant).where(
        VoiceParticipant.call_id.in_(calls), VoiceParticipant.device_id.not_in(eligible),
    )))
    for participant in invalid:
        depart(db, calls[participant.call_id], participant, removed=True)
    for call in calls.values():
        end_if_empty(db, call, at)


def revoke_participation(db: Session, *, device_id: str | None = None, session_id: UUID | None = None) -> None:
    """Called under the device revocation lock or the session row lock, before deletion."""
    if device_id is None and session_id is None:
        raise ValueError("Expected a device or session")
    match = (VoiceParticipant.device_id == device_id if device_id is not None
             else VoiceParticipant.session_id == session_id)
    group_id = db.scalar(select(VoiceCall.group_id).join(VoiceParticipant).where(match))
    if group_id is not None:
        _ = db.get(ChatGroup, group_id, with_for_update=True)
        participant = db.scalar(select(VoiceParticipant).where(match))
        if participant is not None:
            call = db.get_one(VoiceCall, participant.call_id)
            depart(db, call, participant, removed=True)
            end_if_empty(db, call, datetime.now(UTC))
    if device_id is not None:
        _ = db.execute(delete(VoiceDismissal).where(VoiceDismissal.device_id == device_id))


def remove_account(db: Session, group_id: str, account_id: UUID) -> None:
    """Remove every device of a member inside the signed group publication transaction."""
    devices = select(BrowserDevice.device_id).where(BrowserDevice.account_id == account_id)
    calls = select(VoiceCall.call_id).where(VoiceCall.group_id == group_id)
    _ = db.execute(delete(VoiceDismissal).where(
        VoiceDismissal.device_id.in_(devices), VoiceDismissal.call_id.in_(calls),
    ))
    # The caller has deleted the membership. The query also handles the last
    # leaf disappearing from an epoch, with no dependency on its message count.
    reconcile(db, group_id, datetime.now(UTC))
