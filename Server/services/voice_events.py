"""Transactional, socket-addressed lifecycle notifications. No event backlog."""

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import Text, cast, func, select
from sqlalchemy.orm import Session

from ..models import BrowserDevice, BrowserLiveConnection, VoiceCall, VoiceParticipant
from ..schemas.voice import CallNotice, DepartureNotice, PeerNotice
from .voice_access import members

CHANNEL = "browser_voice_updates"


def notify_call(db: Session, call: VoiceCall, *, ended: bool = False) -> None:
    if db.get_bind().dialect.name != "postgresql":
        return
    notice = CallNotice(type="voice.call.ended" if ended else "voice.call.started",
                        group_id=call.group_id, call_id=call.call_id)
    # One set-based statement, only for online roster devices. The socket
    # rechecks the session and group at delivery, including queued notices.
    target = cast(BrowserLiveConnection.connection_id, Text)
    _ = db.execute(
        members(call.group_id)
        .join(BrowserLiveConnection, BrowserLiveConnection.device_id == BrowserDevice.device_id)
        .where(BrowserLiveConnection.voice_enabled, BrowserLiveConnection.expires_at > datetime.now(UTC))
        .with_only_columns(func.pg_notify(CHANNEL, target + ":0/1:" + notice.model_dump_json()))
    )


def notify_peers(db: Session, notice: PeerNotice | DepartureNotice, *, exclude: str | None = None) -> None:
    if db.get_bind().dialect.name != "postgresql":
        return
    target = cast(VoiceParticipant.socket_id, Text)
    query = select(func.pg_notify(CHANNEL, target + ":0/1:" + notice.model_dump_json())).where(
        VoiceParticipant.call_id == notice.call_id, VoiceParticipant.socket_id.is_not(None),
    )
    if exclude is not None:
        query = query.where(VoiceParticipant.device_id != exclude)
    _ = db.execute(query)


def notify_socket(db: Session, socket_id: UUID, body: str) -> None:
    """Split ASCII JSON below NOTIFY's byte limit. All chunks commit together."""
    if not body.isascii() or not 0 < len(body) <= 65536:
        raise ValueError("Invalid live frame")
    if db.get_bind().dialect.name == "postgresql":
        count = (len(body) + 7499) // 7500
        for index in range(count):
            chunk = body[index * 7500:(index + 1) * 7500]
            _ = db.execute(select(func.pg_notify(CHANNEL, f"{socket_id}:{index}/{count}:{chunk}")))
