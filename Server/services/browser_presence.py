"""Track continuously authenticated WebSocket presence across server workers."""

from datetime import datetime, timedelta
from uuid import UUID

from sqlalchemy import Select, and_, delete, func, select, update
from sqlalchemy.orm import Session

from ..core.config import get_voice_settings
from ..models import BrowserDevice, BrowserLiveConnection, BrowserSession, EpochMember
from .live_updates import notify_friends, notify_member_groups

HEARTBEAT_SECONDS = 15
_LEASE = timedelta(seconds=2 * HEARTBEAT_SECONDS + 5)


def _connections(at: datetime) -> Select[tuple[BrowserLiveConnection]]:
    return (
        select(BrowserLiveConnection)
        .join(BrowserSession, and_(
            BrowserSession.session_id == BrowserLiveConnection.session_id,
            BrowserSession.device_id == BrowserLiveConnection.device_id,
            BrowserSession.token_digest == BrowserLiveConnection.token_digest,
        ))
        .join(BrowserDevice, BrowserDevice.device_id == BrowserLiveConnection.device_id)
        .where(BrowserLiveConnection.expires_at > at, BrowserSession.expires_at > at, BrowserDevice.revoked_at.is_(None))
    )


def _continuous_start(db: Session, device_id: str, at: datetime) -> datetime | None:
    return db.scalar(
        _connections(at).with_only_columns(func.min(BrowserLiveConnection.connected_at))
        .where(BrowserLiveConnection.device_id == device_id)
    )


def online_accounts(db: Session, accounts: list[UUID], at: datetime) -> set[UUID]:
    return set(db.scalars(_connections(at).with_only_columns(BrowserDevice.account_id)
                          .where(BrowserDevice.account_id.in_(accounts)).distinct()))


def connect(db: Session, session: BrowserSession, connection_id: UUID, at: datetime, *, voice: bool = False) -> bool:
    device_id = session.device_id
    if device_id is None:
        return False
    # Serialize opening and closing sockets for this device. A second tab inherits
    # the start time of the current uninterrupted period of authenticated presence.
    device = db.get(BrowserDevice, device_id, with_for_update={"key_share": True})
    if device is None or device.revoked_at is not None:
        return False
    if voice:
        # Count authenticated sockets across workers under the same device
        # lock as presence. A rotated cookie must not block a replacement.
        count = db.scalar(_connections(at).with_only_columns(func.count(BrowserLiveConnection.connection_id))
                          .where(BrowserLiveConnection.device_id == device_id, BrowserLiveConnection.voice_enabled))
        if count is not None and count >= get_voice_settings().sockets_per_device:
            return False
    started = _continuous_start(db, device_id, at)
    _ = db.execute(delete(BrowserLiveConnection).where(
        BrowserLiveConnection.device_id == device_id, BrowserLiveConnection.expires_at <= at,
    ))
    db.add(BrowserLiveConnection(
        connection_id=connection_id, device_id=device_id, session_id=session.session_id,
        token_digest=session.token_digest, connected_at=started if started is not None else at, expires_at=at + _LEASE,
        voice_enabled=voice,
    ))
    if started is None:
        notify_member_groups(db, device_id)
        notify_friends(db, device.account_id)
    return True


def refresh(db: Session, connection_id: UUID, at: datetime) -> bool:
    return db.scalar(
        update(BrowserLiveConnection).where(
            BrowserLiveConnection.connection_id == connection_id, BrowserLiveConnection.expires_at > at,
        ).values(expires_at=at + _LEASE).returning(BrowserLiveConnection.connection_id)
    ) is not None


def disconnect(db: Session, device_id: str, connection_id: UUID, at: datetime) -> None:
    # The session may have been deleted by sign-out, cascading to its sockets.
    device = db.get(BrowserDevice, device_id, with_for_update={"key_share": True})
    _ = db.execute(delete(BrowserLiveConnection).where(BrowserLiveConnection.connection_id == connection_id))
    if _continuous_start(db, device_id, at) is None:
        notify_member_groups(db, device_id)
        if device is not None:
            notify_friends(db, device.account_id)


def connected_devices(db: Session, group_id: str, epoch: int, at: datetime) -> list[tuple[str, datetime]]:
    started = func.min(BrowserLiveConnection.connected_at)
    query = (
        _connections(at).with_only_columns(BrowserLiveConnection.device_id, started)
        .join(EpochMember, EpochMember.user_id == BrowserLiveConnection.device_id)
        .where(EpochMember.group_id == group_id, EpochMember.epoch == epoch)
        .group_by(BrowserLiveConnection.device_id)
        .order_by(started, BrowserLiveConnection.device_id)
    )
    return [(device_id, connected_at) for device_id, connected_at in db.execute(query).tuples()]
