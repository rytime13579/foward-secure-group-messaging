"""Voice authorization queries shared by HTTP, signaling and expiry."""

from datetime import UTC, datetime
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import Select, and_, case, func, or_, select, true
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from ..core.config import get_voice_settings
from ..models import (
    BrowserAccount, BrowserDevice, BrowserLiveConnection, BrowserSession, ChatGroup, EpochMember, GroupAccountMember,
    GroupEpoch, User, VoiceCall, VoiceParticipant, VoiceRequestWindow,
)


def utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value


def members(group_id: str | None) -> Select[tuple[BrowserDevice]]:
    """Equal-member groups require account membership AND a current encryption leaf.

    Historical legacy groups have only the device roster. Neither path accepts
    bearer-only identities, pending device joins, or unapproved browsers.
    """
    latest = (select(func.max(GroupEpoch.epoch)).where(GroupEpoch.group_id == ChatGroup.group_id)
              .correlate(ChatGroup).scalar_subquery())
    return (
        select(BrowserDevice).select_from(BrowserDevice)
        .join(User, User.user_id == BrowserDevice.device_id)
        .join(BrowserAccount, BrowserAccount.account_id == BrowserDevice.account_id)
        .join(EpochMember, EpochMember.user_id == BrowserDevice.device_id)
        .join(ChatGroup, ChatGroup.group_id == EpochMember.group_id)
        .outerjoin(GroupAccountMember, and_(
            GroupAccountMember.group_id == ChatGroup.group_id,
            GroupAccountMember.account_id == BrowserDevice.account_id,
        ))
        .where(
            ChatGroup.group_id == group_id if group_id is not None else true(), EpochMember.epoch == latest,
            BrowserDevice.revoked_at.is_(None), BrowserDevice.group_approved,
            BrowserDevice.signing_public_key == User.signing_public_key,
            or_(ChatGroup.policy == "legacy", GroupAccountMember.account_id.is_not(None)),
        )
    )


def participants(group_id: str | None, at: datetime) -> Select[tuple[VoiceParticipant]]:
    return (
        members(group_id)
        .join(VoiceParticipant, and_(VoiceParticipant.device_id == BrowserDevice.device_id,
                                    VoiceParticipant.account_id == BrowserDevice.account_id))
        .join(VoiceCall, and_(VoiceCall.call_id == VoiceParticipant.call_id, VoiceCall.group_id == ChatGroup.group_id))
        .join(BrowserSession, and_(
            BrowserSession.session_id == VoiceParticipant.session_id, BrowserSession.device_id == BrowserDevice.device_id,
            BrowserSession.account_id == BrowserDevice.account_id,
        ))
        .where(VoiceCall.ended_at.is_(None), VoiceParticipant.expires_at > at, BrowserSession.expires_at > at)
        .with_only_columns(VoiceParticipant)
    )


def connected(group_id: str, at: datetime) -> Select[tuple[VoiceParticipant]]:
    return participants(group_id, at).join(BrowserLiveConnection, and_(
        BrowserLiveConnection.voice_enabled,
        BrowserLiveConnection.connection_id == VoiceParticipant.socket_id,
        BrowserLiveConnection.session_id == BrowserSession.session_id,
        BrowserLiveConnection.device_id == VoiceParticipant.device_id,
        BrowserLiveConnection.token_digest == BrowserSession.token_digest,
        BrowserLiveConnection.expires_at > at,
    ))


def charge(db: Session, account_id: UUID, at: datetime, *, starting: bool = False,
           credentials: bool = False, signal_bytes: int = 0) -> None:
    """Atomic across workers. This row also serializes admissions for the same account."""
    settings = get_voice_settings()
    minute, elapsed = divmod(int(at.timestamp()), 60)
    w = VoiceRequestWindow
    costs = {"actions": int(not signal_bytes), "starts": int(starting), "credentials": int(credentials),
             "signals": int(bool(signal_bytes)), "signal_bytes": signal_bytes}
    limits = {"actions": settings.actions_per_minute, "starts": settings.starts_per_minute,
              "credentials": settings.credentials_per_minute,
              "signals": settings.signals_per_minute, "signal_bytes": settings.signal_bytes_per_minute}
    columns = {"actions": w.actions, "starts": w.starts, "credentials": w.credentials,
               "signals": w.signals, "signal_bytes": w.signal_bytes}
    updated = {name: case((w.minute < minute, costs[name]), else_=column + costs[name])
               for name, column in columns.items()}
    stmt = insert(w).values(account_id=account_id, minute=minute, **costs)
    accepted = db.scalar(stmt.on_conflict_do_update(
        index_elements=[w.account_id], set_={"minute": minute, **updated},
        where=and_(w.minute <= minute, *(updated[name] <= limits[name] for name in costs if costs[name])),
    ).returning(w.account_id))
    if accepted is None:
        raise HTTPException(429, "Voice request limit exceeded", headers={"Retry-After": str(60 - elapsed)})
