"""Short-lived call metadata only. SDP, candidates and media never belong here."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger, CheckConstraint, Computed, DateTime, ForeignKey, ForeignKeyConstraint, Index, Text,
    UniqueConstraint, text, true,
)
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.schema import Constraint

from Server.core.database import Base


class VoiceCall(Base):
    __tablename__: str = "voice_calls"
    __table_args__: tuple[Constraint | Index, ...] = (
        ForeignKeyConstraint(["creator_account_id", "creator_device_id"],
                             ["browser_devices.account_id", "browser_devices.device_id"], ondelete="SET NULL"),
        CheckConstraint("slot BETWEEN 1 AND 8", name="ck_voice_group_slot"),
        CheckConstraint("ended_at IS NULL OR ended_at >= created_at", name="ck_voice_call_times"),
        UniqueConstraint("call_id", "active", name="uq_voice_call_active"),
        Index("uq_voice_group_slot", "group_id", "slot", unique=True,
              postgresql_where=text("ended_at IS NULL"), sqlite_where=text("ended_at IS NULL")),
    )

    call_id: Mapped[UUID] = mapped_column(primary_key=True)
    group_id: Mapped[str] = mapped_column(Text, ForeignKey("chat_groups.group_id", ondelete="CASCADE"), index=True)
    slot: Mapped[int] = mapped_column()
    creator_account_id: Mapped[UUID | None] = mapped_column()
    creator_device_id: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    active: Mapped[bool] = mapped_column(Computed("ended_at IS NULL", persisted=True))


class VoiceParticipant(Base):
    """Only live leases. A participation UUID also scopes the replay counter."""

    __tablename__: str = "voice_participants"
    __table_args__: tuple[Constraint, ...] = (
        ForeignKeyConstraint(["call_id", "active"], ["voice_calls.call_id", "voice_calls.active"], ondelete="CASCADE"),
        CheckConstraint("active", name="ck_voice_participant_active"),
        ForeignKeyConstraint(["account_id", "device_id"],
                             ["browser_devices.account_id", "browser_devices.device_id"], ondelete="CASCADE"),
        UniqueConstraint("account_id", "account_slot", name="uq_voice_account_slot"),
        CheckConstraint("account_slot BETWEEN 1 AND 8", name="ck_voice_account_slot"),
        CheckConstraint("last_sequence BETWEEN 0 AND 9007199254740991", name="ck_voice_sequence"),
        CheckConstraint("expires_at > last_activity_at", name="ck_voice_lease"),
    )

    device_id: Mapped[str] = mapped_column(Text, primary_key=True)
    account_id: Mapped[UUID] = mapped_column()
    account_slot: Mapped[int] = mapped_column()
    call_id: Mapped[UUID] = mapped_column(index=True)
    active: Mapped[bool] = mapped_column(server_default=true())
    session_id: Mapped[UUID] = mapped_column(ForeignKey("browser_sessions.session_id", ondelete="CASCADE"), unique=True)
    generation: Mapped[UUID] = mapped_column(unique=True)
    # Remember the previous socket through its grace period, even after presence is deleted.
    socket_id: Mapped[UUID | None] = mapped_column(unique=True)
    last_sequence: Mapped[int] = mapped_column(BigInteger, server_default="0")
    joined_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_activity_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class VoiceDismissal(Base):
    __tablename__: str = "voice_dismissals"

    call_id: Mapped[UUID] = mapped_column(ForeignKey("voice_calls.call_id", ondelete="CASCADE"), primary_key=True)
    device_id: Mapped[str] = mapped_column(Text, ForeignKey("browser_devices.device_id", ondelete="CASCADE"),
                                           primary_key=True, index=True)


class VoiceRequestWindow(Base):
    """One shared fixed window per account, including across leave and rejoin."""

    __tablename__: str = "voice_request_windows"

    account_id: Mapped[UUID] = mapped_column(ForeignKey("browser_accounts.account_id", ondelete="CASCADE"), primary_key=True)
    minute: Mapped[int] = mapped_column(BigInteger, index=True)
    actions: Mapped[int] = mapped_column(server_default="0")
    starts: Mapped[int] = mapped_column(server_default="0")
    credentials: Mapped[int] = mapped_column(server_default="0")
    signals: Mapped[int] = mapped_column(server_default="0")
    signal_bytes: Mapped[int] = mapped_column(BigInteger, server_default="0")
