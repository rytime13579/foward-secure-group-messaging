from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    CheckConstraint, DateTime, ForeignKey, ForeignKeyConstraint, Index, LargeBinary, Text, UniqueConstraint, false, text,
)
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.schema import Constraint

from Server.core.database import Base


class BrowserAccount(Base):
    __tablename__: str = "browser_accounts"

    account_id: Mapped[UUID] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(Text, unique=True)
    password_salt: Mapped[bytes] = mapped_column(LargeBinary)
    password_hash: Mapped[bytes] = mapped_column(LargeBinary)
    group_bootstrap: Mapped[bool] = mapped_column(server_default=false())


class BrowserDevice(Base):
    __tablename__: str = "browser_devices"
    __table_args__: tuple[Constraint | Index, ...] = (
        UniqueConstraint("account_id", "device_id"),
        CheckConstraint("NOT is_root OR group_approved", name="ck_browser_root_approved"),
        Index("uq_browser_root_account", "account_id", unique=True,
              postgresql_where=text("is_root"), sqlite_where=text("is_root")),
    )

    device_id: Mapped[str] = mapped_column(Text, ForeignKey("users.user_id"), primary_key=True)
    account_id: Mapped[UUID] = mapped_column(ForeignKey("browser_accounts.account_id"), index=True)
    signing_public_key: Mapped[bytes] = mapped_column(LargeBinary, unique=True)
    group_approved: Mapped[bool] = mapped_column(server_default=false())
    is_root: Mapped[bool] = mapped_column(server_default=false())
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    browser_name: Mapped[str | None] = mapped_column(Text)
    os_name: Mapped[str | None] = mapped_column(Text)
    label: Mapped[str | None] = mapped_column(Text)


class BrowserSession(Base):
    __tablename__: str = "browser_sessions"
    __table_args__: tuple[Constraint, ...] = (
        ForeignKeyConstraint(("account_id", "device_id"), ("browser_devices.account_id", "browser_devices.device_id")),
    )

    session_id: Mapped[UUID] = mapped_column(primary_key=True)
    token_digest: Mapped[bytes] = mapped_column(LargeBinary, unique=True)
    account_id: Mapped[UUID] = mapped_column(ForeignKey("browser_accounts.account_id"), index=True)
    device_id: Mapped[str | None] = mapped_column(Text, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    signup_bootstrap: Mapped[bool] = mapped_column(server_default=false())


class BrowserLoginRequest(Base):
    __tablename__: str = "browser_login_requests"
    __table_args__: tuple[Constraint, ...] = (
        CheckConstraint("state IN ('pending', 'approved', 'denied')", name="ck_browser_login_state"),
        CheckConstraint("attempts BETWEEN 0 AND 5", name="ck_browser_login_attempts"),
    )

    request_id: Mapped[UUID] = mapped_column(primary_key=True)
    session_id: Mapped[UUID] = mapped_column(ForeignKey("browser_sessions.session_id", ondelete="CASCADE"), unique=True)
    signing_public_key: Mapped[bytes] = mapped_column(LargeBinary)
    code_digest: Mapped[bytes] = mapped_column(LargeBinary)
    state: Mapped[str] = mapped_column(Text)
    attempts: Mapped[int] = mapped_column()
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    browser_name: Mapped[str | None] = mapped_column(Text)
    os_name: Mapped[str | None] = mapped_column(Text)
    history_recipient_key: Mapped[bytes | None] = mapped_column(LargeBinary)
    history_sender_key: Mapped[bytes | None] = mapped_column(LargeBinary)
    history_ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary)


class BrowserLiveConnection(Base):
    __tablename__: str = "browser_live_connections"

    connection_id: Mapped[UUID] = mapped_column(primary_key=True)
    voice_enabled: Mapped[bool] = mapped_column(server_default=false())
    device_id: Mapped[str] = mapped_column(Text, ForeignKey("browser_devices.device_id"), index=True)
    session_id: Mapped[UUID] = mapped_column(ForeignKey("browser_sessions.session_id", ondelete="CASCADE"), index=True)
    token_digest: Mapped[bytes] = mapped_column(LargeBinary)
    connected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
