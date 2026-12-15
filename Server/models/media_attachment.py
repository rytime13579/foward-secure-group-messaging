from datetime import datetime
from uuid import UUID

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, ForeignKeyConstraint, Index, LargeBinary, Text, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.schema import Constraint

from Server.core.database import Base

ACTIVE = ("pending", "uploading")
UNCOMMITTED = (*ACTIVE, "uploaded")


class MediaAttachment(Base):
    __tablename__: str = "media_attachments"
    __table_args__: tuple[Constraint | Index, ...] = (
        ForeignKeyConstraint(["account_id", "device_id"], ["browser_devices.account_id", "browser_devices.device_id"]),
        UniqueConstraint("group_id", "attachment_id"),
        UniqueConstraint("group_id", "device_id", "reservation_id", name="uq_media_reservation"),
        CheckConstraint("state IN ('pending', 'uploading', 'uploaded', 'committed', 'cleanup_pending', 'deleted')",
                        name="ck_media_state"),
        CheckConstraint("plaintext_bytes > 0 AND chunk_bytes > 0 AND ciphertext_bytes > plaintext_bytes",
                        name="ck_media_sizes"),
        CheckConstraint("actual_bytes IS NULL OR actual_bytes = ciphertext_bytes", name="ck_media_actual_size"),
        CheckConstraint("length(ciphertext_digest) = 32 AND format_version > 0", name="ck_media_integrity"),
        CheckConstraint("(actual_bytes IS NULL) = (completed_at IS NULL)", name="ck_media_completion_pair"),
        CheckConstraint("state NOT IN ('uploaded', 'committed') OR completed_at IS NOT NULL",
                        name="ck_media_completed_state"),
        CheckConstraint("state <> 'uploading' OR upload_id IS NOT NULL", name="ck_media_upload_id"),
        CheckConstraint("state IN ('uploading', 'cleanup_pending') OR upload_id IS NULL",
                        name="ck_media_finished_upload"),
        CheckConstraint("expires_at > created_at AND (completed_at IS NULL OR completed_at >= created_at)",
                        name="ck_media_timestamps"),
        CheckConstraint("(cleanup_reason IS NOT NULL) = (state IN ('cleanup_pending', 'deleted')) AND "
                        + "(cleanup_reason IS NULL OR cleanup_reason IN ('cancelled', 'expired'))",
                        name="ck_media_cleanup_reason"),
        CheckConstraint("(state = 'cleanup_pending') = (cleanup_after IS NOT NULL)", name="ck_media_cleanup_schedule"),
        Index("ix_media_account_state", "account_id", "state"),
        Index("ix_media_device_state", "device_id", "state"),
        Index("ix_media_expiration", "expires_at", postgresql_where=text(
            "state IN ('pending', 'uploading', 'uploaded')")),
        Index("ix_media_cleanup_retry", "cleanup_after", postgresql_where=text("state = 'cleanup_pending'")),
    )

    attachment_id: Mapped[UUID] = mapped_column(primary_key=True)
    reservation_id: Mapped[UUID] = mapped_column()
    group_id: Mapped[str] = mapped_column(Text, ForeignKey("chat_groups.group_id"))
    account_id: Mapped[UUID] = mapped_column()
    device_id: Mapped[str] = mapped_column(Text)
    storage_key: Mapped[str] = mapped_column(Text, unique=True)
    plaintext_bytes: Mapped[int] = mapped_column(BigInteger)
    ciphertext_bytes: Mapped[int] = mapped_column(BigInteger)
    actual_bytes: Mapped[int | None] = mapped_column(BigInteger)
    ciphertext_digest: Mapped[bytes] = mapped_column(LargeBinary)
    format_version: Mapped[int] = mapped_column()
    chunk_bytes: Mapped[int] = mapped_column()
    state: Mapped[str] = mapped_column(Text)
    upload_id: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    storage_write_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cleanup_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cleanup_reason: Mapped[str | None] = mapped_column(Text)


class AttachmentPart(Base):
    __tablename__: str = "attachment_parts"
    __table_args__: tuple[Constraint, ...] = (
        CheckConstraint("number BETWEEN 1 AND 10000 AND size_bytes > 0 AND length(digest) = 32",
                        name="ck_attachment_part"),
    )

    attachment_id: Mapped[UUID] = mapped_column(ForeignKey("media_attachments.attachment_id"), primary_key=True)
    number: Mapped[int] = mapped_column(primary_key=True)
    size_bytes: Mapped[int] = mapped_column()
    digest: Mapped[bytes] = mapped_column(LargeBinary)
    etag: Mapped[str | None] = mapped_column(Text)


class MessageAttachment(Base):
    __tablename__: str = "message_attachments"
    __table_args__: tuple[Constraint, ...] = (
        ForeignKeyConstraint(["group_id", "message_id"], ["messages.group_id", "messages.message_id"]),
        ForeignKeyConstraint(["group_id", "attachment_id"], ["media_attachments.group_id", "media_attachments.attachment_id"]),
        CheckConstraint("position >= 0", name="ck_message_attachment_position"),
    )

    group_id: Mapped[str] = mapped_column(Text, primary_key=True)
    message_id: Mapped[UUID] = mapped_column(primary_key=True)
    position: Mapped[int] = mapped_column(primary_key=True)
    attachment_id: Mapped[UUID] = mapped_column(unique=True)


class AttachmentRecipient(Base):
    __tablename__: str = "attachment_recipients"

    attachment_id: Mapped[UUID] = mapped_column(ForeignKey("media_attachments.attachment_id"), primary_key=True)
    account_id: Mapped[UUID] = mapped_column(ForeignKey("browser_accounts.account_id"), primary_key=True, index=True)


class AttachmentRequestWindow(Base):
    __tablename__: str = "attachment_request_windows"
    __table_args__: tuple[Constraint, ...] = (
        CheckConstraint("requests > 0", name="ck_attachment_request_count"),
    )

    account_id: Mapped[UUID] = mapped_column(ForeignKey("browser_accounts.account_id"), primary_key=True)
    minute: Mapped[int] = mapped_column(BigInteger)
    requests: Mapped[int] = mapped_column()
