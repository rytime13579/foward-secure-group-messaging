"""Attachment state transitions and storage reconciliation."""

from collections.abc import Generator
from contextlib import closing, contextmanager
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from hmac import compare_digest
from typing import NamedTuple
from uuid import UUID, uuid4

from fastapi import HTTPException
from sqlalchemy import case, delete, func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from Server.core.config import AttachmentSettings
from Server.models import (
    AttachmentPart, AttachmentRecipient, AttachmentRequestWindow, BrowserAccount, BrowserDevice, ChatGroup,
    GroupAccountMember, MediaAttachment,
)
from Server.models.media_attachment import ACTIVE, UNCOMMITTED
from Server.schemas.media_attachment import AttachmentReservation, AttachmentStatus, UploadedPart
from Server.services.attachment_layout import FORMAT_VERSION, AttachmentLayout
from Server.services.delivery_retention import lock_revocation
from Server.services.group_access import is_approved
from Server.services.media_storage import MediaStorage, MediaStorageError, MediaStorageObjectMissing

# A scheduled retry releases the database lock and lets other objects proceed.
CLEANUP_RETRY = timedelta(minutes=5)
# Allow Garage time to settle an initiation or completion whose reply was lost
# before a cancelled or expired reservation is inspected for cleanup.
STORAGE_SETTLE = timedelta(minutes=2)


class Owner(NamedTuple):
    group_id: str
    account_id: UUID
    device_id: str


@contextmanager
def attachment_errors() -> Generator[None, None, None]:
    try:
        yield
    except (SQLAlchemyError, MediaStorageError):
        raise HTTPException(503, "Attachment service temporarily unavailable") from None


def authorize(db: Session, device_id: str, group_id: str) -> Owner:
    device = db.get(BrowserDevice, device_id, populate_existing=True)
    if device is None or not is_approved(device):
        raise HTTPException(403, "An approved browser is required")
    if db.get(GroupAccountMember, (group_id, device.account_id), populate_existing=True) is None:
        raise HTTPException(403, "Current group membership is required")
    return Owner(group_id, device.account_id, device.device_id)


def check_owner_access(db: Session, owner: Owner) -> None:
    # Refresh access after a request body or storage operation that may have taken time.
    if authorize(db, owner.device_id, owner.group_id) != owner:
        raise HTTPException(403, "Attachment account access changed")


def rate_limit(db: Session, account_id: UUID, limit: int) -> None:
    timestamp = int(datetime.now(UTC).timestamp())
    minute, elapsed = divmod(timestamp, 60)
    window = AttachmentRequestWindow
    statement = insert(window).values(account_id=account_id, minute=minute, requests=1)
    accepted = db.scalar(statement.on_conflict_do_update(
        index_elements=[window.account_id],
        set_={"minute": minute, "requests": case((window.minute < minute, 1), else_=window.requests + 1)},
        where=or_(window.minute < minute, (window.minute == minute) & (window.requests < limit)),
    ).returning(window.requests))
    if accepted is None:
        raise HTTPException(429, "Attachment request limit exceeded", headers={"Retry-After": str(60 - elapsed)})


def layout_for(attachment: MediaAttachment) -> AttachmentLayout:
    return AttachmentLayout(attachment.plaintext_bytes, attachment.chunk_bytes)


def part_view(part: AttachmentPart) -> UploadedPart:
    return UploadedPart(number=part.number, size_bytes=part.size_bytes, sha256=part.digest.hex())


def status(db: Session, attachment: MediaAttachment) -> AttachmentStatus:
    parts = db.scalars(select(AttachmentPart).where(
        AttachmentPart.attachment_id == attachment.attachment_id, AttachmentPart.etag.is_not(None),
    ).order_by(AttachmentPart.number))
    layout = layout_for(attachment)
    return AttachmentStatus(
        attachment_id=attachment.attachment_id, state=attachment.state, expires_at=attachment.expires_at,
        actual_bytes=attachment.actual_bytes, ciphertext_sha256=attachment.ciphertext_digest.hex(),
        format_version=attachment.format_version, completed_at=attachment.completed_at,
        cleanup_reason=attachment.cleanup_reason, parts=[part_view(part) for part in parts],
        plaintext_bytes=attachment.plaintext_bytes, ciphertext_bytes=attachment.ciphertext_bytes,
        chunk_bytes=attachment.chunk_bytes, part_count=layout.part_count,
        first_part_bytes=layout.part_bytes(1), last_part_bytes=layout.part_bytes(layout.part_count),
    )


def reserve(db: Session, owner: Owner, limits: AttachmentSettings, data: AttachmentReservation) -> AttachmentStatus:
    with db.begin():
        # Account-scoped serialization covers concurrent reservations across devices and groups.
        _ = db.execute(select(BrowserAccount.account_id).where(
            BrowserAccount.account_id == owner.account_id,
        ).with_for_update(key_share=True))
        check_owner_access(db, owner)
        media = MediaAttachment
        existing = db.scalar(select(media).where(
            media.group_id == owner.group_id, media.device_id == owner.device_id,
            media.reservation_id == data.reservation_id,
        ))
        if existing is not None:
            if (existing.plaintext_bytes, existing.ciphertext_bytes, existing.chunk_bytes,
                existing.format_version, existing.ciphertext_digest.hex()) != (
                data.plaintext_bytes, data.ciphertext_bytes, data.chunk_bytes,
                data.format_version, data.ciphertext_sha256,
            ):
                raise HTTPException(409, "Reservation UUID already holds different metadata")
            return status(db, existing)

        if data.plaintext_bytes > min(limits.max_plaintext_bytes, limits.max_message_plaintext_bytes):
            raise HTTPException(413, "Attachment plaintext limit exceeded")
        if data.format_version != FORMAT_VERSION or data.chunk_bytes != limits.chunk_bytes:
            raise HTTPException(422, "Unsupported attachment format or chunk size")
        layout = AttachmentLayout(data.plaintext_bytes, data.chunk_bytes)
        if data.ciphertext_bytes != layout.ciphertext_bytes:
            raise HTTPException(422, "Ciphertext size does not match the attachment layout")

        # Objects pending cleanup still occupy storage and pending quota until Garage confirms deletion.
        pending = media.state.in_((*UNCOMMITTED, "cleanup_pending"))
        total_bytes, pending_bytes, pending_count, active_count = db.execute(select(
            func.coalesce(func.sum(media.ciphertext_bytes), 0),
            func.coalesce(func.sum(media.ciphertext_bytes).filter(pending), 0),
            func.count().filter(pending),
            func.count().filter(media.state.in_(ACTIVE), media.device_id == owner.device_id),
        ).where(media.account_id == owner.account_id, media.state != "deleted")).tuples().one()
        if (total_bytes + layout.ciphertext_bytes > limits.account_storage_bytes
            or pending_bytes + layout.ciphertext_bytes > limits.account_pending_bytes
            or pending_count >= limits.account_pending_count
            or active_count >= limits.device_uploads):
            raise HTTPException(429, "Attachment storage or pending upload quota exceeded")

        attachment_id = uuid4()
        now = datetime.now(UTC)
        attachment = media(
            attachment_id=attachment_id, reservation_id=data.reservation_id,
            account_id=owner.account_id, device_id=owner.device_id, group_id=owner.group_id,
            storage_key=f"attachments/{attachment_id}", plaintext_bytes=data.plaintext_bytes,
            ciphertext_bytes=layout.ciphertext_bytes, ciphertext_digest=bytes.fromhex(data.ciphertext_sha256),
            chunk_bytes=data.chunk_bytes, format_version=data.format_version, state="pending",
            created_at=now, expires_at=now + timedelta(seconds=limits.lifetime_seconds),
        )
        db.add(attachment)
        db.flush()
        return status(db, attachment)


def owned(db: Session, owner: Owner, attachment_id: UUID, *, lock: bool = False) -> MediaAttachment:
    query = select(MediaAttachment).where(
        MediaAttachment.attachment_id == attachment_id, MediaAttachment.group_id == owner.group_id,
        MediaAttachment.device_id == owner.device_id,
    )
    attachment = db.scalar(query.with_for_update() if lock else query)
    if attachment is None:
        raise HTTPException(404, "Attachment upload not found")
    return attachment


def remaining(attachment: MediaAttachment) -> float:
    return (attachment.expires_at - datetime.now(UTC)).total_seconds()


def require_active(attachment: MediaAttachment, *, allow_uploaded: bool = False) -> None:
    if attachment.state == "committed":
        raise HTTPException(409, "Committed attachments are immutable")
    if attachment.state in ("cleanup_pending", "deleted") or remaining(attachment) <= 0:
        raise HTTPException(410, "Attachment upload has expired or been cancelled")
    if attachment.state not in ACTIVE and not (allow_uploaded and attachment.state == "uploaded"):
        raise HTTPException(409, "Attachment upload is already complete")


def expected_part(db: Session, owner: Owner, attachment_id: UUID, number: int) -> int:
    with db.begin():
        check_owner_access(db, owner)
        attachment = owned(db, owner, attachment_id)
        require_active(attachment, allow_uploaded=True)
        return part_size(attachment, number)


def part_size(attachment: MediaAttachment, number: int) -> int:
    try:
        return layout_for(attachment).part_bytes(number)
    except ValueError:
        raise HTTPException(422, "Part number outside the attachment layout") from None


def upload_part(
    db: Session, store: MediaStorage, owner: Owner, attachment_id: UUID, number: int, body: bytes,
) -> UploadedPart:
    digest = sha256(body).digest()
    with db.begin():
        attachment = owned(db, owner, attachment_id, lock=True)
        check_owner_access(db, owner)
        require_active(attachment, allow_uploaded=True)
        if len(body) != part_size(attachment, number):
            raise HTTPException(422, "Incorrect ciphertext part size")
        part = db.get(AttachmentPart, (attachment_id, number))
        if part is not None:
            if not compare_digest(part.digest, digest):
                raise HTTPException(409, "Part number already holds different ciphertext")
            if part.etag is not None:
                return part_view(part)
        require_active(attachment)
        if part is None:
            db.add(AttachmentPart(attachment_id=attachment_id, number=number, size_bytes=len(body), digest=digest))
        if attachment.upload_id is None:
            attachment.storage_write_until = datetime.now(UTC) + STORAGE_SETTLE
        # Persist the accepted digest before Garage can write anything. A retry after a lost
        # Garage reply or failed PostgreSQL commit can only send identical ciphertext.

    with db.begin():
        attachment = owned(db, owner, attachment_id, lock=True)
        check_owner_access(db, owner)
        require_active(attachment, allow_uploaded=True)
        part = db.get_one(AttachmentPart, (attachment_id, number))
        if part.etag is not None:
            return part_view(part)
        require_active(attachment)
        if attachment.upload_id is None:
            require_storage_window(attachment)
            key = attachment.storage_key
            # Recover a multipart initiation that succeeded before its upload ID was committed.
            uploads = store.multipart_ids(key)
            attachment.upload_id = uploads[0] if uploads else store.initiate_multipart(key, str(attachment_id))
            attachment.state = "uploading"
            attachment.storage_write_until = None

    with db.begin():
        attachment = owned(db, owner, attachment_id, lock=True)
        check_owner_access(db, owner)
        require_active(attachment, allow_uploaded=True)
        part = db.get_one(AttachmentPart, (attachment_id, number))
        if part.etag is None:
            require_active(attachment)
            assert attachment.upload_id is not None
            part.etag = store.upload_part(attachment.storage_key, attachment.upload_id, number, body)
            check_owner_access(db, owner)
        return part_view(part)


def require_storage_window(attachment: MediaAttachment) -> None:
    if attachment.storage_write_until is None or attachment.storage_write_until <= datetime.now(UTC):
        raise HTTPException(503, "Attachment storage operation must be retried")


def complete(db: Session, store: MediaStorage, owner: Owner, attachment_id: UUID) -> AttachmentStatus:
    with db.begin():
        attachment = owned(db, owner, attachment_id, lock=True)
        check_owner_access(db, owner)
        if attachment.state == "uploaded" and remaining(attachment) > 0:
            return status(db, attachment)
        require_active(attachment)
        layout = layout_for(attachment)
        manifest: list[tuple[int, str]] = []
        parts = db.scalars(select(AttachmentPart).where(
            AttachmentPart.attachment_id == attachment_id,
        ).order_by(AttachmentPart.number))
        for number, part in enumerate(parts, 1):
            if (number > layout.part_count or part.number != number or part.etag is None
                or part.size_bytes != layout.part_bytes(number)):
                raise HTTPException(409, "Attachment upload has missing or invalid parts")
            manifest.append((number, part.etag))
        if len(manifest) != layout.part_count or attachment.upload_id is None:
            raise HTTPException(409, "Attachment upload has missing parts")
        attachment.storage_write_until = datetime.now(UTC) + STORAGE_SETTLE

    with db.begin():
        attachment = owned(db, owner, attachment_id, lock=True)
        check_owner_access(db, owner)
        if attachment.state == "uploaded" and remaining(attachment) > 0:
            return status(db, attachment)
        require_active(attachment)
        require_storage_window(attachment)
        assert attachment.upload_id is not None
        key = attachment.storage_key
        try:
            metadata = store.metadata(key)
        except MediaStorageObjectMissing:
            store.complete_multipart(key, attachment.upload_id, manifest)
            metadata = store.metadata(key)
        # A successful Garage completion can outlive a failed database transaction. Verify
        # the existing object on retry and avoid creating a second object at the same key.
        if metadata.size != attachment.ciphertext_bytes or metadata.metadata.get("attachment-id") != str(attachment_id):
            raise HTTPException(422, "Stored attachment metadata does not match the reservation")

        attachment.storage_write_until = None
        if verify_ciphertext(store, attachment):
            check_owner_access(db, owner)
            for upload_id in store.multipart_ids(key):
                store.abort_multipart(key, upload_id)
            now = datetime.now(UTC)
            if attachment.expires_at <= now:
                raise HTTPException(410, "Attachment upload has expired")
            attachment.state = "uploaded"
            attachment.upload_id = None
            attachment.actual_bytes = attachment.ciphertext_bytes
            attachment.completed_at = now
            return status(db, attachment)

        # A digest mismatch is terminal for this reservation. Make cleanup durable
        # before reporting the failure to prevent repeated full-object verification.
        schedule_cleanup(attachment, "cancelled", datetime.now(UTC))
    raise HTTPException(422, "Stored ciphertext failed integrity verification")


def verify_ciphertext(store: MediaStorage, attachment: MediaAttachment) -> bool:
    digest = sha256()
    count = 0
    with closing(store.open_download(attachment.storage_key)) as stream:
        if stream.size != attachment.ciphertext_bytes or stream.content_range is not None:
            return False
        while block := stream.read():
            if remaining(attachment) <= 0:
                raise HTTPException(410, "Attachment upload has expired")
            count += len(block)
            if count > attachment.ciphertext_bytes:
                return False
            digest.update(block)
    return count == attachment.ciphertext_bytes and compare_digest(digest.digest(), attachment.ciphertext_digest)


def schedule_cleanup(attachment: MediaAttachment, reason: str, now: datetime) -> None:
    attachment.state = "cleanup_pending"
    attachment.cleanup_reason = reason
    attachment.cleanup_after = max(now, attachment.storage_write_until or now)


def cancel(db: Session, owner: Owner, attachment_id: UUID) -> None:
    with db.begin():
        attachment = owned(db, owner, attachment_id, lock=True)
        check_owner_access(db, owner)
        if attachment.state == "committed":
            raise HTTPException(409, "Committed attachments are immutable")
        if attachment.state in UNCOMMITTED:
            now = datetime.now(UTC)
            schedule_cleanup(attachment, "cancelled" if attachment.expires_at > now else "expired", now)


def readable(db: Session, owner: Owner, attachment_id: UUID) -> MediaAttachment:
    lock_revocation(db)
    _ = db.get(ChatGroup, owner.group_id, with_for_update={"read": True})
    check_owner_access(db, owner)
    attachment = db.scalar(select(MediaAttachment).join(
        AttachmentRecipient, AttachmentRecipient.attachment_id == MediaAttachment.attachment_id,
    ).where(
        MediaAttachment.attachment_id == attachment_id, MediaAttachment.group_id == owner.group_id,
        MediaAttachment.state == "committed", AttachmentRecipient.account_id == owner.account_id,
    ))
    if attachment is None:
        raise HTTPException(404, "Attachment not found")
    return attachment


def cleanup_batch(db: Session, store: MediaStorage, batch_size: int) -> tuple[int, int]:
    deleted = failed = 0
    media = MediaAttachment
    for _ in range(batch_size):
        with db.begin():
            now = datetime.now(UTC)
            attachment = db.scalar(select(media).where(or_(
                (media.state == "cleanup_pending") & (media.cleanup_after <= now),
                media.state.in_(UNCOMMITTED) & (media.expires_at <= now) & or_(
                    media.storage_write_until.is_(None), media.storage_write_until <= now,
                ),
            )).order_by(func.coalesce(media.cleanup_after, media.expires_at), media.attachment_id)
                .limit(1).with_for_update(skip_locked=True))
            if attachment is None:
                break
            if attachment.state != "cleanup_pending":
                schedule_cleanup(attachment, "expired", now)
            attachment_id = attachment.attachment_id
        # Commit the cleanup claim before touching Garage. Even a lost database
        # connection during deletion cannot make this row eligible for publication.
        with db.begin():
            attachment = db.scalar(select(media).where(
                media.attachment_id == attachment_id, media.state == "cleanup_pending",
                media.cleanup_after <= datetime.now(UTC),
            ).with_for_update(skip_locked=True))
            if attachment is None:
                continue
            key = attachment.storage_key
            try:
                if attachment.upload_id is not None:
                    store.abort_multipart(key, attachment.upload_id)
                for upload_id in store.multipart_ids(key):
                    store.abort_multipart(key, upload_id)
                try:
                    metadata = store.metadata(key)
                except MediaStorageObjectMissing:
                    pass
                else:
                    if metadata.metadata.get("attachment-id") != str(attachment.attachment_id):
                        raise MediaStorageError("Cleanup found unexpected ownership metadata")
                    store.delete(key)
            except MediaStorageError:
                attachment.cleanup_after = datetime.now(UTC) + CLEANUP_RETRY
                failed += 1
            else:
                attachment.state = "deleted"
                attachment.upload_id = None
                attachment.storage_write_until = None
                attachment.cleanup_after = None
                _ = db.execute(delete(AttachmentPart).where(AttachmentPart.attachment_id == attachment.attachment_id))
                deleted += 1
    return deleted, failed
