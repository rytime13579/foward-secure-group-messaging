from collections import defaultdict
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..core.config import get_attachment_settings
from ..models import (
    AttachmentRecipient, BrowserDevice, ChatGroup, EpochMember, GroupAccountMember, GroupEpoch,
    MediaAttachment, Message, MessageAttachment,
)
from ..schemas.archive_batch import ArchiveBatch
from ..schemas.archive_receipt import ArchiveReceipt
from ..schemas.archived_message_response import ArchivedMessageResponse
from ..schemas.encrypted_message_upload import EncryptedMessageUpload
from ..schemas.transcript_entry import TranscriptEntry
from .delivery_retention import lock_revocation, packet_digest, revoked_members
from .live_updates import notify_group
from .group_access import device_allowed
from .groups import Conflict, Forbidden, RemovalRequired, archived_count, authorized_device, current_epoch
from ..schemas.archive_status import ArchiveStatus
from SecurityPY import EPOCH_MESSAGE_LIMIT


class ArchiveNotFound(Exception):
    pass


class ArchiveClosed(Exception):
    pass


class ArchiveFull(Exception):
    pass


class ArchivePruned(Exception):
    pass


class AttachmentUnavailable(Exception):
    pass


def commit_attachments(db: Session, message: Message, caller: str, attachment_ids: list[UUID]) -> None:
    limits = get_attachment_settings()
    group_id = message.group_id
    device = db.get(BrowserDevice, caller)
    if (device is None or not device.group_approved or device.revoked_at is not None
        or db.get(GroupAccountMember, (group_id, device.account_id)) is None):
        raise AttachmentUnavailable("An approved group device is required to publish attachments")
    if len(attachment_ids) > limits.max_per_message:
        raise AttachmentUnavailable("The message exceeds its attachment count limit")

    # The group lock and sorted attachment row locks serialize publication against
    # roster changes, another publication, and expiry/cancellation cleanup.
    rows = {row.attachment_id: row for row in db.scalars(select(MediaAttachment).where(
        MediaAttachment.group_id == group_id, MediaAttachment.device_id == caller,
        MediaAttachment.attachment_id.in_(attachment_ids),
    ).order_by(MediaAttachment.attachment_id).with_for_update())}
    now = datetime.now(UTC)
    if len(rows) != len(attachment_ids) or any(
        row.state != "uploaded" or row.expires_at.replace(tzinfo=row.expires_at.tzinfo or UTC) <= now
        or row.plaintext_bytes > limits.max_plaintext_bytes
        or row.actual_bytes != row.ciphertext_bytes or row.completed_at is None for row in rows.values()
    ):
        raise AttachmentUnavailable("One or more attachments are unavailable for publication")
    if sum(row.plaintext_bytes for row in rows.values()) > limits.max_message_plaintext_bytes:
        raise AttachmentUnavailable("The message exceeds its combined attachment size limit")

    recipients = list(db.scalars(select(BrowserDevice.account_id)
        .join(EpochMember, EpochMember.user_id == BrowserDevice.device_id)
        .join(GroupAccountMember, (GroupAccountMember.account_id == BrowserDevice.account_id)
              & (GroupAccountMember.group_id == EpochMember.group_id))
        .where(EpochMember.group_id == group_id, EpochMember.epoch == message.epoch,
               BrowserDevice.group_approved, BrowserDevice.revoked_at.is_(None)).distinct()))
    for position, attachment_id in enumerate(attachment_ids):
        rows[attachment_id].state = "committed"
        db.add(MessageAttachment(group_id=group_id, message_id=message.message_id,
                                 position=position, attachment_id=attachment_id))
        db.add_all(AttachmentRecipient(attachment_id=attachment_id, account_id=recipient) for recipient in recipients)


def ordered_links(db: Session, group_id: str, message_ids: list[UUID]) -> dict[UUID, list[UUID]]:
    links: dict[UUID, list[UUID]] = defaultdict(list)
    for message_id, attachment_id in db.execute(select(MessageAttachment.message_id, MessageAttachment.attachment_id)
        .where(MessageAttachment.group_id == group_id, MessageAttachment.message_id.in_(message_ids))
        .order_by(MessageAttachment.message_id, MessageAttachment.position)).tuples():
        links[message_id].append(attachment_id)
    return links


def archive_response(message: Message, links: dict[UUID, list[UUID]]) -> ArchivedMessageResponse:
    result = ArchivedMessageResponse.model_validate(message, from_attributes=True)
    if attachment_ids := links.get(message.message_id):
        result.attachment_ids = attachment_ids
    return result


def status(db: Session, group_id: str, caller: str, epoch: int | None) -> ArchiveStatus:
    with db.begin():
        lock_revocation(db)
        group = db.get(ChatGroup, group_id, with_for_update={"read": True})
        if group is None:
            raise ArchiveNotFound("Unknown group")
        active = current_epoch(db, group_id)
        selected = active if epoch is None else epoch
        if not authorized_device(db, group, caller) or any(
            db.get(EpochMember, (group_id, item, caller)) is None for item in {active, selected}
        ):
            raise Forbidden("Current and requested epoch membership is required")
        return ArchiveStatus(
            group_id=group_id, active_epoch=active, epoch=selected,
            accepted=archived_count(db, group_id, selected), limit=EPOCH_MESSAGE_LIMIT,
        )


def upload(
    db: Session, 
    group_id: str, 
    message_id: UUID, 
    caller: str,
    packet: EncryptedMessageUpload
) -> ArchiveReceipt:
    with db.begin():
        lock_revocation(db)
        group = db.get(ChatGroup, group_id, with_for_update=True)
        if group is None:
            raise ArchiveNotFound("Unknown group")
        if db.get(GroupEpoch, (group_id, packet.epoch)) is None:
            raise ArchiveNotFound("Unknown epoch")
        if not authorized_device(db, group, caller) or db.get(EpochMember, (group_id, packet.epoch, caller)) is None:
            raise Forbidden("Membership in the packet's epoch is required")

        message = db.get(Message, (group_id, message_id))
        if message is None:
            if packet.epoch != current_epoch(db, group_id):
                raise ArchiveClosed
            if revoked_members(db, group_id, packet.epoch):
                raise RemovalRequired("Remove revoked devices before uploading more messages")
            if archived_count(db, group_id, packet.epoch) >= EPOCH_MESSAGE_LIMIT:
                raise ArchiveFull
            message = Message(group_id=group_id, message_id=message_id,
                                        transcript_index=group.next_transcript_index,
                                        epoch=packet.epoch, ciphertext=packet.ciphertext,
                                        encrypted_sender_data=packet.encrypted_sender_data)
            db.add(message)
            if packet.attachment_ids:
                db.flush([message])
                commit_attachments(db, message, caller, packet.attachment_ids)
            group.next_transcript_index += 1
            notify_group(db, group_id, packet.epoch)
        elif (message.epoch != packet.epoch or not matches_packet(message, packet)
              or ordered_links(db, group_id, [message_id]).get(message_id, []) != packet.attachment_ids):
            raise Conflict("Message ID already holds a different packet or attachment list")

        return ArchiveReceipt.model_validate(message, from_attributes=True)


def matches_packet(message: Message, packet: EncryptedMessageUpload) -> bool:
    if message.payload_digest is not None:
        return message.payload_digest == packet_digest(packet.encrypted_sender_data, packet.ciphertext)
    return message.ciphertext == packet.ciphertext and message.encrypted_sender_data == packet.encrypted_sender_data


def batch(db: Session, group_id: str, caller: str, epoch: int) -> ArchiveBatch:
    with db.begin():
        lock_revocation(db)
        group = db.get(ChatGroup, group_id, with_for_update={"read": True})
        if group is None:
            raise ArchiveNotFound("Unknown group")
        if not device_allowed(db, caller) or db.get(EpochMember, (group_id, epoch, caller)) is None:
            raise Forbidden("Membership in the requested epoch is required")
        if db.get_one(GroupEpoch, (group_id, epoch)).delivery_pruned:
            raise ArchivePruned("The acknowledged delivery batch was pruned")
        active = current_epoch(db, group_id)
        rows = list(db.scalars(select(Message).where(
            Message.group_id == group_id, Message.epoch == epoch,
        ).order_by(Message.transcript_index)))
        links = ordered_links(db, group_id, [row.message_id for row in rows]) if rows else {}
        messages = [archive_response(row, links) for row in rows]
        return ArchiveBatch(
            active_epoch=active, accepted=len(messages), limit=EPOCH_MESSAGE_LIMIT, messages=messages,
            revoked_device_ids=revoked_members(db, group_id, epoch) if epoch == active else [],
        )


def readable_messages(db: Session, group_id: str, caller: str):
    # A shared lock keeps the current roster stable until the read completes.
    lock_revocation(db)
    group = db.get(ChatGroup, group_id, with_for_update={"read": True})
    if group is None:
        raise ArchiveNotFound("Unknown group")
    if not authorized_device(db, group, caller) or db.get(EpochMember, (group_id, current_epoch(db, group_id), caller)) is None:
        raise Forbidden("Current group membership is required")

    epochs = select(EpochMember.epoch).where(
        EpochMember.group_id == group_id, EpochMember.user_id == caller
    )
    return select(Message).where(Message.group_id == group_id, Message.epoch.in_(epochs), Message.payload_digest.is_(None))


def transcript(db: Session, group_id: str, caller: str) -> list[TranscriptEntry]:
    with db.begin():
        query = readable_messages(db, group_id, caller).with_only_columns(
            Message.transcript_index, Message.message_id, Message.epoch
        ).order_by(Message.transcript_index)
        return [TranscriptEntry.model_validate(row) for row in db.execute(query).mappings()]


def retrieve(db: Session, group_id: str, index: int, caller: str) -> ArchivedMessageResponse:
    with db.begin():
        query = readable_messages(db, group_id, caller).where(Message.transcript_index == index)
        message = db.scalars(query).one_or_none()
        if message is None:
            raise ArchiveNotFound("Unknown transcript entry")
        return archive_response(message, ordered_links(db, group_id, [message.message_id]))
