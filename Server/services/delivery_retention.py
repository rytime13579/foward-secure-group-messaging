"""Browser delivery eligibility and pruning under the existing per-group lock."""

from hashlib import sha256
from uuid import UUID

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from ..models import BrowserDevice, ChatGroup, DeviceJoinRequest, EpochMember, GroupEpoch, MembershipDelivery, Message


def lock_revocation(db: Session, *, exclusive: bool = False) -> None:
    """Serialize revocation with epoch publication and upload, including new groups."""
    if db.get_bind().dialect.name == "postgresql":
        lock = func.pg_advisory_xact_lock if exclusive else func.pg_advisory_xact_lock_shared
        _ = db.execute(select(lock(85633, 4)))


def revoked_members(db: Session, group_id: str, epoch: int) -> list[str]:
    return list(db.scalars(
        select(BrowserDevice.device_id).join(EpochMember, EpochMember.user_id == BrowserDevice.device_id)
        .where(EpochMember.group_id == group_id, EpochMember.epoch == epoch, BrowserDevice.revoked_at.is_not(None))
        .order_by(BrowserDevice.device_id),
    ))


def device_is_revoked(db: Session, user_id: str) -> bool:
    device = db.get(BrowserDevice, user_id)
    return device is not None and device.revoked_at is not None


def packet_digest(sender_data: bytes, ciphertext: bytes) -> bytes:
    return sha256(len(sender_data).to_bytes(8, "big") + sender_data + ciphertext).digest()


def compact_delivery(delivery: MembershipDelivery) -> None:
    if delivery.payload_digest is None and delivery.payload:
        delivery.payload_digest = sha256(delivery.payload).digest()
        delivery.payload = b""


def prune(db: Session, group: ChatGroup, closing_epoch: int) -> None:
    """Drop a closed batch's encrypted payloads once its original roster has advanced."""
    equal_member = group.policy == "equal-member"
    if closing_epoch < 1 or (not equal_member and db.get(BrowserDevice, group.founder_user_id) is None):
        return
    prior = db.get_one(GroupEpoch, (group.group_id, closing_epoch - 1))
    if prior.delivery_pruned:
        return

    deliveries = list(db.scalars(select(MembershipDelivery).where(
        MembershipDelivery.group_id == group.group_id, MembershipDelivery.epoch == closing_epoch,
    )))
    # Older publications can lack a founder delivery. They keep their legacy retention.
    if not equal_member and all(delivery.recipient_user_id != group.founder_user_id for delivery in deliveries):
        return

    missing = db.scalar(
        select(EpochMember.user_id)
        .outerjoin(BrowserDevice, BrowserDevice.device_id == EpochMember.user_id)
        .outerjoin(MembershipDelivery, and_(
            MembershipDelivery.group_id == EpochMember.group_id,
            MembershipDelivery.epoch == closing_epoch,
            MembershipDelivery.recipient_user_id == EpochMember.user_id,
        ))
        .where(
            EpochMember.group_id == group.group_id, EpochMember.epoch == prior.epoch,
            BrowserDevice.revoked_at.is_(None),
            or_(MembershipDelivery.acknowledged.is_(None), MembershipDelivery.acknowledged.is_(False)),
        )
        .limit(1),
    )
    if missing is not None:
        return

    for message in db.scalars(select(Message).where(Message.group_id == group.group_id, Message.epoch == prior.epoch)):
        message.payload_digest = packet_digest(message.encrypted_sender_data, message.ciphertext)
        message.encrypted_sender_data = b""
        message.ciphertext = b""
    for delivery in deliveries:
        if delivery.kind in {"commit", "rotation", "removed"}:
            compact_delivery(delivery)
    prior.delivery_pruned = True


def release_revoked_device(db: Session, device_id: str) -> None:
    """Reevaluate batches for which this device can no longer acknowledge."""
    db.flush()
    group_ids = list(db.scalars(
        select(MembershipDelivery.group_id).where(
            MembershipDelivery.recipient_user_id == device_id,
        ).distinct().order_by(MembershipDelivery.group_id),
    ))
    for group_id in group_ids:
        group = db.get_one(ChatGroup, group_id, with_for_update=True)
        for delivery in db.scalars(select(MembershipDelivery).where(
            MembershipDelivery.group_id == group_id, MembershipDelivery.recipient_user_id == device_id,
        )):
            if delivery.kind == "welcome" and (
                group.policy == "equal-member" or db.get(BrowserDevice, group.founder_user_id) is not None
            ):
                compact_delivery(delivery)
            prune(db, group, delivery.epoch)


def release_unacknowledged_joins(db: Session, group: ChatGroup, account_id: UUID) -> None:
    """Retire welcomes and dependent deliveries for devices still joining a removed account."""
    welcomes = list(db.scalars(select(MembershipDelivery).join(DeviceJoinRequest).where(
        MembershipDelivery.group_id == group.group_id, ~MembershipDelivery.acknowledged,
        DeviceJoinRequest.account_id == account_id,
    )))
    affected_epochs: set[int] = set()
    for welcome in welcomes:
        for delivery in db.scalars(select(MembershipDelivery).where(
            MembershipDelivery.group_id == group.group_id,
            MembershipDelivery.recipient_user_id == welcome.recipient_user_id,
            MembershipDelivery.epoch >= welcome.epoch, ~MembershipDelivery.acknowledged,
        )):
            compact_delivery(delivery)
            delivery.acknowledged = True
            affected_epochs.add(delivery.epoch)
    for epoch in sorted(affected_epochs):
        prune(db, group, epoch)
