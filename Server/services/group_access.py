from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from ..models import BrowserDevice, ChatGroup, DeviceJoinRequest, GroupAccountMember, GroupInvitation
from . import voice_cleanup
from .delivery_retention import release_unacknowledged_joins


def is_approved(device: BrowserDevice | None) -> bool:
    return device is not None and device.group_approved and device.revoked_at is None


def device_allowed(db: Session, device_id: str) -> bool:
    """Legacy identities have no browser approval record."""
    device = db.get(BrowserDevice, device_id)
    return device is None or is_approved(device)


def account_allowed(db: Session, group_id: str, device_id: str) -> bool:
    device = db.get(BrowserDevice, device_id)
    return device is None or (
        is_approved(device) and db.get(GroupAccountMember, (group_id, device.account_id)) is not None
    )


def cancel_device_joins(db: Session, device_id: str) -> None:
    _ = db.execute(update(DeviceJoinRequest).where(
        DeviceJoinRequest.device_id == device_id, DeviceJoinRequest.status == "pending",
    ).values(status="cancelled"))


def remove_account(db: Session, group: ChatGroup, member: GroupAccountMember) -> None:
    group_id, account_id = member.group_id, member.account_id
    _ = db.execute(update(DeviceJoinRequest).where(
        DeviceJoinRequest.group_id == group_id, DeviceJoinRequest.account_id == account_id,
        DeviceJoinRequest.status == "pending",
    ).values(status="cancelled"))
    release_unacknowledged_joins(db, group, account_id)
    expire_account_invitations(db, group_id, account_id)
    db.delete(member)
    voice_cleanup.remove_account(db, group_id, account_id)


def expire_account_invitations(db: Session, group_id: str, account_id: UUID) -> None:
    devices = select(BrowserDevice.device_id).where(BrowserDevice.account_id == account_id)
    _ = db.execute(update(GroupInvitation).where(
        GroupInvitation.group_id == group_id, GroupInvitation.status.in_(("pending", "accepted", "claimed")),
        (GroupInvitation.invitee_account_id == account_id) | GroupInvitation.invitee_user_id.in_(devices),
    ).values(status="expired"))


def device_ids(db: Session, account_id: UUID, roster: set[str]) -> set[str]:
    return set(db.scalars(select(BrowserDevice.device_id).where(
        BrowserDevice.account_id == account_id, BrowserDevice.device_id.in_(roster),
    )))
