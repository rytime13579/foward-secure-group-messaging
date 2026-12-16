from uuid import UUID

from pydantic import BaseModel

from .public_key_package import Binary


class GroupRosterMember(BaseModel):
    device_id: str
    username: str | None
    online: bool
    account_id: UUID | None = None
    signing_public_key_b64: Binary | None = None


class GroupRosterAccount(BaseModel):
    account_id: UUID
    username: str
    online: bool


class GroupSenderIdentity(BaseModel):
    device_id: str
    username: str


class GroupRoster(BaseModel):
    epoch: int
    members: list[GroupRosterMember]
    accounts: list[GroupRosterAccount] | None = None
