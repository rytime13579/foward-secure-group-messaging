from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field


class VoiceError(BaseModel):
    detail: str


class VoicePeer(BaseModel):
    account_id: UUID
    username: str
    device_id: str
    generation: UUID
    joined_at: datetime
    connected: bool


class CallView(BaseModel):
    call_id: UUID
    group_id: str
    slot: int
    created_at: datetime
    status: Literal["active"] = "active"
    participant_count: int
    participant_limit: int
    dismissed: bool
    participation: VoicePeer | None


class ActiveCalls(BaseModel):
    calls: list[CallView]
    call_limit: int


class CallNotice(BaseModel):
    type: Literal["voice.call.started", "voice.call.ended"]
    call_id: UUID
    group_id: str


class PeerNotice(BaseModel):
    type: Literal["voice.participant.joined",
                  "voice.participant.reconnected", "voice.participant.ready"]
    call_id: UUID
    group_id: str
    participant: VoicePeer


class DepartureNotice(BaseModel):
    type: Literal["voice.participant.left", "voice.participant.removed"]
    call_id: UUID
    group_id: str
    device_id: str
    generation: UUID


class IceServer(BaseModel):
    urls: list[str]
    username: str | None = Field(default=None, repr=False)
    credential: str | None = Field(default=None, repr=False)


class TurnCredentials(BaseModel):
    ice_servers: list[IceServer]
    ice_transport_policy: Literal["all", "relay"]
    expires_at: datetime
    renew_at: datetime
