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
    creator_device_id: str | None = None
    status: Literal["active"] = "active"
    participant_count: int
    participant_limit: int
    dismissed: bool
    participation: VoicePeer | None


class VoiceLimits(BaseModel):
    """Public client budgets. Keep private relay and worker settings out of responses."""

    reconnect_seconds: int
    actions_per_minute: int
    signals_per_minute: int
    signal_bytes_per_minute: int
    frame_bytes: int
    sdp_bytes: int
    candidate_bytes: int
    queue_size: int


class ActiveCalls(BaseModel):
    calls: list[CallView]
    call_limit: int
    limits: VoiceLimits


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
