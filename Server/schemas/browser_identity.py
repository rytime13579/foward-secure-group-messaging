from datetime import datetime
from typing import Annotated, ClassVar, Literal, Self
from uuid import UUID

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, SecretStr, StringConstraints, field_validator, model_validator

from .history_pairing import PairingEnvelope, PublicKey
from .public_key_package import Binary
from .registration_challenge_request import PublicSigningKey, decode_canonical_base64


def normalize_username(value: str) -> str:
    return value.strip().lower()


class Credentials(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid")
    username: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_-]{2,31}$")]
    password: Annotated[SecretStr, Field(min_length=8, max_length=128)]

    @field_validator("username", mode="before")
    @classmethod
    def normalize_credentials_username(cls, value: object) -> object:
        return normalize_username(value) if isinstance(value, str) else value

    @field_validator("password")
    @classmethod
    def validate_password_encoding(cls, password: SecretStr) -> SecretStr:
        try:
            _ = password.get_secret_value().encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("Password must be valid UTF-8") from None
        return password


DeviceSignature = Annotated[Binary, BeforeValidator(decode_canonical_base64), Field(min_length=64, max_length=64)]


class GroupApprovalProof(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid")
    proof_b64: DeviceSignature


class DeviceProof(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid")
    signing_public_key_b64: PublicSigningKey
    proof_b64: DeviceSignature


class DeviceEnrollmentProof(DeviceProof):
    history_recipient_key: PublicKey | None = None


class LoginDecision(GroupApprovalProof):
    decision: Literal["approve", "deny"]
    code: Annotated[str, Field(pattern=r"^[0-9]{6}$")] | None = None
    history: PairingEnvelope | Literal["no_backup"] | None = None

    @model_validator(mode="after")
    def validate_code(self) -> Self:
        if (self.decision == "approve") != (self.code is not None):
            raise ValueError("A code is required for approval only")
        if self.decision == "deny" and self.history is not None:
            raise ValueError("History can only be authorized on approval")
        return self


class LoginRequestView(BaseModel):
    request_id: UUID
    browser_name: str | None
    os_name: str | None
    created_at: datetime
    history_recipient_key: PublicKey | None = None


class ApprovedLoginHistory(BaseModel):
    request_id: UUID
    recipient_key: PublicKey
    envelope: PairingEnvelope | None


class PendingLoginView(BaseModel):
    request_id: UUID
    state: Literal["pending", "approved", "denied", "expired", "unavailable"]
    root_label: str
    code: str | None = None


class BrowserSessionView(BaseModel):
    account_id: UUID
    username: str
    device_id: str | None
    device_challenge: str
    pending_login: PendingLoginView | None = None


class BrowserDeviceView(BaseModel):
    device_id: str
    revoked: bool
    group_approved: bool
    is_root: bool = False
    browser_name: str | None
    os_name: str | None
    label: str | None


class DeviceLabelUpdate(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid")
    label: Annotated[str, StringConstraints(strip_whitespace=True, max_length=64)] | None

    @field_validator("label")
    @classmethod
    def validate_label_encoding(cls, label: str | None) -> str | None:
        if label is not None:
            try:
                if b"\x00" in label.encode("utf-8"):
                    raise ValueError("Device label contains a null character")
            except UnicodeEncodeError:
                raise ValueError("Device label must be valid UTF-8") from None
        return label


class BrowserAccountView(BaseModel):
    account_id: UUID
    username: str
