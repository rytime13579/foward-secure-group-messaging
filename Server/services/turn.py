"""Issue short-lived coturn REST credentials. No allocation or media handling."""

from datetime import UTC, datetime
from functools import lru_cache
from hmac import digest
import re
from typing import ClassVar
from uuid import UUID

from fastapi import HTTPException
from pydantic import Field, SecretStr, ValidationError, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict, SettingsError
from sqlalchemy.orm import Session

from ..models import VoiceCall
from ..schemas.public_key_package import encode_binary
from ..schemas.voice import IceServer, TurnCredentials
from .voice import Caller, own_participant


class TurnSettings(BaseSettings):
    model_config: ClassVar[SettingsConfigDict] = SettingsConfigDict(
        env_prefix="TURN_", frozen=True, hide_input_in_errors=True, env_ignore_empty=True,
    )

    shared_secret: SecretStr | None = None
    host: str = "localhost"
    port: int = Field(default=3478, ge=1, le=65535)
    tls_enabled: bool = False
    tls_port: int = Field(default=5349, ge=1, le=65535)
    credential_seconds: int = Field(default=900, ge=60, le=3600)

    @field_validator("shared_secret")
    @classmethod
    def validate_secret(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", value.get_secret_value()):
            raise ValueError("Expected a random 32-byte hex secret")
        return value

    @field_validator("host")
    @classmethod
    def validate_host(cls, value: str) -> str:
        if len(value) > 253 or not all(
            re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part) for part in value.split(".")
        ):
            raise ValueError("Expected a TURN hostname or IPv4 address")
        return value


@lru_cache(maxsize=1)
def get_turn_settings() -> TurnSettings | None:
    try:
        settings = TurnSettings()
        if settings.shared_secret is not None:
            return settings
    except (SettingsError, ValidationError):
        pass
    return None


def issue(settings: TurnSettings, account_id: UUID, at: datetime, *, relay_only: bool) -> TurnCredentials:
    if settings.shared_secret is None:
        raise HTTPException(503, "TURN unavailable")
    secret = settings.shared_secret.get_secret_value().encode("ascii")
    # The stable pseudonym lets coturn apply its per-user quota across
    # refreshes without exposing application usernames, call IDs or device IDs.
    subject = digest(secret, b"6200 turn account v1\x00" + account_id.bytes, "sha256").hex()[:32]
    expires = int(at.timestamp()) + settings.credential_seconds
    username = f"{expires}:{subject}"
    password = encode_binary(digest(secret, username.encode("ascii"), "sha1"))
    address = f"{settings.host}:{settings.port}"
    urls = [f"turn:{address}?transport=udp", f"turn:{address}?transport=tcp"]
    if settings.tls_enabled:
        urls.append(f"turns:{settings.host}:{settings.tls_port}?transport=tcp")
    servers = [] if relay_only else [IceServer(urls=[f"stun:{address}"])]
    servers.append(IceServer(urls=urls, username=username, credential=password))
    return TurnCredentials(
        ice_servers=servers, ice_transport_policy="relay" if relay_only else "all",
        expires_at=datetime.fromtimestamp(expires, UTC),
        renew_at=datetime.fromtimestamp(expires - min(300, settings.credential_seconds // 3), UTC),
    )


def credentials(db: Session, caller: Caller, call: VoiceCall, relay_only: bool) -> TurnCredentials:
    if own_participant(db, caller, call) is None:
        raise HTTPException(403, "Join the call on this device first")
    settings = get_turn_settings()
    if settings is None:
        raise HTTPException(503, "TURN unavailable")
    return issue(settings, caller.account_id, caller.at, relay_only=relay_only)
