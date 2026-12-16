import os
import re
from collections.abc import Mapping
from functools import lru_cache
from ipaddress import IPv6Address
from typing import ClassVar, Self
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict, SettingsError
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError


class Settings(BaseSettings):
    model_config: ClassVar[SettingsConfigDict] = SettingsConfigDict(
        env_prefix="SERVER_",
        frozen=True,
        hide_input_in_errors=True,
    )

    database_url: SecretStr
    public_signup_enabled: bool = False
    browser_origin: str | None = None
    browser_session_seconds: int = Field(default=7 * 24 * 60 * 60, ge=1, le=30 * 24 * 60 * 60)

    @field_validator("database_url")
    @classmethod
    def validate_database_url(cls, value: SecretStr) -> SecretStr:
        try:
            url = make_url(value.get_secret_value())
        except (ArgumentError, ValueError):
            raise ValueError("Invalid database URL") from None
        if url.drivername != "postgresql+psycopg":
            raise ValueError("Expected a postgresql+psycopg URL")
        return value

    @field_validator("browser_origin")
    @classmethod
    def validate_browser_origin(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        parsed = urlsplit(value)
        if (
            parsed.hostname is None or parsed.username is not None or parsed.password is not None
            or value != f"{parsed.scheme}://{parsed.netloc}" or parsed.port == 0
            or (parsed.scheme != "https" and not (
                parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}
            ))
        ):
            raise ValueError("Use an HTTPS browser origin or HTTP loopback origin")
        return value


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    try:
        # BaseSettings supplies required fields from the environment.
        return Settings()  # pyright: ignore[reportCallIssue]
    except (SettingsError, ValidationError):
        pass

    # Raise outside the handler so the original inputs cannot enter a traceback.
    raise ValueError("Invalid SERVER_DATABASE_URL, SERVER_PUBLIC_SIGNUP_ENABLED, or SERVER_BROWSER_ORIGIN")


MEDIA_STORAGE_VARIABLES = {
    "endpoint": "MEDIA_STORAGE_ENDPOINT",
    "region": "MEDIA_STORAGE_REGION",
    "bucket": "MEDIA_STORAGE_BUCKET",
    "access_key": "MEDIA_STORAGE_ACCESS_KEY",
    "secret_key": "MEDIA_STORAGE_SECRET_KEY",
}


class MediaStorageSettings(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(frozen=True, hide_input_in_errors=True)

    endpoint: str
    region: str
    bucket: str
    access_key: SecretStr
    secret_key: SecretStr

    @field_validator("endpoint")
    @classmethod
    def validate_endpoint(cls, value: str) -> str:
        try:
            url = urlsplit(value)
            host = url.hostname
            if host and ":" in host:
                _ = IPv6Address(host)
                authority = re.escape(f"[{host}]")
            elif not host or len(host) > 253 or any(
                not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in host.removesuffix(".").split(".")
            ):
                raise ValueError
            else:
                authority = re.escape(host)
            if (
                url.scheme not in {"http", "https"} or url.port == 0
                or not re.fullmatch(rf"{authority}(?::[0-9]+)?", url.netloc, re.IGNORECASE)
                or not value.isascii() or any(char.isspace() or ord(char) < 32 for char in value)
                or any(char in value for char in "?#\\\x7f")
            ):
                raise ValueError
        except ValueError:
            pass
        else:
            return value.rstrip("/")
        raise ValueError("Expected an HTTP or HTTPS S3 endpoint without user information, query, or fragment")

    @field_validator("region")
    @classmethod
    def validate_region(cls, value: str) -> str:
        if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", value):
            raise ValueError("Expected a lowercase S3 signing region")
        return value

    @field_validator("bucket")
    @classmethod
    def validate_bucket(cls, value: str) -> str:
        if (
            not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", value)
            or ".." in value or re.fullmatch(r"(?:[0-9]+\.){3}[0-9]+", value)
        ):
            raise ValueError("Expected an S3 bucket name")
        return value

    @field_validator("access_key")
    @classmethod
    def validate_access_key(cls, value: SecretStr) -> SecretStr:
        if not re.fullmatch(r"[A-Za-z0-9_-]+", value.get_secret_value()):
            raise ValueError("Expected an S3 access key ID")
        return value

    @field_validator("secret_key")
    @classmethod
    def validate_credentials(cls, value: SecretStr) -> SecretStr:
        if not re.fullmatch(r"[!-~]+", value.get_secret_value()):
            raise ValueError("Expected a nonempty credential without whitespace")
        return value


def get_media_storage_settings(environ: Mapping[str, str] | None = None) -> MediaStorageSettings | None:
    source = os.environ if environ is None else environ
    if not any(source.get(name) for name in MEDIA_STORAGE_VARIABLES.values()):
        return None

    try:
        return MediaStorageSettings.model_validate({
            field: SecretStr(source[name]) if field in {"access_key", "secret_key"} else source[name]
            for field, name in MEDIA_STORAGE_VARIABLES.items() if name in source
        })
    except ValidationError as error:
        fields = ", ".join(
            MEDIA_STORAGE_VARIABLES[str(issue["loc"][0])]
            for issue in error.errors(include_url=False, include_context=False, include_input=False)
        )

    raise ValueError(f"Missing or invalid media storage configuration for {fields}")


MIB = 1024 * 1024
S3_MAX_PARTS = 10_000
MAX_ATTACHMENT_CHUNK = 32 * MIB


class AttachmentSettings(BaseSettings):
    model_config: ClassVar[SettingsConfigDict] = SettingsConfigDict(
        env_prefix="MEDIA_ATTACHMENT_", frozen=True, hide_input_in_errors=True,
    )

    max_plaintext_bytes: int = Field(default=5_000_000_000, ge=1, le=5_000_000_000)
    max_message_plaintext_bytes: int = Field(default=5_000_000_000, ge=1, le=2**63 - 1)
    max_per_message: int = Field(default=5, ge=1, le=100)
    lifetime_seconds: int = Field(default=86400, ge=1, le=30 * 86400)
    device_uploads: int = Field(default=2, ge=1, le=100)
    chunk_bytes: int = Field(default=8 * MIB, ge=5 * MIB, le=MAX_ATTACHMENT_CHUNK)
    account_storage_bytes: int = Field(default=50_000_000_000, ge=1, le=2**63 - 1)
    account_pending_bytes: int = Field(default=12_000_000_000, ge=1, le=2**63 - 1)
    account_pending_count: int = Field(default=20, ge=1, le=1000)
    account_requests_per_minute: int = Field(default=240, ge=1, le=100_000)
    transfers_per_process: int = Field(default=8, ge=1, le=32)
    body_timeout_seconds: int = Field(default=120, ge=1, le=3600)
    max_range_bytes: int = Field(default=32 * MIB, ge=1, le=MAX_ATTACHMENT_CHUNK + 52)

    @model_validator(mode="after")
    def validate_quotas(self) -> Self:
        if self.account_pending_bytes > self.account_storage_bytes:
            raise ValueError("Pending bytes must fit within account storage bytes")
        return self


@lru_cache(maxsize=1)
def get_attachment_settings() -> AttachmentSettings:
    return AttachmentSettings()


class VoiceSettings(BaseSettings):
    model_config: ClassVar[SettingsConfigDict] = SettingsConfigDict(
        env_prefix="VOICE_", frozen=True, hide_input_in_errors=True,
    )

    max_participants: int = Field(default=20, ge=2, le=64)
    max_calls_per_group: int = Field(default=1, ge=1, le=8)
    max_devices_per_account: int = Field(default=1, ge=1, le=8)
    reconnect_seconds: int = Field(default=45, ge=5, le=300)
    cleanup_seconds: int = Field(default=10, ge=1, le=60)
    history_seconds: int = Field(default=300, ge=60, le=86400)
    actions_per_minute: int = Field(default=120, ge=1, le=1200)
    starts_per_minute: int = Field(default=6, ge=1, le=60)
    credentials_per_minute: int = Field(default=6, ge=1, le=60)
    signals_per_minute: int = Field(default=1200, ge=1, le=6000)
    signal_bytes_per_minute: int = Field(default=4 * MIB, ge=65536, le=32 * MIB)
    frame_bytes: int = Field(default=49152, ge=4096, le=65536)
    sdp_bytes: int = Field(default=32768, ge=1024, le=49152)
    candidate_bytes: int = Field(default=2048, ge=256, le=2048)
    queue_size: int = Field(default=64, ge=1, le=256)
    sockets_per_worker: int = Field(default=512, ge=1, le=4096)
    sockets_per_device: int = Field(default=4, ge=1, le=16)


@lru_cache(maxsize=1)
def get_voice_settings() -> VoiceSettings:
    return VoiceSettings()
