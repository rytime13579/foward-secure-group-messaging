from datetime import datetime
from typing import ClassVar
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from Server.services.attachment_layout import CHUNK_OVERHEAD_BYTES, FILE_HEADER_BYTES, FORMAT_VERSION


class AttachmentLimits(BaseModel):
    format_version: int = FORMAT_VERSION
    file_header_bytes: int = FILE_HEADER_BYTES
    chunk_overhead_bytes: int = CHUNK_OVERHEAD_BYTES
    chunk_bytes: int
    max_plaintext_bytes: int
    max_message_plaintext_bytes: int
    max_per_message: int
    max_range_bytes: int


class AttachmentReservation(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid")

    reservation_id: UUID
    plaintext_bytes: int = Field(strict=True, gt=0)
    ciphertext_bytes: int = Field(strict=True, gt=0)
    ciphertext_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    format_version: int = Field(strict=True)
    chunk_bytes: int = Field(strict=True, gt=0)


class UploadedPart(BaseModel):
    number: int
    size_bytes: int
    sha256: str


class AttachmentStatus(BaseModel):
    attachment_id: UUID
    state: str
    expires_at: datetime
    completed_at: datetime | None
    cleanup_reason: str | None
    plaintext_bytes: int
    ciphertext_bytes: int
    actual_bytes: int | None
    ciphertext_sha256: str
    format_version: int
    chunk_bytes: int
    part_count: int
    first_part_bytes: int
    last_part_bytes: int
    parts: list[UploadedPart]
