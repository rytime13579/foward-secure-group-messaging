from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, Field, field_validator

from .public_key_package import Binary

NonemptyBinary = Annotated[Binary, Field(min_length=1)]


class EncryptedMessageUpload(BaseModel):
    epoch: Annotated[int, Field(strict=True, ge=0, le=2**63 - 1)]
    encrypted_sender_data: NonemptyBinary
    ciphertext: NonemptyBinary
    attachment_ids: list[UUID] = Field(default_factory=list, max_length=100)

    @field_validator("attachment_ids")
    @classmethod
    def distinct_attachments(cls, value: list[UUID]) -> list[UUID]:
        if len(set(value)) != len(value):
            raise ValueError("Attachment IDs must be distinct")
        return value
