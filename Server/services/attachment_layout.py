"""Byte accounting for the version 1 opaque attachment format."""

from dataclasses import dataclass

from Server.core.config import S3_MAX_PARTS

FORMAT_VERSION = 1
FILE_HEADER_BYTES = 32
CHUNK_OVERHEAD_BYTES = 20  # 4 bytes of framing and a 16-byte authentication tag.
MAX_PART_OVERHEAD = FILE_HEADER_BYTES + CHUNK_OVERHEAD_BYTES


@dataclass(frozen=True)
class AttachmentLayout:
    plaintext_bytes: int
    chunk_bytes: int

    @property
    def part_count(self) -> int:
        return (self.plaintext_bytes + self.chunk_bytes - 1) // self.chunk_bytes

    @property
    def ciphertext_bytes(self) -> int:
        return self.plaintext_bytes + FILE_HEADER_BYTES + self.part_count * CHUNK_OVERHEAD_BYTES

    def part_bytes(self, number: int) -> int:
        if not 1 <= number <= min(self.part_count, S3_MAX_PARTS):
            raise ValueError("Part number outside the attachment layout")
        remaining = self.plaintext_bytes - (number - 1) * self.chunk_bytes
        return min(self.chunk_bytes, remaining) + CHUNK_OVERHEAD_BYTES + (FILE_HEADER_BYTES if number == 1 else 0)
