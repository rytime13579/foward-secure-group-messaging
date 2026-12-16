"""In-memory Garage fixture shared by attachment routes and disposable browser tests."""

from collections.abc import Sequence
from dataclasses import dataclass, field
from hashlib import sha256
from io import BytesIO
from typing import final
from uuid import uuid4

from botocore.response import StreamingBody

from Server.services.media_storage import MediaStorageConnectionError, MediaStorageObjectMissing, ObjectMetadata, ObjectStream


@final
@dataclass
class GarageDouble:
    pending: dict[str, tuple[str, str, dict[int, bytes]]] = field(default_factory=dict)
    objects: dict[str, tuple[str, bytes]] = field(default_factory=dict)
    streams: list[BytesIO] = field(default_factory=list)
    fail_create: bool = False
    fail_part: bool = False
    fail_delete: bool = False
    fail_db_commit: bool = False
    completed: int = 0

    def multipart_ids(self, key: str) -> list[str]:
        return [upload_id for upload_id, (stored, _, _) in self.pending.items() if key == stored]

    def initiate_multipart(self, key: str, attachment_id: str) -> str:
        upload_id = str(uuid4())
        self.pending[upload_id] = (key, attachment_id, {})
        if self.fail_create:
            self.fail_create = False
            raise MediaStorageConnectionError("Synthetic lost initiation response")
        return upload_id

    def upload_part(self, key: str, upload_id: str, number: int, data: bytes) -> str:
        stored, _, parts = self.pending[upload_id]
        assert stored == key
        parts[number] = data
        if self.fail_part:
            self.fail_part = False
            raise MediaStorageConnectionError("Synthetic lost part response")
        return sha256(data).hexdigest()

    def complete_multipart(self, key: str, upload_id: str, parts: Sequence[tuple[int, str]]) -> None:
        stored, marker, uploaded = self.pending.pop(upload_id)
        assert stored == key and key not in self.objects
        assert list(parts) == [(number, sha256(part).hexdigest()) for number, part in sorted(uploaded.items())]
        self.objects[key] = (marker, b"".join(uploaded[number] for number, _ in parts))
        self.completed += 1

    def abort_multipart(self, key: str, upload_id: str) -> None:
        if upload_id in self.pending:
            assert self.pending[upload_id][0] == key
            del self.pending[upload_id]

    def metadata(self, key: str) -> ObjectMetadata:
        if key not in self.objects:
            raise MediaStorageObjectMissing("Synthetic missing object")
        marker, data = self.objects[key]
        return ObjectMetadata(len(data), {"attachment-id": marker})

    def open_download(self, key: str, byte_range: tuple[int, int] | None = None) -> ObjectStream:
        if key not in self.objects:
            raise MediaStorageObjectMissing("Synthetic missing object")
        _, data = self.objects[key]
        content_range = None
        if byte_range is not None:
            start, end = byte_range
            content_range = f"bytes {start}-{end}/{len(data)}"
            data = data[start:end + 1]
        raw = BytesIO(data)
        self.streams.append(raw)
        return ObjectStream(StreamingBody(raw, len(data)), len(data), content_range)

    def delete(self, key: str) -> None:
        if self.fail_delete:
            raise MediaStorageConnectionError("Synthetic deletion failure")
        del self.objects[key]
