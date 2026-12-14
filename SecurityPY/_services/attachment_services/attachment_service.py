"""Version 1 image and video attachment encryption for trusted clients."""

from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from hashlib import sha256
from hmac import compare_digest
from math import isfinite
from re import fullmatch
from secrets import token_bytes
from struct import pack
from threading import Lock
from typing import BinaryIO, Literal, Never, SupportsIndex, cast, final, override
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ATTACHMENT_FORMAT_VERSION = 1
MAX_ATTACHMENT_PLAINTEXT = 5_000_000_000
MIN_CHUNK_BYTES = 5 * 1024**2
MAX_CHUNK_BYTES = 32 * 1024**2
DEFAULT_ATTACHMENT_CHUNK_BYTES = 8 * 1024**2
_HEADER_BYTES = 32
_CHUNK_OVERHEAD = 20
_DOMAIN = b"discord2.0 attachment\x00"

AttachmentType = Literal["image", "video"]


class AttachmentError(ValueError):
    """Invalid attachment metadata, framing, integrity, or sender state."""


def _integer(value: object, low: int, high: int) -> int:
    if isinstance(value, bool):
        raise AttachmentError("Invalid attachment integer")
    if isinstance(value, int) and low <= value <= high:
        return value
    if isinstance(value, float) and isfinite(value) and value.is_integer() and low <= value <= high:
        return int(value)
    raise AttachmentError("Invalid attachment integer")


def _uuid(value: object) -> str:
    if isinstance(value, str) and fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value):
        return value
    raise AttachmentError("Invalid attachment UUID")


def _text(value: object, limit: int) -> str:
    if isinstance(value, str) and 0 < len(value) <= limit:
        try:
            if len(value.encode("utf-8")) <= limit:
                return value
        except UnicodeEncodeError:
            pass
    raise AttachmentError("Invalid attachment text")


def _hex(value: object, length: int) -> str:
    if isinstance(value, str) and len(value) == 2 * length and fullmatch(r"[0-9a-f]+", value):
        return value
    raise AttachmentError("Invalid attachment binary field")


@final
@dataclass(frozen=True)
class AttachmentLayout:
    plaintext_bytes: int
    chunk_bytes: int = DEFAULT_ATTACHMENT_CHUNK_BYTES

    def __post_init__(self) -> None:
        object.__setattr__(self, "plaintext_bytes", _integer(self.plaintext_bytes, 1, MAX_ATTACHMENT_PLAINTEXT))
        object.__setattr__(self, "chunk_bytes", _integer(self.chunk_bytes, MIN_CHUNK_BYTES, MAX_CHUNK_BYTES))

    @property
    def chunk_count(self) -> int:
        return (self.plaintext_bytes + self.chunk_bytes - 1) // self.chunk_bytes

    @property
    def ciphertext_bytes(self) -> int:
        return self.plaintext_bytes + _HEADER_BYTES + _CHUNK_OVERHEAD * self.chunk_count

    def plaintext_part_bytes(self, index: int) -> int:
        index = _integer(index, 0, self.chunk_count - 1)
        return min(self.chunk_bytes, self.plaintext_bytes - index * self.chunk_bytes)

    def part_range(self, index: int) -> tuple[int, int]:
        """Return the half-open ciphertext interval for a zero-based part index."""
        length = self.plaintext_part_bytes(index)
        index = _integer(index, 0, self.chunk_count - 1)
        start = index * (self.chunk_bytes + _CHUNK_OVERHEAD) + (_HEADER_BYTES if index else 0)
        end = start + length + _CHUNK_OVERHEAD + (_HEADER_BYTES if index == 0 else 0)
        return start, end


@final
@dataclass(frozen=True)
class AttachmentIdentity:
    group_id: str
    attachment_id: str

    def __post_init__(self) -> None:
        if "\x00" in _text(self.group_id, 4096):
            raise AttachmentError("Invalid attachment group")
        _ = _uuid(self.attachment_id)


@final
@dataclass(frozen=True)
class AttachmentMetadata:
    identity: AttachmentIdentity
    filename: str
    mime_type: str
    attachment_type: AttachmentType
    layout: AttachmentLayout

    def __post_init__(self) -> None:
        name = _text(self.filename, 255)
        if name in {".", ".."} or any(ord(char) < 32 or char in "/\\\x7f" for char in name):
            raise AttachmentError("Invalid attachment filename")
        if self.attachment_type not in ("image", "video"):
            raise AttachmentError("Invalid attachment type")
        if not fullmatch(rf"{self.attachment_type}/[a-z0-9][a-z0-9!#$&^_.+-]*", _text(self.mime_type, 127)):
            raise AttachmentError("Invalid attachment MIME type")


@final
@dataclass(frozen=True)
class AttachmentDescriptor:
    metadata: AttachmentMetadata
    storage_id: str
    key: str = field(repr=False)
    nonce_prefix: str
    ciphertext_sha256: str

    def __post_init__(self) -> None:
        _ = _uuid(self.storage_id)
        _ = _hex(self.key, 32)
        _ = _hex(self.nonce_prefix, 8)
        _ = _hex(self.ciphertext_sha256, 32)

    def to_wire(self) -> dict[str, str | int]:
        metadata = self.metadata
        layout = metadata.layout
        return {
            "format_version": ATTACHMENT_FORMAT_VERSION, "group_id": metadata.identity.group_id,
            "attachment_id": metadata.identity.attachment_id, "storage_id": self.storage_id, "filename": metadata.filename,
            "mime_type": metadata.mime_type, "attachment_type": metadata.attachment_type,
            "plaintext_bytes": layout.plaintext_bytes, "ciphertext_bytes": layout.ciphertext_bytes,
            "chunk_bytes": layout.chunk_bytes, "chunk_count": layout.chunk_count, "key": self.key,
            "nonce_prefix": self.nonce_prefix, "ciphertext_sha256": self.ciphertext_sha256,
        }


_DESCRIPTOR_FIELDS = frozenset({
    "format_version", "group_id", "attachment_id", "storage_id", "filename", "mime_type", "attachment_type",
    "plaintext_bytes", "ciphertext_bytes", "chunk_bytes", "chunk_count", "key", "nonce_prefix", "ciphertext_sha256",
})


def parse_attachment_descriptor(value: object) -> AttachmentDescriptor:
    """Validate a decoded descriptor before using it. Error messages omit field values."""
    if not isinstance(value, Mapping):
        raise AttachmentError("Expected an attachment descriptor")
    fields = cast(Mapping[object, object], value)
    if len(fields) != len(_DESCRIPTOR_FIELDS) or any(name not in fields for name in _DESCRIPTOR_FIELDS):
        raise AttachmentError("Invalid attachment descriptor fields")
    _ = _integer(fields["format_version"], ATTACHMENT_FORMAT_VERSION, ATTACHMENT_FORMAT_VERSION)
    layout = AttachmentLayout(
        _integer(fields["plaintext_bytes"], 1, MAX_ATTACHMENT_PLAINTEXT),
        _integer(fields["chunk_bytes"], MIN_CHUNK_BYTES, MAX_CHUNK_BYTES),
    )
    _ = _integer(fields["chunk_count"], layout.chunk_count, layout.chunk_count)
    _ = _integer(fields["ciphertext_bytes"], layout.ciphertext_bytes, layout.ciphertext_bytes)
    kind = fields["attachment_type"]
    if not isinstance(kind, str) or (kind != "image" and kind != "video"):
        raise AttachmentError("Invalid attachment type")
    metadata = AttachmentMetadata(
        AttachmentIdentity(_text(fields["group_id"], 4096), _uuid(fields["attachment_id"])),
        _text(fields["filename"], 255), _text(fields["mime_type"], 127), kind, layout,
    )
    return AttachmentDescriptor(
        metadata, _uuid(fields["storage_id"]), _hex(fields["key"], 32), _hex(fields["nonce_prefix"], 8),
        _hex(fields["ciphertext_sha256"], 32),
    )


def _header(identity: AttachmentIdentity, prefix: bytes) -> bytes:
    return pack(">4sI16s8s", b"D2AT", ATTACHMENT_FORMAT_VERSION, UUID(identity.attachment_id).bytes, prefix)


def _nonce(prefix: bytes, index: int) -> bytes:
    return prefix + pack(">I", _integer(index, 0, 2**32 - 1))


def _aad(identity: AttachmentIdentity, layout: AttachmentLayout, header: bytes, index: int, frame: bytes) -> bytes:
    group = identity.group_id.encode("utf-8")
    return (_DOMAIN + header + pack(">I", len(group)) + group
            + pack(">QIII", layout.plaintext_bytes, layout.chunk_bytes, layout.chunk_count, index) + frame)


@final
class AttachmentEncryptor:
    """A single-use sender with a new independent key and monotonically increasing counter."""

    def __init__(self, metadata: AttachmentMetadata) -> None:
        self._metadata = metadata
        self._key = token_bytes(32)
        self._prefix = token_bytes(8)
        self._header = _header(metadata.identity, self._prefix)
        self._cipher = AESGCM(self._key)
        self._hash = sha256()
        self._next_index = 0
        self._failed = False
        self._lock = Lock()

    @override
    def __reduce_ex__(self, protocol: SupportsIndex, /) -> Never:
        raise TypeError("Attachment encryptors cannot be copied or serialized")

    def encrypt_chunk(self, plaintext: bytes) -> bytes:
        """Encrypt the next chunk and return exactly one wire/S3 part."""
        with self._lock:
            layout = self._metadata.layout
            index = self._next_index
            if self._failed or index >= layout.chunk_count:
                raise AttachmentError("Attachment encryptor is closed")
            if len(plaintext) != layout.plaintext_part_bytes(index):
                raise AttachmentError("Incorrect plaintext chunk size")
            frame = pack(">I", len(plaintext))
            self._failed = True
            ciphertext = self._cipher.encrypt(
                _nonce(self._prefix, index), plaintext, _aad(self._metadata.identity, layout, self._header, index, frame),
            )
            part = (self._header if index == 0 else b"") + frame + ciphertext
            self._hash.update(part)
            self._next_index += 1
            self._failed = False
            return part

    def finish(self) -> str:
        """Return the SHA-256 digest only after all chunks were encrypted."""
        with self._lock:
            if self._failed or self._next_index != self._metadata.layout.chunk_count:
                raise AttachmentError("Attachment encryption is incomplete")
            return self._hash.hexdigest()

    def descriptor(self, storage_id: str) -> AttachmentDescriptor:
        """Bind the server's storage locator inside the eventual encrypted message."""
        return AttachmentDescriptor(self._metadata, storage_id, self._key.hex(), self._prefix.hex(), self.finish())


@final
class _AttachmentOpener:
    def __init__(self, descriptor: AttachmentDescriptor, expected: AttachmentIdentity) -> None:
        if descriptor.metadata.identity != expected:
            raise AttachmentError("Attachment identity or group mismatch")
        self.layout = descriptor.metadata.layout
        self._identity = expected
        self._prefix = bytes.fromhex(descriptor.nonce_prefix)
        self._header = _header(expected, self._prefix)
        self._cipher = AESGCM(bytes.fromhex(descriptor.key))

    def decrypt(self, index: int, part: bytes) -> bytes:
        start, end = self.layout.part_range(index)
        if len(part) != end - start:
            raise AttachmentError("Incorrect ciphertext part size")
        offset = _HEADER_BYTES if index == 0 else 0
        if index == 0 and part[:offset] != self._header:
            raise AttachmentError("Invalid attachment header")
        frame = part[offset:offset + 4]
        if frame != pack(">I", self.layout.plaintext_part_bytes(index)):
            raise AttachmentError("Invalid attachment frame")
        try:
            return self._cipher.decrypt(
                _nonce(self._prefix, index), part[offset + 4:], _aad(self._identity, self.layout, self._header, index, frame),
            )
        except InvalidTag:
            raise AttachmentError("Attachment chunk authentication failed") from None


def decrypt_attachment_chunk(
    descriptor: AttachmentDescriptor, expected: AttachmentIdentity, index: int, part: bytes,
) -> bytes:
    """Authenticate and decrypt one addressed part. Full-object verification uses the stream API."""
    return _AttachmentOpener(descriptor, expected).decrypt(_integer(index, 0, 2**32 - 1), part)


def _read_exact(source: BinaryIO, size: int) -> bytes:
    first = source.read(size)
    if len(first) == size:
        return first
    buffer = bytearray(first)
    while len(buffer) < size:
        more = source.read(size - len(buffer))
        if not more:
            raise AttachmentError("Truncated attachment")
        buffer.extend(more)
    return bytes(buffer)


def _write_all(destination: BinaryIO, data: bytes) -> None:
    remaining = memoryview(data)
    while remaining:
        written = destination.write(remaining)
        if not 0 < written <= len(remaining):
            raise OSError("Attachment destination failed to accept bytes")
        remaining = remaining[written:]


def _check_cancelled(cancelled: Callable[[], bool] | None) -> None:
    if cancelled is not None and cancelled():
        raise InterruptedError("Attachment processing cancelled")


def encrypt_attachment_chunks(
    source: Iterable[bytes], metadata: AttachmentMetadata, write_part: Callable[[bytes, int], None], *,
    cancelled: Callable[[], bool] | None = None,
) -> AttachmentEncryptor:
    """Encrypt one plaintext chunk per iteration and pass each wire part to the sink."""
    _check_cancelled(cancelled)
    sender = AttachmentEncryptor(metadata)
    for index, plaintext in enumerate(source):
        _check_cancelled(cancelled)
        if index >= metadata.layout.chunk_count:
            raise AttachmentError("Unexpected extra plaintext chunk")
        part = sender.encrypt_chunk(plaintext)
        _check_cancelled(cancelled)
        write_part(part, index + 1)
        _check_cancelled(cancelled)
    _check_cancelled(cancelled)
    _ = sender.finish()
    return sender


def encrypt_attachment(
    source: BinaryIO, destination: BinaryIO, metadata: AttachmentMetadata, *,
    cancelled: Callable[[], bool] | None = None,
) -> AttachmentEncryptor:
    """Stream an entire attachment using bounded reads/writes and return its finished sender."""
    def chunks() -> Iterator[bytes]:
        for index in range(metadata.layout.chunk_count):
            yield _read_exact(source, metadata.layout.plaintext_part_bytes(index))
        if source.read(1):
            raise AttachmentError("Plaintext exceeds the declared size")

    return encrypt_attachment_chunks(chunks(), metadata, lambda part, _: _write_all(destination, part),
                                     cancelled=cancelled)


def decrypt_attachment_parts(
    source: Iterable[bytes], descriptor: AttachmentDescriptor, expected: AttachmentIdentity,
    write_chunk: Callable[[bytes, int], None], *,
    cancelled: Callable[[], bool] | None = None,
) -> None:
    """Authenticate each part and call the numbered sink. Retain its output only on success."""
    _check_cancelled(cancelled)
    opener = _AttachmentOpener(descriptor, expected)
    digest = sha256()
    count = 0
    for index, part in enumerate(source):
        _check_cancelled(cancelled)
        if index >= opener.layout.chunk_count:
            raise AttachmentError("Unexpected extra attachment part")
        plaintext = opener.decrypt(index, part)
        digest.update(part)
        _check_cancelled(cancelled)
        count = index + 1
        write_chunk(plaintext, count)
        _check_cancelled(cancelled)
    _check_cancelled(cancelled)
    if count != opener.layout.chunk_count or not compare_digest(digest.hexdigest(), descriptor.ciphertext_sha256):
        raise AttachmentError("Attachment ciphertext completeness or digest check failed")


def decrypt_attachment(
    source: BinaryIO, destination: BinaryIO, descriptor: AttachmentDescriptor, expected: AttachmentIdentity, *,
    cancelled: Callable[[], bool] | None = None,
) -> None:
    """Write only authenticated chunks. Retain the destination only after this returns successfully."""
    layout = descriptor.metadata.layout

    def parts() -> Iterator[bytes]:
        for index in range(layout.chunk_count):
            start, end = layout.part_range(index)
            yield _read_exact(source, end - start)
        if source.read(1):
            raise AttachmentError("Unexpected extra attachment ciphertext")

    decrypt_attachment_parts(parts(), descriptor, expected, lambda chunk, _: _write_all(destination, chunk),
                             cancelled=cancelled)
