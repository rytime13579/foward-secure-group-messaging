from collections.abc import Iterator, Mapping
from copy import copy
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
from json import loads
from pathlib import Path
from typing import cast, final, override
from unittest.mock import patch
from uuid import uuid4

import pytest

from SecurityPY import (
    AttachmentDescriptor, AttachmentEncryptor, AttachmentError, AttachmentIdentity, AttachmentLayout, AttachmentMetadata,
    decrypt_attachment, decrypt_attachment_chunk, decrypt_attachment_parts, encrypt_attachment,
    encrypt_attachment_chunks, parse_attachment_descriptor,
)
from SecurityPY._services.attachment_services.attachment_service import _nonce  # pyright: ignore[reportPrivateUsage]
from Server.services.attachment_layout import AttachmentLayout as BackendLayout

CHUNK = 5 * 1024**2
PAYLOAD = b"\x00\x80\xff\x9f\x00video"
IDENTITY = AttachmentIdentity("group/群", str(uuid4()))
STORE = str(uuid4())


def metadata(size: int) -> AttachmentMetadata:
    return AttachmentMetadata(IDENTITY, "sample.mp4", "video/mp4", "video", AttachmentLayout(size, CHUNK))


def ciphertext(data: bytes) -> tuple[bytes, AttachmentDescriptor]:
    output = BytesIO()
    sender = encrypt_attachment(BytesIO(data), output, metadata(len(data)))
    return output.getvalue(), sender.descriptor(STORE)


def test_independent_random_keys_and_nonce_uniqueness() -> None:
    first_bytes, first = ciphertext(PAYLOAD)
    second_bytes, second = ciphertext(PAYLOAD)
    assert first.key != second.key and first.nonce_prefix != second.nonce_prefix and first_bytes != second_bytes
    assert first.key not in repr(first)
    prefix = bytes.fromhex(first.nonce_prefix)
    count = AttachmentLayout(5_000_000_000, CHUNK).chunk_count
    nonces = {_nonce(prefix, index) for index in range(count)}
    assert len(nonces) == count and {len(nonce) for nonce in nonces} == {12}
    assert _nonce(prefix, 2**32 - 1) == prefix + b"\xff" * 4
    with pytest.raises(AttachmentError):
        _ = _nonce(prefix, 2**32)


def test_exact_sizes_and_backend_ranges() -> None:
    for size in (1, CHUNK, CHUNK + 1, 5_000_000_000):
        layout = AttachmentLayout(size, CHUNK)
        backend = BackendLayout(size, CHUNK)
        assert layout.ciphertext_bytes == backend.ciphertext_bytes
        assert layout.chunk_count == backend.part_count
        for index in (0, layout.chunk_count - 1):
            start, end = layout.part_range(index)
            assert end - start == backend.part_bytes(index + 1)
        assert layout.part_range(layout.chunk_count - 1)[1] == layout.ciphertext_bytes
    assert AttachmentLayout(5_000_000_000).ciphertext_bytes == 5_000_011_972
    for invalid in (0, -1, 5_000_000_001):
        with pytest.raises(AttachmentError):
            _ = AttachmentLayout(invalid)
    with pytest.raises(AttachmentError):
        _ = AttachmentLayout(12, CHUNK - 1)


@final
class ShortReadSource(BytesIO):
    name: str = "synthetic"

    @override
    def read(self, size: int | None = -1, /) -> bytes:
        assert size is not None and 0 <= size <= CHUNK + 52, "The stream must use bounded reads"
        return super().read(min(size, 1024 * 1024))


@pytest.mark.parametrize("size", [len(PAYLOAD), CHUNK, CHUNK + 7, 2 * CHUNK])
def test_binary_round_trip_bounded_reads_and_no_empty_final_chunk(size: int) -> None:
    plaintext = (PAYLOAD * (size // len(PAYLOAD) + 1))[:size]
    output = BytesIO()
    sender = encrypt_attachment(ShortReadSource(plaintext), output, metadata(size))
    descriptor = parse_attachment_descriptor(sender.descriptor(STORE).to_wire())
    wire = output.getvalue()
    assert len(wire) == descriptor.metadata.layout.ciphertext_bytes
    output_plain = BytesIO()
    decrypt_attachment(ShortReadSource(wire), output_plain, descriptor, IDENTITY)
    assert output_plain.getvalue() == plaintext
    layout = descriptor.metadata.layout
    index = layout.chunk_count - 1
    start, end = layout.part_range(index)
    assert decrypt_attachment_chunk(descriptor, IDENTITY, index, wire[start:end]) == plaintext[index * CHUNK:]
    with pytest.raises(AttachmentError):
        _ = sender.encrypt_chunk(b"")


def test_retry_sends_identical_staged_ciphertext_and_fresh_attempts_rotate_keys() -> None:
    sender = AttachmentEncryptor(metadata(len(PAYLOAD)))
    with pytest.raises(TypeError):
        _ = copy(sender)
    with pytest.raises(AttachmentError):
        _ = sender.finish()
    with pytest.raises(AttachmentError):
        _ = sender.encrypt_chunk(b"")
    first = sender.encrypt_chunk(PAYLOAD)
    assert sender.finish() == sha256(first).hexdigest() == sender.finish()
    with pytest.raises(AttachmentError):
        _ = sender.encrypt_chunk(b"x" * len(PAYLOAD))
    new = AttachmentEncryptor(metadata(len(PAYLOAD)))
    assert new.encrypt_chunk(b"x" * len(PAYLOAD)) != first
    assert new.descriptor(STORE).key != sender.descriptor(STORE).key


def test_tampered_parts_and_context_never_release_unauthenticated_plaintext() -> None:
    wire, descriptor = ciphertext(PAYLOAD)
    wrong_group = AttachmentIdentity("another/group", IDENTITY.attachment_id)
    wrong_id = AttachmentIdentity(IDENTITY.group_id, str(uuid4()))
    for altered in (
        replace(descriptor, key="00" * 32),
        replace(descriptor, nonce_prefix="00" * 8),
        replace(descriptor, metadata=replace(descriptor.metadata, identity=wrong_group)),
        replace(descriptor, metadata=replace(descriptor.metadata, identity=wrong_id)),
        replace(descriptor, metadata=replace(descriptor.metadata, layout=AttachmentLayout(len(PAYLOAD) + 1, CHUNK))),
    ):
        output = BytesIO()
        with pytest.raises(AttachmentError):
            decrypt_attachment(BytesIO(wire), output, altered, altered.metadata.identity)
        assert output.getvalue() == b""
    for context in (wrong_group, wrong_id):
        with pytest.raises(AttachmentError):
            _ = decrypt_attachment_chunk(descriptor, context, 0, wire)
    for index in (0, 32, 36, len(wire) - 1):
        altered_wire = bytearray(wire)
        altered_wire[index] ^= 1
        with pytest.raises(AttachmentError):
            _ = decrypt_attachment_chunk(descriptor, IDENTITY, 0, bytes(altered_wire))


def test_missing_reordered_duplicated_truncated_and_invalid_digest() -> None:
    wire, desc = ciphertext(b"a" * CHUNK + b"b" * CHUNK + b"c" * CHUNK + PAYLOAD)
    layout = desc.metadata.layout
    parts = [wire[start:end] for start, end in map(layout.part_range, range(layout.chunk_count))]
    for data in (
        wire[:-1], b"".join(parts[:-1]), b"".join(parts[:1] + [parts[2], parts[1], parts[3]]),
        b"".join(parts[:1] + [parts[1], parts[1], parts[3]]), wire + parts[-1],
    ):
        with pytest.raises(AttachmentError):
            decrypt_attachment(BytesIO(data), BytesIO(), desc, IDENTITY)
    with pytest.raises(AttachmentError):
        decrypt_attachment(BytesIO(wire), BytesIO(), replace(desc, ciphertext_sha256="00" * 32), IDENTITY)


@pytest.mark.parametrize(("key", "value"), [
    ("key", "efff"), ("nonce_prefix", "AB" * 8), ("ciphertext_sha256", "a" * 64 + "\n"),
    ("plaintext_bytes", True), ("chunk_count", 2), ("format_version", 2), ("ciphertext_bytes", 999),
    ("attachment_id", "fake"), ("storage_id", "fake"), ("filename", "../test.mp4"), ("filename", "\ud800"),
    ("group_id", "\x00"), ("mime_type", "image/png"), ("mime_type", "video/mp4\n"), ("attachment_type", "text"),
    ("chunk_bytes", 1), ("unknown", "field"),
])
def test_descriptor_parsing_is_strict(key: str, value: object) -> None:
    _, descriptor = ciphertext(PAYLOAD)
    wire: dict[str, object] = dict(descriptor.to_wire())
    wire[key] = value
    with pytest.raises(AttachmentError):
        _ = parse_attachment_descriptor(wire)


def test_stream_cancellation_and_declared_plaintext_length() -> None:
    for data in (PAYLOAD[:-1], PAYLOAD + b"\x00"):
        with pytest.raises(AttachmentError):
            _ = encrypt_attachment(BytesIO(data), BytesIO(), metadata(len(PAYLOAD)))
    with pytest.raises(InterruptedError):
        _ = encrypt_attachment(BytesIO(PAYLOAD), BytesIO(), metadata(len(PAYLOAD)), cancelled=lambda: True)
    wire, desc = ciphertext(PAYLOAD)
    with pytest.raises(InterruptedError):
        decrypt_attachment(BytesIO(wire), BytesIO(), desc, IDENTITY, cancelled=lambda: True)


def test_deterministic_vectors() -> None:
    path = Path(__file__).resolve().parents[2] / "SecurityTS/tests/attachment_vectors.json"
    for vector in cast(list[Mapping[str, object]], loads(path.read_text(encoding="utf-8"))):
        fields = cast(dict[str, str | int], vector["metadata"])
        layout = AttachmentLayout(int(fields["plaintext_bytes"]), int(fields["chunk_bytes"]))
        meta = AttachmentMetadata(AttachmentIdentity(str(fields["group_id"]), str(fields["attachment_id"])),
                                  str(fields["filename"]), str(fields["mime_type"]), "video", layout)
        tail = bytes.fromhex(str(vector["tail_plaintext"]))
        chunks = [tail] if layout.chunk_count == 1 else [b"\xa5" * CHUNK, tail]
        with patch("SecurityPY._services.attachment_services.attachment_service.token_bytes",
                   side_effect=[bytes.fromhex(str(vector["key"])), bytes.fromhex(str(vector["nonce_prefix"]))]):
            sender = AttachmentEncryptor(meta)
        parts = [sender.encrypt_chunk(part) for part in chunks]
        assert [sha256(part).hexdigest() for part in parts] == vector["part_sha256"]
        assert sender.finish() == vector["ciphertext_sha256"]
        if "single_ciphertext" in vector:
            assert parts[0].hex() == vector["single_ciphertext"]
        desc = sender.descriptor(str(vector["storage_id"]))
        assert [decrypt_attachment_chunk(desc, meta.identity, index, part) for index, part in enumerate(parts)] == chunks


def test_iterable_chunk_adapters_verify_completeness_and_cancel_without_read_ahead() -> None:
    identity = metadata(CHUNK + len(PAYLOAD))
    block = bytes(CHUNK)
    chunks = [block, PAYLOAD]
    encrypted: list[bytes] = []

    def save(part: bytes, number: int) -> None:
        assert number == len(encrypted) + 1
        encrypted.append(part)

    sender = encrypt_attachment_chunks(iter(chunks), identity, save)
    descriptor = sender.descriptor(STORE)
    consumed = 0

    def check(plaintext: bytes, number: int) -> None:
        nonlocal consumed
        assert number == consumed + 1 and plaintext == chunks[consumed]
        consumed += 1

    decrypt_attachment_parts(iter(encrypted), descriptor, IDENTITY, check)
    assert consumed == 2

    def discard(_: bytes, _number: int) -> None:
        pass

    for incomplete in (encrypted[:1], [*encrypted, encrypted[-1]]):
        with pytest.raises(AttachmentError):
            decrypt_attachment_parts(iter(incomplete), descriptor, IDENTITY, discard)
    with pytest.raises(AttachmentError):
        _ = encrypt_attachment_chunks(iter(chunks[:1]), identity, discard)
    with pytest.raises(AttachmentError):
        _ = encrypt_attachment_chunks(iter([*chunks, b""]), identity, discard)

    def no_read_ahead(first: bytes) -> Iterator[bytes]:
        yield first
        pytest.fail("Cancellation must stop the source before the next read")

    def cancel(_: bytes, _part: int) -> None:
        nonlocal cancelled
        cancelled = True

    cancelled = False
    with pytest.raises(InterruptedError):
        _ = encrypt_attachment_chunks(no_read_ahead(block), identity, cancel, cancelled=lambda: cancelled)
    cancelled = False
    with pytest.raises(InterruptedError):
        decrypt_attachment_parts(no_read_ahead(encrypted[0]), descriptor, IDENTITY, cancel, cancelled=lambda: cancelled)
