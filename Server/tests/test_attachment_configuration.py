import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from Server.core.config import AttachmentSettings, MIB
from Server.routes.attachments import ciphertext_range
from Server.services.attachment_layout import AttachmentLayout


def test_default_limits_reserve_ciphertext_overhead() -> None:
    settings = AttachmentSettings()
    assert (settings.max_plaintext_bytes, settings.max_message_plaintext_bytes) == (5_000_000_000, 5_000_000_000)
    assert (settings.max_per_message, settings.lifetime_seconds, settings.device_uploads) == (5, 86400, 2)
    assert settings.chunk_bytes == 8 * MIB
    layout = AttachmentLayout(settings.max_plaintext_bytes, settings.chunk_bytes)
    assert layout.part_count == 597
    assert layout.ciphertext_bytes == 5_000_011_972
    assert layout.part_bytes(1) == 8 * MIB + 52
    assert layout.part_bytes(2) == 8 * MIB + 20
    assert sum(layout.part_bytes(number) for number in range(1, 598)) == layout.ciphertext_bytes
    exact_chunk = AttachmentLayout(settings.chunk_bytes, settings.chunk_bytes)
    assert exact_chunk.part_count == 1
    assert exact_chunk.part_bytes(1) == exact_chunk.ciphertext_bytes
    with pytest.raises(ValueError):
        _ = layout.part_bytes(598)


@pytest.mark.parametrize(("name", "value"), [
    ("MAX_PLAINTEXT_BYTES", "5000000001"), ("MAX_MESSAGE_PLAINTEXT_BYTES", "0"),
    ("MAX_PER_MESSAGE", "0"), ("LIFETIME_SECONDS", "0"), ("DEVICE_UPLOADS", "-1"),
    ("CHUNK_BYTES", str(5 * MIB - 1)), ("CHUNK_BYTES", str(32 * MIB + 1)),
    ("ACCOUNT_STORAGE_BYTES", "1"), ("ACCOUNT_PENDING_BYTES", "0"), ("ACCOUNT_PENDING_COUNT", "0"),
    ("ACCOUNT_REQUESTS_PER_MINUTE", "0"), ("TRANSFERS_PER_PROCESS", "0"),
    ("BODY_TIMEOUT_SECONDS", "0"), ("MAX_RANGE_BYTES", "0"),
])
def test_rejects_invalid_attachment_settings(monkeypatch: pytest.MonkeyPatch, name: str, value: str) -> None:
    monkeypatch.setenv("MEDIA_ATTACHMENT_" + name, value)
    with pytest.raises(ValidationError):
        _ = AttachmentSettings()


def test_attachment_environment_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MEDIA_ATTACHMENT_CHUNK_BYTES", str(5 * MIB))
    monkeypatch.setenv("MEDIA_ATTACHMENT_DEVICE_UPLOADS", "1")
    assert AttachmentSettings().chunk_bytes == 5 * MIB
    assert AttachmentSettings().device_uploads == 1


@pytest.mark.parametrize(("value", "expected"), [
    (None, None), ("bytes=0-0", (0, 0)), ("Bytes=4-19", (4, 9)), ("bytes=5-", (5, 9)), ("bytes=-3", (7, 9)),
])
def test_single_ciphertext_range(value: str | None, expected: tuple[int, int] | None) -> None:
    assert ciphertext_range(value, 10, 6) == expected


@pytest.mark.parametrize("value", [
    "bytes=0-8", "bytes=10-", "bytes=5-4", "bytes=-0", "bytes=-", "bytes=0-1,4-5", "items=0-1",
    "bytes=11111111111111111111111111111-",
])
def test_invalid_ciphertext_ranges(value: str) -> None:
    with pytest.raises(HTTPException) as error:
        _ = ciphertext_range(value, 10, 6)
    assert error.value.status_code == 416
    assert error.value.headers and error.value.headers["Content-Range"] == "bytes */10"


def test_ciphertext_stream_closes_on_disconnect() -> None:
    from asyncio import run
    from io import BytesIO

    from anyio import CapacityLimiter
    from botocore.response import StreamingBody
    from starlette.requests import ClientDisconnect
    from starlette.types import Message, Scope

    from Server.routes.attachments import CiphertextResponse
    from Server.services.media_storage import ObjectStream

    async def disconnect() -> None:
        body = BytesIO(b"chunk")
        stream = ObjectStream(StreamingBody(body, 5), 5, None)
        limiter = CapacityLimiter(1)
        limiter.acquire_nowait()
        response = CiphertextResponse(stream, {}, 200, limiter)
        scope: Scope = {"type": "http", "asgi": {"spec_version": "2.4"}}

        async def receive() -> Message:
            return {"type": "http.disconnect"}

        async def send(message: Message) -> None:
            if message["type"] == "http.response.body":
                raise OSError("synthetic disconnect")

        with pytest.raises(ClientDisconnect):
            await response(scope, receive, send)
        assert body.closed and limiter.borrowed_tokens == 0

    run(disconnect())
