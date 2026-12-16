"""Device-authenticated WebRTC signaling. No media keys or message ratchets."""

from dataclasses import asdict, dataclass, field
from hashlib import sha256
import json
import re

from cryptography.exceptions import InvalidSignature

from ._services.group_services.key_services.key_package_service import TrustedIdentity
from ._services.signatures import verify_ed25519

_DOMAIN = b"6200 voice signal v1\x00"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_MAX_INTEGER = 2**53 - 1


@dataclass(frozen=True, slots=True)
class VoiceContext:
    group_id: str
    call_id: str
    sender_account_id: str
    sender_device_id: str
    sender_generation: str
    recipient_account_id: str
    recipient_device_id: str
    recipient_generation: str
    connection_id: str


@dataclass(frozen=True, slots=True)
class VoiceSignal:
    version: int
    type: str
    context: VoiceContext
    negotiation_id: str
    sequence: int
    issued_at: int
    payload: dict[str, str | int | None] = field(repr=False)


def voice_connection_id(first_generation: str, second_generation: str) -> str:
    """Both directions share one connection per pair of random participation UUIDs."""
    if (first_generation == second_generation or not _UUID.fullmatch(first_generation)
            or not _UUID.fullmatch(second_generation)):
        raise ValueError("Invalid voice generations")
    pair = "\x00".join(sorted((first_generation, second_generation))).encode("ascii")
    return sha256(b"6200 voice peer v1\x00" + pair).hexdigest()


def _text(value: object, limit: int) -> bool:
    return isinstance(value, str) and 0 < len(value.encode()) <= limit and "\x00" not in value


def _valid_payload(signal: VoiceSignal) -> bool:
    data = signal.payload
    if signal.type in ("voice.signal.offer", "voice.signal.answer"):
        return data.keys() == {"sdp"} and _text(data["sdp"], 49152)
    if signal.type == "voice.signal.ice_candidate":
        return (
            data.keys() == {"candidate", "sdpMid", "sdpMLineIndex", "usernameFragment"}
            and _text(data["candidate"], 2048)
            and (data["sdpMid"] is None or _text(data["sdpMid"], 64))
            and type(data["sdpMLineIndex"]) is int and data["sdpMLineIndex"] == 0
            and (data["usernameFragment"] is None or _text(data["usernameFragment"], 256))
        )
    return signal.type in ("voice.signal.ice_complete", "voice.signal.restart") and data == {}


def voice_signing_bytes(signal: VoiceSignal) -> bytes:
    """Domain prefix and sorted compact ASCII JSON. Preserve the exact SDP and ICE text."""
    c = signal.context
    if (
        type(signal.version) is not int or signal.version != 1
        or any(type(n) is not int or not 1 <= n <= _MAX_INTEGER for n in (signal.issued_at, signal.sequence))
        or not _text(c.group_id, 512) or not _text(c.sender_device_id, 128) or not _text(c.recipient_device_id, 128)
        or c.sender_device_id == c.recipient_device_id
        or not all(_UUID.fullmatch(i) for i in (
            c.call_id, c.sender_account_id, c.recipient_account_id, signal.negotiation_id,
        ))
        or c.connection_id != voice_connection_id(c.sender_generation, c.recipient_generation)
        or not _valid_payload(signal)
    ):
        raise ValueError("Invalid voice signal")
    return _DOMAIN + json.dumps(asdict(signal), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def verify_voice_signal(
    signal: VoiceSignal, signature: bytes, identity: TrustedIdentity, expected: VoiceContext, *,
    last_sequence: int, now: int,
) -> bool:
    """Supply independently trusted context. Advance the high-water mark only on success."""
    try:
        if (
            signal.context != expected or identity.credential != expected.sender_device_id.encode()
            or type(last_sequence) is not int or not 0 <= last_sequence < signal.sequence
            or type(now) is not int or abs(now - signal.issued_at) > 60
        ):
            return False
        verify_ed25519(identity.signing_public_key, signature, voice_signing_bytes(signal))
    except (InvalidSignature, TypeError, ValueError, AttributeError):
        return False
    return True
