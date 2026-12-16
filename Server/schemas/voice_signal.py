"""Strict JSON control frames and single-audio-section WebRTC payloads."""

from dataclasses import asdict
from ipaddress import ip_address
import json
import re
from typing import ClassVar, Literal, Self, cast
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, model_validator

from SecurityPY import VoiceSignal, voice_signing_bytes
from ..core.config import get_voice_settings
from .public_key_package import decode_binary, encode_binary
from .voice import CallNotice, DepartureNotice, PeerNotice, VoicePeer


class Frame(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class Bind(Frame):
    type: Literal["voice.bind"]
    call_id: UUID
    generation: UUID


class Bound(Frame):
    type: Literal["voice.bound"] = "voice.bound"
    call_id: UUID
    participant: VoicePeer


class Rejected(Frame):
    type: Literal["voice.error"] = "voice.error"
    code: Literal["rejected", "rate_limited"]


class SignedSignal(Frame):
    signal: VoiceSignal
    signature: str = Field(min_length=88, max_length=88, repr=False)

    @model_validator(mode="after")
    def check_signature_format(self) -> Self:
        signature = decode_binary(self.signature)
        if len(signature) != 64 or encode_binary(signature) != self.signature:
            raise ValueError("Invalid voice signature")
        return self

    def wire(self) -> str:
        return json.dumps({"signal": asdict(self.signal), "signature": self.signature}, separators=(",", ":"))


type Inbound = Bind | SignedSignal
type Outbound = CallNotice | DepartureNotice | PeerNotice | Bound | Rejected | SignedSignal
_INBOUND = TypeAdapter(Inbound)
OUTBOUND = TypeAdapter(Outbound)
_FINGERPRINT = re.compile(r"a=fingerprint:sha-(256|384|512) ([\da-fA-F]{2}(?::[\da-fA-F]{2})+)", re.ASCII)
_MEDIA = re.compile(r"m=audio ([0-9]{1,5}) (?:UDP|TCP)/TLS/RTP/SAVPF(?: [0-9]{1,3})+")
_HOST = re.compile(r"[0-9A-Za-z-]{1,63}(?:\.[0-9A-Za-z-]{1,63})*\.local\.?", re.IGNORECASE | re.ASCII)


def _sdp(body: str) -> bool:
    if len(body.encode()) > get_voice_settings().sdp_bytes or not body.isascii():
        return False
    lines = body.replace("\r\n", "\n").removesuffix("\n").split("\n")
    if len(lines) > 512 or lines[0] != "v=0":
        return False
    media = 0
    fingerprints = 0
    for line in lines:
        if not re.fullmatch(r"[a-z]=[ -~]{1,4096}", line) or line.startswith(("k=", "a=crypto:", "a=key-mgmt:")):
            return False
        if line.startswith("m="):
            match = _MEDIA.fullmatch(line)
            if match is None or int(match[1]) > 65535:
                return False
            media += 1
        if line.startswith("a=fingerprint:"):
            match = _FINGERPRINT.fullmatch(line)
            if match is None or len(match[2].split(":")) * 8 != int(match[1]):
                return False
            fingerprints += 1
    return media == 1 and fingerprints > 0 and all(
        any(line.startswith(prefix) for line in lines) for prefix in ("o=", "s=", "t=", "a=ice-ufrag:", "a=ice-pwd:")
    )


def _candidate(data: dict[str, str | int | None]) -> bool:
    body = data["candidate"]
    if (not isinstance(body, str) or len(body) > get_voice_settings().candidate_bytes
            or not body.isascii() or not body.isprintable()):
        return False
    parts = body.split(" ")
    if len(parts) < 8 or len(parts) % 2 != 0 or "" in parts:
        return False
    foundation, component, protocol, priority, address, port, marker, kind = parts[:8]
    if (not re.fullmatch(r"candidate:[A-Za-z0-9+/]{1,32}", foundation)
            or component not in ("1", "2") or protocol.lower() not in ("udp", "tcp")
            or not priority.isdecimal() or not 0 < int(priority) < 2**32
            or not port.isdecimal() or not 0 < int(port) <= 65535
            or marker != "typ" or kind not in ("host", "relay", "prflx", "srflx")):
        return False
    if not _HOST.fullmatch(address):
        try:
            _ = ip_address(address)
        except ValueError:
            return False
    mid, fragment = data["sdpMid"], data["usernameFragment"]
    return (
        (mid is None or (isinstance(mid, str) and re.fullmatch(r"[!-~]+", mid) is not None))
        and (fragment is None or (isinstance(fragment, str) and re.fullmatch(r"[A-Za-z0-9+/]+", fragment) is not None))
    )


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(pairs) != len(result):
        raise ValueError("Duplicate voice field")
    return result


def parse_frame(body: str) -> Inbound:
    """Bound length at transport and caller before JSON parsing. Reject ignored fields too."""
    if len(body.encode()) > get_voice_settings().frame_bytes:
        raise ValueError("Oversized voice frame")
    frame = _INBOUND.validate_json(body)
    raw = cast(object, json.loads(body, object_pairs_hook=_unique))
    if raw != frame.model_dump(mode="json"):
        raise ValueError("Noncanonical voice fields")
    if isinstance(frame, SignedSignal):
        signal = frame.signal
        _ = voice_signing_bytes(signal)
        if len(frame.wire()) > 65536:
            raise ValueError("Oversized canonical voice frame")
        if signal.type in ("voice.signal.offer", "voice.signal.answer"):
            sdp = signal.payload["sdp"]
            if not isinstance(sdp, str) or not _sdp(sdp):
                raise ValueError("Invalid voice description")
        if signal.type == "voice.signal.ice_candidate" and not _candidate(signal.payload):
            raise ValueError("Invalid voice candidate")
    return frame
