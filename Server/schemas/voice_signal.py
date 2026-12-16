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
_MEDIA = re.compile(r"m=audio ([0-9]{1,5}) (?:UDP|TCP)/TLS/RTP/SAVPF((?: [0-9]{1,3})+)")
_HOST = re.compile(r"[0-9A-Za-z-]{1,63}(?:\.[0-9A-Za-z-]{1,63})*\.local\.?", re.IGNORECASE | re.ASCII)
_UFRAG = re.compile(r"[A-Za-z0-9+/]{4,256}")
_PASSWORD = re.compile(r"[A-Za-z0-9+/]{22,256}")


def _address(address: str) -> bool:
    if len(address) > 253 or "%" in address:
        return False
    if _HOST.fullmatch(address):
        return True
    try:
        _ = ip_address(address)
    except ValueError:
        return False
    return True


def _ice_line(body: str, fragment: str | None = None) -> bool:
    if len(body) > get_voice_settings().candidate_bytes or not body.isascii() or not body.isprintable():
        return False
    parts = body.split(" ")
    if len(parts) < 8 or len(parts) % 2 != 0 or "" in parts:
        return False
    foundation, component, protocol, priority, address, port, marker, kind = parts[:8]
    if (not re.fullmatch(r"candidate:[A-Za-z0-9+/]{1,32}", foundation)
            or component not in ("1", "2") or protocol.lower() not in ("udp", "tcp")
            or not priority.isdecimal() or not 0 < int(priority) < 2**32
            or not _address(address) or not port.isdecimal() or not 0 < int(port) <= 65535
            or marker != "typ" or kind not in ("host", "relay", "prflx", "srflx")):
        return False
    extensions = dict(zip(parts[8::2], parts[9::2], strict=True))
    if len(extensions) * 2 != len(parts) - 8 or any(
        not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", key) for key in extensions
    ):
        return False
    if "raddr" in extensions and not _address(extensions["raddr"]):
        return False
    if "rport" in extensions:
        related = extensions["rport"]
        if not related.isdecimal() or int(related) > 65535:
            return False
    if "ufrag" in extensions:
        inline = extensions["ufrag"]
        if not _UFRAG.fullmatch(inline) or (fragment is not None and fragment != inline):
            return False
    if protocol.lower() == "tcp":
        return extensions.get("tcptype") in ("active", "passive", "so")
    return "tcptype" not in extensions


def _sdp(body: str, *, offer: bool) -> bool:
    """Bounded WebRTC profile. The receiving browser must still parse the signed SDP."""
    if len(body.encode()) > get_voice_settings().sdp_bytes or not body.isascii():
        return False
    lines = body.replace("\r\n", "\n").removesuffix("\n").split("\n")
    if not 4 <= len(lines) <= 512 or lines[0] != "v=0" or not lines[2].startswith("s="):
        return False
    if not re.fullmatch(r"o=\S+ [0-9]+ [0-9]+ IN IP[46] \S+", lines[1]):
        return False
    media = timing = fingerprint = False
    # JSEP permits session-level ICE/DTLS attributes or media-level overrides.
    attributes: set[tuple[bool, str]] = set()
    for index, line in enumerate(lines):
        if (not re.fullmatch(r"[a-z]=[ -~]{1,4096}", line)
                or line.lower().startswith(("k=", "a=crypto:", "a=key-mgmt:"))):
            return False
        if index >= 3 and line.startswith(("v=", "o=", "s=")):
            return False
        if line.startswith("t="):
            if timing or media or not re.fullmatch(r"t=[0-9]+ [0-9]+", line):
                return False
            timing = True
        if line.startswith("m="):
            match = _MEDIA.fullmatch(line)
            if (media or not timing or match is None or not 0 < int(match[1]) <= 65535
                    or any(int(codec) > 127 for codec in match[2].split())):
                return False
            media = True
        if line.startswith("a=fingerprint:"):
            match = _FINGERPRINT.fullmatch(line)
            if match is None or len(match[2].split(":")) * 8 != int(match[1]):
                return False
            fingerprint = True
        if line.startswith("a=candidate:") and (not media or not _ice_line(line[2:])):
            return False
        name, _, value = line.partition(":")
        if name in ("a=ice-ufrag", "a=ice-pwd", "a=setup"):
            if (media, name) in attributes:
                return False
            attributes.add((media, name))
            if name == "a=ice-ufrag" and not _UFRAG.fullmatch(value):
                return False
            if name == "a=ice-pwd" and not _PASSWORD.fullmatch(value):
                return False
            if name == "a=setup" and value not in (("actpass",) if offer else ("active", "passive")):
                return False
    return media and fingerprint and len({name for _, name in attributes}) == 3


def _candidate(data: dict[str, str | int | None]) -> bool:
    body, mid, fragment = data["candidate"], data["sdpMid"], data["usernameFragment"]
    return (
        (mid is None or (isinstance(mid, str) and re.fullmatch(r"[!-~]+", mid) is not None))
        and (fragment is None or (isinstance(fragment, str) and _UFRAG.fullmatch(fragment) is not None))
        and isinstance(body, str) and _ice_line(body, fragment)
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
            if not isinstance(sdp, str) or not _sdp(sdp, offer=signal.type == "voice.signal.offer"):
                raise ValueError("Invalid voice description")
        if signal.type == "voice.signal.ice_candidate" and not _candidate(signal.payload):
            raise ValueError("Invalid voice candidate")
    return frame
