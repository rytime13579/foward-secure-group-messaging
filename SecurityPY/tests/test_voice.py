from dataclasses import replace
from secrets import token_bytes
from uuid import uuid4

import pytest

from SecurityPY import (
    ClientSecurity, TrustedIdentity, VoiceContext, VoiceSignal, verify_voice_signal, voice_connection_id,
    voice_signing_bytes,
)


def signal() -> VoiceSignal:
    first, second = str(uuid4()), str(uuid4())
    context = VoiceContext(
        "群-🎧", str(uuid4()), str(uuid4()), "alice", first, str(uuid4()), "bob", second,
        voice_connection_id(first, second),
    )
    return VoiceSignal(1, "voice.signal.offer", context, str(uuid4()), 4, 12345,
                       {"sdp": "v=0\r\na=fingerprint:sha-256 AB:CD\r\n"})


def test_context_payload_key_freshness_and_replay() -> None:
    client = ClientSecurity("alice", "Alice", token_bytes(32))
    trusted = TrustedIdentity(b"alice", client.signing_public_key)
    value = signal()
    context = value.context
    signature = client.sign_voice_signal(value)

    def valid(message: VoiceSignal = value, expected: VoiceContext = context, identity: TrustedIdentity = trusted,
              proof: bytes = signature, last: int = 3, now: int = 12345) -> bool:
        return verify_voice_signal(message, proof, identity, expected, last_sequence=last, now=now)

    assert valid()
    assert not valid(last=4) and not valid(last=9)
    assert not valid(now=12284) and not valid(now=12406)
    assert not valid(proof=signature[:-1]) and not valid(proof=bytes(64))
    assert not valid(identity=TrustedIdentity(b"alice", token_bytes(32)))
    assert not valid(identity=TrustedIdentity(b"bob", client.signing_public_key))
    assert not valid(replace(value, payload={"sdp": "v=0\r\na=fingerprint:sha-256 AB:CE\r\n"}))
    assert not valid(replace(value, type="voice.signal.answer"))
    assert not valid(replace(value, sequence=5))
    assert not valid(replace(value, negotiation_id=str(uuid4())))
    assert not valid(replace(value, issued_at=12346))
    for name in ("group_id", "call_id", "sender_account_id", "sender_device_id", "recipient_device_id",
                 "recipient_account_id", "sender_generation", "recipient_generation", "connection_id"):
        changed = replace(context, **{name: str(uuid4())})
        assert not valid(expected=changed)
        assert not valid(replace(value, context=changed), changed)
    with pytest.raises(ValueError):
        _ = ClientSecurity("bob", "Bob", token_bytes(32)).sign_voice_signal(value)


def test_wire_format_and_bounds() -> None:
    value = signal()
    context = value.context
    assert voice_connection_id(context.recipient_generation, context.sender_generation) == context.connection_id
    with pytest.raises(ValueError):
        _ = voice_connection_id(context.sender_generation, context.sender_generation)
    candidate = replace(value, type="voice.signal.ice_candidate", payload={
        "sdpMid": "0", "candidate": "candidate:1", "sdpMLineIndex": 0, "usernameFragment": None,
    })
    canonical = voice_signing_bytes(candidate)
    assert canonical == voice_signing_bytes(replace(candidate, payload=dict(reversed(candidate.payload.items()))))
    assert canonical.startswith(b'6200 voice signal v1\0{"context":') and canonical.isascii()
    for invalid in (
        replace(value, type="voice.audio"), replace(value, version=2), replace(value, sequence=True),
        replace(value, sequence=2**53), replace(value, payload={"sdp": "a" * 49153}),
        replace(value, payload={"sdp": "ok", "extra": None}), replace(candidate, payload={}),
        replace(candidate, payload=candidate.payload | {"sdpMLineIndex": False}),
        replace(value, context=replace(context, connection_id="0" * 64)),
    ):
        with pytest.raises(ValueError):
            _ = voice_signing_bytes(invalid)
