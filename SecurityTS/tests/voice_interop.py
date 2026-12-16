"""Exchange freshly generated test signals over stdin. Never save keys or SDP."""

from json import dumps
import sys

from pydantic import TypeAdapter

from SecurityPY import ClientSecurity, TrustedIdentity, VoiceSignal, verify_voice_signal, voice_signing_bytes

from .api_interop import document, json_object, text


def main() -> None:
    data = document(json_object(sys.stdin.buffer.read()))
    signal = TypeAdapter(VoiceSignal).validate_python(data["signal"])
    client = ClientSecurity(signal.context.sender_device_id, "Alice", bytes.fromhex(text(data["seed"])))
    identity = TrustedIdentity(signal.context.sender_device_id.encode(), client.signing_public_key)
    signature = bytes.fromhex(text(data["signature"]))
    assert verify_voice_signal(signal, signature, identity, signal.context, last_sequence=0, now=signal.issued_at)
    print(dumps({"bytes": voice_signing_bytes(signal).hex(), "signature": client.sign_voice_signal(signal).hex()}))


if __name__ == "__main__":
    main()
