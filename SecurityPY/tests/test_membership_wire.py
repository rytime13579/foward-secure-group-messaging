from dataclasses import replace
from json import dumps, loads
from typing import cast

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from SecurityPY import (
    AddMemberResult, ClientSecurity, ServerSecurity, TrustedIdentity,
    decode_commit, decode_welcome, encode_commit, encode_welcome,
)


@pytest.fixture
def addition() -> AddMemberResult:
    alice = ClientSecurity("alice", "Alice", Ed25519PrivateKey.generate().private_bytes_raw())
    bob = ClientSecurity("bob", "Bob", Ed25519PrivateKey.generate().private_bytes_raw())
    group = alice.create_group("group-群", "Group")
    package, = bob.generate_key_packages()
    return alice.add_member(group, package.public_package, TrustedIdentity(b"bob", bob.signing_public_key))


def test_artifacts_roundtrip_and_accept_legacy_browser_json_order(addition: AddMemberResult) -> None:
    commit = encode_commit(addition.commit)
    welcome = encode_welcome(addition.welcome)
    assert encode_commit(decode_commit(commit)) == commit
    assert encode_welcome(decode_welcome(welcome)) == welcome
    fields = cast(dict[str, object], loads(commit))
    legacy = dumps({"version": fields.pop("version"), **fields}, ensure_ascii=False).encode()
    assert encode_commit(decode_commit(legacy)) == commit


@pytest.mark.parametrize(("key", "value"), [
    ("epoch", 2**53), ("epoch", 0.0), ("sender", True), ("target", 1),
    ("group_id", ""), ("signature", "aa"), ("leaf", "AA" * 32), ("action", "unknown"),
    ("nodes", [{"index": 1, "key": "aa" * 32, "encrypted": [[2, "aa"], [2, "bb"]]}]),
])
def test_rejects_malformed_commit(addition: AddMemberResult, key: str, value: object) -> None:
    fields = cast(dict[str, object], loads(encode_commit(addition.commit)))
    fields[key] = value
    with pytest.raises(ValueError):
        _ = decode_commit(dumps(fields).encode())


def test_rejects_duplicate_fields_and_malformed_welcome(addition: AddMemberResult) -> None:
    with pytest.raises(ValueError):
        _ = decode_commit(encode_commit(addition.commit)[:-1] + b',"version":1}')
    for wire in (b'{"version":1,"package_id":"test","secrets":"00","info":"00\n"}',
                 b'{"version":1,"package_id":"test","secrets":"00","secrets":"01","info":"00"}',
                 b'{"version":1,"package_id":"test","secrets":"00","info":"00\\n"}'):
        with pytest.raises(ValueError):
            _ = decode_welcome(wire)


def test_server_transcript_verification_and_tampering() -> None:
    alice = ClientSecurity("alice", "Alice", Ed25519PrivateKey.generate().private_bytes_raw())
    bob = ClientSecurity("bob", "Bob", Ed25519PrivateKey.generate().private_bytes_raw())
    group = alice.create_group("group-群", "Group")
    package, = bob.generate_key_packages()
    addition = alice.add_member(group, package.public_package, TrustedIdentity(b"bob", bob.signing_public_key))
    key = alice.signing_public_key
    assert ServerSecurity.genesis_transcript_hash(
        group.group_id, group.title, group.ratchet_tree.get_leaf(0).public_key, key, policy=group.policy,
    ) == group.transcript_hash
    assert ServerSecurity.verify_commit(
        addition.commit, policy=group.policy, transcript_hash=group.transcript_hash, expected_signing_key=key,
    ) == addition.state.transcript_hash
    for commit, transcript in ((replace(addition.commit, signature=bytes(64)), group.transcript_hash),
                               (addition.commit, bytes(32)), (addition.commit, b"")):
        assert ServerSecurity.verify_commit(commit, policy=group.policy, transcript_hash=transcript,
                                            expected_signing_key=key) is None
