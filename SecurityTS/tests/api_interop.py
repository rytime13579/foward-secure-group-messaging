"""Python public API peer for the TypeScript protocol interoperability test."""

import sys
from dataclasses import replace
from json import dumps, loads
from typing import cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from SecurityPY import (
    AddMemberResult,
    ApplicationMessage,
    ClientSecurity,
    GeneratedKeyPackage,
    ManagedGroupState,
    PublicKeyPackage,
    ServerSecurity,
    TrustedIdentity,
    decode_epoch_zero,
    encode_epoch_zero,
)
from SecurityPY.membership_wire import decode_commit, decode_welcome, encode_commit, encode_welcome


def document(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise TypeError("Expected an object from the interoperability harness.")
    return cast(dict[str, object], value)


def text(value: object) -> str:
    if not isinstance(value, str):
        raise TypeError("Expected a string from the interoperability harness.")
    return value


def integer(value: object) -> int:
    if type(value) is not int:
        raise TypeError("Expected an integer from the interoperability harness.")
    return value


def public_package(value: object) -> PublicKeyPackage:
    fields = document(value)
    return PublicKeyPackage(
        text(fields["id"]),
        bytes.fromhex(text(fields["credential"])),
        bytes.fromhex(text(fields["init"])),
        bytes.fromhex(text(fields["leaf"])),
        bytes.fromhex(text(fields["signing"])),
        bytes.fromhex(text(fields["signature"])),
    )


def message(value: object) -> ApplicationMessage:
    fields = document(value)
    return ApplicationMessage(
        text(fields["group_id"]), integer(fields["epoch"]),
        bytes.fromhex(text(fields["encrypted_sender_data"])), bytes.fromhex(text(fields["ciphertext"])),
    )


def identity(value: object) -> TrustedIdentity:
    fields = document(value)
    return TrustedIdentity(text(fields["userId"]).encode(), bytes.fromhex(text(fields["signingKey"])))


def artifact(value: object) -> bytes:
    return bytes.fromhex(text(value))


def json_object(value: bytes) -> object:
    return cast(object, loads(value))


def group_summary(state: ManagedGroupState) -> dict[str, object]:
    return {
        "epoch": state.epoch, "transcript": state.transcript_hash.hex(), "policy": state.policy,
        "count": state.epoch_message_count,
        "roster": [key.hex() if key is not None else None for key in state.member_signing_keys],
    }


def add_result(result: AddMemberResult) -> dict[str, object]:
    return {
        **group_summary(result.state),
        "commit": encode_commit(result.commit).hex(),
        "welcome": encode_welcome(result.welcome).hex(),
    }


class PythonPeers:
    def __init__(self) -> None:
        self.devices: dict[str, ClientSecurity] = {}
        self.packages: dict[str, GeneratedKeyPackage] = {}
        self.states: dict[str, ManagedGroupState] = {}

    def device(self, user_id: str) -> ClientSecurity:
        existing = self.devices.get(user_id)
        if existing is not None:
            return existing
        seed = Ed25519PrivateKey.generate().private_bytes_raw()
        device = ClientSecurity(user_id, user_id.title(), seed)
        self.devices[user_id] = device
        return device

    def package(self, user_id: str) -> dict[str, object]:
        device = self.device(user_id)
        generated, = device.generate_key_packages()
        self.packages[user_id] = generated
        package = generated.public_package
        return {
            "identity": {"userId": user_id, "signingKey": device.signing_public_key.hex()},
            "package": {
                "id": package.package_id, "credential": package.credential.hex(),
                "init": package.init_public_key.hex(), "leaf": package.leaf_public_key.hex(),
                "signing": package.signing_public_key.hex(), "signature": package.signature.hex(),
            },
        }

    def start(self, request: dict[str, object]) -> dict[str, object]:
        package = public_package(request["package"])
        bob = identity(request["identity"])
        assert ServerSecurity.verify_key_package(package, expected_user_id="bob", expected_signing_key=bob.signing_public_key)
        assert not ServerSecurity.verify_key_package(package, expected_user_id="alice", expected_signing_key=bob.signing_public_key)
        alice = self.device("alice")
        genesis = alice.create_group("635f9d77-23d8-4d0b-af25-17f75ca63d32", "Cross-language Security API")
        result = alice.add_member(genesis, package, bob)
        assert genesis.epoch == 0
        self.states["alice"] = result.state
        return {
            **add_result(result),
            "snapshot": encode_epoch_zero(genesis).hex(),
            "identity": {"userId": "alice", "signingKey": alice.signing_public_key.hex()},
        }

    def dispatch(self, request: dict[str, object]) -> dict[str, object]:
        operation = text(request["operation"])
        if operation == "start":
            return self.start(request)
        name = text(request["userId"])
        if operation == "package":
            return self.package(name)
        if operation == "snapshot":
            snapshot = artifact(request["snapshot"])
            restored = decode_epoch_zero(snapshot, identity(request["identity"]).signing_public_key)
            assert encode_epoch_zero(restored) == snapshot
            return group_summary(restored)
        device = self.devices[name]
        if operation == "join":
            wire = artifact(request["welcome"])
            welcome = decode_welcome(wire)
            assert encode_welcome(welcome) == wire
            state = device.join_group(welcome, self.packages[name].private_package, identity(request["inviter"]))
            self.states[name] = state
            return group_summary(state)

        state = self.states[name]
        if operation == "apply":
            wire = artifact(request["commit"])
            commit = decode_commit(wire)
            assert encode_commit(commit) == wire
            next_hash = ServerSecurity.verify_commit(
                commit, policy=state.policy, transcript_hash=state.transcript_hash,
                expected_signing_key=state.require_active_signing_key(commit.sender_leaf_index),
            )
            staged = device.process_commit(state, commit)
            assert state.epoch == commit.epoch
            self.states[name] = device.merge_commit(state, staged)
            assert self.states[name].transcript_hash == next_hash
            return group_summary(self.states[name])
        if operation == "add":
            result = device.add_member(state, public_package(request["package"]), identity(request["identity"]))
            self.states[name] = result.state
            return add_result(result)
        if operation == "rotate":
            rotated = device.rotate_epoch(state)
            self.states[name] = rotated.state
            return {**group_summary(rotated.state), "commit": encode_commit(rotated.commit).hex()}
        if operation == "remove":
            removed = device.remove_member(state, integer(request["leafIndex"]))
            self.states[name] = removed.state
            return {**group_summary(removed.state), "commit": encode_commit(removed.commit).hex()}
        if operation == "send":
            before = state.epoch_message_count
            sent = device.encrypt_message(state, text(request["plaintext"]))
            assert state.epoch_message_count == before
            self.states[name] = sent.state
            envelope = sent.envelope
            return {"message": {
                "group_id": envelope.group_id, "epoch": envelope.epoch,
                "encrypted_sender_data": envelope.encrypted_sender_data.hex(),
                "ciphertext": envelope.ciphertext.hex(),
            }}
        if operation == "receive":
            before = state.epoch_message_count
            incoming = device.decrypt_message(state, message(request["message"]))
            assert incoming.plaintext == text(request["plaintext"])
            assert incoming.sender_leaf_index == integer(request["senderLeafIndex"])
            assert state.epoch_message_count == before
            self.states[name] = incoming.state
            return group_summary(incoming.state)
        if operation == "reject-removal":
            commit = decode_commit(artifact(request["commit"]))
            device.verify_removal(state, commit)
            try:
                _ = device.process_commit(state, commit)
            except ValueError as error:
                assert "removed member cannot advance" in str(error)
            else:
                raise AssertionError("A removed member processed its removal Commit.")
            return {}
        if operation == "reject-message":
            envelope = message(request["message"])
            try:
                _ = device.decrypt_message(state, envelope)
            except ValueError as error:
                assert "group or epoch mismatch" in str(error)
            else:
                raise AssertionError("A removed member opened a new-epoch message.")
            # A removed member also cannot use old secrets against the new public context.
            retargeted = replace(state, epoch=envelope.epoch, transcript_hash=bytes.fromhex(text(request["transcript"])))
            try:
                _ = device.decrypt_message(retargeted, envelope)
            except InvalidTag:
                pass
            else:
                raise AssertionError("Old epoch secrets authenticated the new-epoch message.")
            return {}
        raise ValueError(f"Unexpected interoperability operation: {operation}")


if __name__ == "__main__":
    peers = PythonPeers()
    for line in sys.stdin:
        print(dumps(peers.dispatch(document(json_object(line.encode())))), flush=True)
