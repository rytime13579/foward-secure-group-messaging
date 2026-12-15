from dataclasses import replace
from json import dumps
from typing import cast

import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag

from SecurityPY import ServerSecurity, decode_epoch_zero, encode_epoch_zero
from SecurityPY.models._user import _User
from SecurityPY._services.group_services.group_service_helpers.commit_codec import _encode_body, _encode_context
from SecurityPY._services.group_services.group_service_helpers.welcome_service import _WelcomeService
from SecurityPY._services.group_services.key_services.key_package_service import _generate_packages
from SecurityPY._services.group_services.key_services.tree_key_service import _TreeKeyService
from SecurityPY._services.message_services.message_service import MissingSenderGeneration

from .protocol_services import ProtocolGroups, ProtocolMessages

from .test_epoch_rotation import Chat, chat as chat, identity, managed, send


@pytest.mark.parametrize(("field", "malformed"), [("group_id", 42), ("title", None), ("epoch", 2**53), ("seed_hash", "群")])
def test_rejects_authenticated_welcome_with_malformed_metadata(
    monkeypatch: pytest.MonkeyPatch, field: str, malformed: object,
) -> None:
    groups = ProtocolGroups(_TreeKeyService())
    alice = _User("alice", "Alice")
    bob = _User("bob", "Bob")
    founder = groups.create_group(alice, "Group")
    package, = _generate_packages(bob, identity(bob).credential, 1)

    def encode(value: object) -> bytes:
        if isinstance(value, dict):
            value = {**cast(dict[str, object], value), field: malformed}
        return dumps(value, sort_keys=True, separators=(",", ":")).encode()

    monkeypatch.setattr(_WelcomeService, "_encode", staticmethod(encode))
    addition = groups.add_member(alice, founder, package, identity(bob))
    with pytest.raises(ValueError, match="Welcome"):
        _ = groups.accept_welcome(bob, addition.welcome, expected_inviter=identity(alice))
    assert package.package_id in bob.private_packages


def test_add_welcome_and_existing_member_commit() -> None:
    groups = ProtocolGroups(_TreeKeyService())
    messages = ProtocolMessages()
    alice, bob, charlie = [_User(name, name.title()) for name in ("alice", "bob", "charlie")]
    founder = groups.create_group(alice, "Lifecycle")
    bob_package, = _generate_packages(bob, identity(bob).credential, 1)
    first = groups.add_member(alice, founder, bob_package, identity(bob))
    joined = groups.accept_welcome(bob, first.welcome, expected_inviter=identity(alice))
    assert joined.epoch == first.state.epoch == 1
    assert joined.transcript_hash == first.state.transcript_hash
    assert joined.member_signing_keys == first.state.member_signing_keys == (
        identity(alice).signing_public_key, identity(bob).signing_public_key,
    )
    assert messages.decrypt(joined, messages.encrypt(alice, first.state, "first epoch")) == "first epoch"

    charlie_package, = _generate_packages(charlie, identity(charlie).credential, 1)
    second = groups.add_member(alice, first.state, charlie_package, identity(charlie))
    bob_state = groups.apply_commit(joined, second.commit)
    charlie_state = groups.accept_welcome(charlie, second.welcome, expected_inviter=identity(alice))
    pairs = [(alice, second.state), (bob, bob_state), (charlie, charlie_state)]
    roster = tuple(identity(peer).signing_public_key for peer, _ in pairs)
    for index, (_, state) in enumerate(pairs):
        assert state.epoch == 2
        assert state.own_leaf_index == index
        assert state.transcript_hash == second.state.transcript_hash
        assert state.member_signing_keys == roster
    for sender, sender_state in pairs:
        packet = messages.encrypt(sender, sender_state, sender.user_id)
        for recipient, recipient_state in pairs:
            if recipient is not sender:
                assert messages.decrypt(recipient_state, packet) == sender.user_id


def test_legacy_snapshot_and_commits_keep_original_policy() -> None:
    groups = ProtocolGroups(_TreeKeyService())
    alice, bob, charlie = [_User(name, name.title()) for name in ("alice", "bob", "charlie")]
    alice_identity = identity(alice)
    legacy = groups.create_group(alice, "Legacy", policy="legacy")
    snapshot = encode_epoch_zero(legacy)
    founder = decode_epoch_zero(snapshot, alice_identity.signing_public_key)
    assert founder.policy == "legacy" and encode_epoch_zero(founder) == snapshot

    bob_package, = _generate_packages(bob, identity(bob).credential, 1)
    first = groups.add_member(alice, founder, bob_package, identity(bob))
    joined = groups.accept_welcome(bob, first.welcome, expected_inviter=alice_identity)
    assert joined.policy == "legacy"
    assert first.state.transcript_hash == ServerSecurity.verify_commit(
        first.commit, policy="legacy", transcript_hash=founder.transcript_hash,
        expected_signing_key=alice_identity.signing_public_key,
    )
    assert ServerSecurity.verify_commit(
        first.commit, policy="equal-member", transcript_hash=founder.transcript_hash,
        expected_signing_key=alice_identity.signing_public_key,
    ) is None

    charlie_package, = _generate_packages(charlie, identity(charlie).credential, 1)
    second = groups.add_member(bob, joined, charlie_package, identity(charlie))
    current_alice = groups.apply_commit(first.state, second.commit)
    current_charlie = groups.accept_welcome(charlie, second.welcome, expected_inviter=identity(bob))
    assert current_charlie.policy == current_alice.policy == second.state.policy == "legacy"
    with pytest.raises(ValueError, match="Only the founder"):
        _ = groups.remove_member(bob, second.state, 0)
    with pytest.raises(ValueError, match="Only the founder"):
        _ = groups.rotate_epoch(bob, second.state)

    # A non-founder signature over the legacy context still lacks authority.
    unauthorized = groups.remove_member(bob, replace(second.state, policy="equal-member"), 0).commit
    body = _encode_body(_encode_context(current_charlie), unauthorized)
    signed = replace(unauthorized, signature=bob.signing_key.sign(body + unauthorized.confirmation_tag))
    with pytest.raises(ValueError, match="Only the founder"):
        _ = groups.apply_commit(current_charlie, signed)
    authorized = groups.remove_member(alice, current_alice, 1)
    assert groups.apply_commit(current_charlie, authorized.commit).member_signing_keys[1] is None


def test_ratchet_gaps_and_authentication_failures_preserve_progress(chat: Chat) -> None:
    _, messages, members, gid = chat
    alice, bob, charlie = members
    receiver = managed(bob, gid)
    first = messages.encrypt(alice, managed(alice, gid), "first")
    second = messages.encrypt(alice, managed(alice, gid), "second")
    third = messages.encrypt(charlie, managed(charlie, gid), "independent")

    with pytest.raises(MissingSenderGeneration):
        _ = messages.decrypt(receiver, second)
    assert receiver.get_sender_ratchet(0) is None
    assert messages.decrypt(receiver, third) == "independent"
    other_chain = receiver.get_sender_ratchet(2)
    assert other_chain is not None and other_chain.next_generation == 1

    tampered = replace(first, ciphertext=bytes([first.ciphertext[0] ^ 1]) + first.ciphertext[1:])
    with pytest.raises(InvalidTag):
        _ = messages.decrypt(receiver, tampered)
    assert receiver.get_sender_ratchet(0) is None

    # A valid AEAD envelope under a different pinned signing key fails signature verification.
    wrong_identity = replace(receiver, member_signing_keys=(
        identity(charlie).signing_public_key, *receiver.member_signing_keys[1:],
    ))
    with pytest.raises(InvalidSignature):
        _ = messages.decrypt(wrong_identity, first)
    assert receiver.get_sender_ratchet(0) is None
    assert messages.decrypt(receiver, first) == "first"
    assert messages.decrypt(receiver, second) == "second"
    chain = receiver.get_sender_ratchet(0)
    assert chain is not None and chain.next_generation == 2
    with pytest.raises(ValueError, match="replayed or out of order"):
        _ = messages.decrypt(receiver, first)
    assert receiver.get_sender_ratchet(0) is chain
    assert receiver.get_sender_ratchet(2) is other_chain


def test_remove_vacates_leaf_and_old_epoch_secrets_fail_authentication(chat: Chat) -> None:
    groups, messages, members, gid = chat
    alice, bob, charlie = members
    former = managed(charlie, gid)
    result = groups.remove_member(alice, managed(alice, gid), former.own_leaf_index)
    alice.groups[gid] = result.state
    bob.groups[gid] = groups.apply_commit(managed(bob, gid), result.commit)
    for remaining in (alice, bob):
        state = managed(remaining, gid)
        assert state.member_signing_keys[former.own_leaf_index] is None
        assert not state.ratchet_tree.get_leaf(former.own_leaf_index).public_key
        assert state.transcript_hash == result.state.transcript_hash
    with pytest.raises(ValueError, match="removed member"):
        _ = groups.apply_commit(former, result.commit)

    packet = send(messages, [alice, bob], gid, alice, "after removal")
    _ = send(messages, [alice, bob], gid, bob, "still a member")
    with pytest.raises(ValueError, match="epoch mismatch"):
        _ = messages.decrypt(former, packet)
    public_context_with_old_secrets = replace(
        former, epoch=result.state.epoch, transcript_hash=result.state.transcript_hash,
    )
    with pytest.raises(InvalidTag):
        _ = messages.decrypt(public_context_with_old_secrets, packet)


def test_exposed_identity_key_does_not_supply_group_secrets(chat: Chat) -> None:
    _, messages, members, gid = chat
    alice, bob, _ = members
    receiver = managed(bob, gid)
    packet = messages.encrypt(alice, managed(alice, gid), "private")
    identity_only = _User(bob.user_id, bob.display_name, bob.signing_key)
    assert not identity_only.groups and not identity_only.private_packages
    no_group_secrets = replace(receiver, _epoch_secrets=None, _private_tree_keys={}, _sender_ratchets={})
    with pytest.raises(ValueError, match="initialized managed group"):
        _ = messages.decrypt(no_group_secrets, packet)
    assert messages.decrypt(receiver, packet) == "private"


def test_retained_epoch_secrets_allow_same_epoch_history_decryption(chat: Chat) -> None:
    _, messages, members, gid = chat
    alice, bob, _ = members
    receiver = managed(bob, gid)
    packet = messages.encrypt(alice, managed(alice, gid), "already received")
    assert messages.decrypt(receiver, packet) == "already received"

    # Model exposure of full EpochSecrets and public context, with no saved chain or tree keys.
    # Full state compromise therefore lacks within-epoch forward secrecy for received messages.
    assert receiver.epoch_secrets is not None
    exposed = replace(receiver, _sender_ratchets={}, _private_tree_keys={})
    assert messages.decrypt(exposed, packet) == "already received"
