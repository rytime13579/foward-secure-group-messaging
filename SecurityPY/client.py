"""Public security operations for a single client device."""

from dataclasses import dataclass, field
from threading import Lock
from typing import final

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .models.group_models.add_member_result import AddMemberResult
from .models.group_models.epoch_rotation_result import EpochRotationResult
from .models.group_models.group_policy import GroupPolicy
from .models.group_models.managed_group_state import ManagedGroupState
from .models.group_models.remove_member_result import RemoveMemberResult
from .models.key_models.key_package import PrivateKeyPackage, PublicKeyPackage
from .models.key_models.protocols.application_message import ApplicationMessage
from .models.key_models.protocols.commit import SignedCommit
from .models.key_models.protocols.welcome import Welcome, WelcomeContext
from .models._user import _User
from .voice import VoiceSignal, voice_signing_bytes
from ._services.group_services.group_service import _GroupService
from ._services.group_services.group_service_helpers.welcome_service import _WelcomeService
from ._services.group_services.key_services.key_package_service import TrustedIdentity, _generate_packages, _verify_package
from ._services.group_services.key_services.tree_key_service import _TreeKeyService
from ._services.message_services.message_service import _MessageService, MissingSenderGeneration

__all__ = [
    "ClientSecurity", "DecryptedMessage", "EncryptedMessage", "GeneratedKeyPackage",
    "MissingSenderGeneration", "StagedCommit", "TrustedIdentity",
]


@dataclass(frozen=True, slots=True)
class GeneratedKeyPackage:
    public_package: PublicKeyPackage
    private_package: PrivateKeyPackage = field(repr=False)


@dataclass(frozen=True, slots=True)
class EncryptedMessage:
    envelope: ApplicationMessage
    state: ManagedGroupState = field(repr=False)


@dataclass(frozen=True, slots=True)
class DecryptedMessage:
    sender_leaf_index: int
    plaintext: str = field(repr=False)
    state: ManagedGroupState = field(repr=False)


def _commit_base(group: ManagedGroupState) -> tuple[str, int, bytes, int, int, GroupPolicy]:
    return group.group_id, group.epoch, group.transcript_hash, group.own_leaf_index, group.epoch_message_count, group.policy


@final
class _StagedCommit:
    """A verified remote transition that can be merged once."""

    def __init__(self, group: ManagedGroupState, updated: ManagedGroupState) -> None:
        self._base = _commit_base(group)
        self._updated: ManagedGroupState | None = updated
        self._lock = Lock()

    def _consume(self, group: ManagedGroupState) -> ManagedGroupState:
        with self._lock:
            updated = self._updated
            if updated is None:
                raise ValueError("The staged Commit has already been merged.")
            if _commit_base(group) != self._base or (
                updated.group_id, updated.epoch, updated.own_leaf_index
            ) != (group.group_id, group.epoch + 1, group.own_leaf_index):
                raise ValueError("The staged Commit does not match the current group state.")
            self._updated = None
            return updated


type StagedCommit = _StagedCommit


class ClientSecurity:
    """Use a device identity to prepare protocol state for application persistence."""

    def __init__(self, user_id: str, display_name: str, signing_private_key: bytes) -> None:
        try:
            self._signing_key: Ed25519PrivateKey = Ed25519PrivateKey.from_private_bytes(signing_private_key)
        except ValueError:
            raise ValueError("The saved account signing key is invalid.") from None
        self._user_id: str = user_id
        self._display_name: str = display_name
        self._groups: _GroupService = _GroupService(_TreeKeyService())
        self._welcomes: _WelcomeService = _WelcomeService()
        self._messages: _MessageService = _MessageService()

    @property
    def signing_public_key(self) -> bytes:
        return self._signing_key.public_key().public_bytes_raw()

    def _user(self) -> _User:
        return _User(self._user_id, self._display_name, self._signing_key)

    def sign_voice_signal(self, signal: VoiceSignal) -> bytes:
        if signal.context.sender_device_id != self._user_id:
            raise ValueError("Cannot sign for a different device")
        return self._signing_key.sign(voice_signing_bytes(signal))

    def generate_key_packages(self, count: int = 1) -> list[GeneratedKeyPackage]:
        user = self._user()
        packages = _generate_packages(user, user.user_id.encode("utf-8"), count)
        return [GeneratedKeyPackage(package, user.private_packages[package.package_id]) for package in packages]

    @staticmethod
    def verify_key_package(package: PublicKeyPackage, expected_identity: TrustedIdentity) -> bool:
        """Verify a saved or received public package against a pinned identity."""
        return _verify_package(package, expected_identity)

    def create_group(self, group_id: str, title: str) -> ManagedGroupState:
        return self._groups._create_group(self._user(), title, group_id=group_id)  # pyright: ignore[reportPrivateUsage]

    def add_member(
        self, group: ManagedGroupState, key_package: PublicKeyPackage, expected_identity: TrustedIdentity,
    ) -> AddMemberResult:
        return self._groups._add_member(self._user(), group, key_package, expected_identity)  # pyright: ignore[reportPrivateUsage]

    def remove_member(self, group: ManagedGroupState, leaf_index: int | tuple[int, ...]) -> RemoveMemberResult:
        return self._groups._remove_member(self._user(), group, leaf_index)  # pyright: ignore[reportPrivateUsage]

    def rotate_epoch(self, group: ManagedGroupState) -> EpochRotationResult:
        return self._groups._rotate_epoch(self._user(), group)  # pyright: ignore[reportPrivateUsage]

    def _check_local_leaf(self, group: ManagedGroupState) -> None:
        if group.require_active_signing_key(group.own_leaf_index) != self.signing_public_key:
            raise ValueError("The group state does not belong to this device identity.")

    def process_commit(self, group: ManagedGroupState, commit: SignedCommit) -> StagedCommit:
        self._check_local_leaf(group)
        return _StagedCommit(group, self._groups._apply_commit(group, commit))  # pyright: ignore[reportPrivateUsage]

    def verify_removal(self, group: ManagedGroupState, commit: SignedCommit) -> None:
        """Verify the signed removal of this device without deriving new epoch secrets."""
        self._check_local_leaf(group)
        self._groups._verify_removal(group, commit)  # pyright: ignore[reportPrivateUsage]

    def merge_commit(self, group: ManagedGroupState, staged_commit: StagedCommit) -> ManagedGroupState:
        self._check_local_leaf(group)
        return staged_commit._consume(group)  # pyright: ignore[reportPrivateUsage]

    def join_group(
        self, welcome: Welcome, private_key_package: PrivateKeyPackage, expected_inviter: TrustedIdentity,
        *, expected: WelcomeContext | None = None,
    ) -> ManagedGroupState:
        return self._welcomes._open_welcome(self._user(), private_key_package, welcome, expected_inviter, expected)  # pyright: ignore[reportPrivateUsage]

    def encrypt_message(self, group: ManagedGroupState, plaintext: str) -> EncryptedMessage:
        state = group._copy_for_message()  # pyright: ignore[reportPrivateUsage]
        return EncryptedMessage(self._messages._encrypt(self._user(), state, plaintext), state)  # pyright: ignore[reportPrivateUsage]

    def decrypt_message(self, group: ManagedGroupState, envelope: ApplicationMessage) -> DecryptedMessage:
        self._check_local_leaf(group)
        state = group._copy_for_message()  # pyright: ignore[reportPrivateUsage]
        sender, plaintext = self._messages._decrypt_with_sender(state, envelope)  # pyright: ignore[reportPrivateUsage]
        return DecryptedMessage(sender, plaintext, state)
