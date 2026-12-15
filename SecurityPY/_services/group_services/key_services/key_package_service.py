from dataclasses import dataclass, replace
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

from ...signatures import verify_ed25519
from ....models.key_models.key_package import PrivateKeyPackage, PublicKeyPackage
from ....models._user import _User


"""Pair credential bytes with an Ed25519 public signing key obtained from a trusted
identity source. Package verification compares both fields with the advertised
package, and Welcome processing uses the expected inviter’s signing key to
authenticate the group snapshot."""
@dataclass(frozen=True)
class TrustedIdentity:
    """The credential and signing key obtained from a trusted identity source."""

    credential: bytes
    signing_public_key: bytes

__all__ = ["_generate_packages", "_verify_package", "_consume_package", "_replenish_packages"]


def _generate_packages(user: _User, credential: object, count: int) -> list[PublicKeyPackage]:
    """Create the requested count of packages for the user’s byte credential, store their private keys on the user, and return the signed public packages."""
    if type(count) is not int or not 0 <= count <= 2**53 - 1:
        raise ValueError("Package counts must be non-negative safe integers.")
    if not isinstance(credential, bytes):
        raise TypeError("Credential must be encoded as bytes.")

    signing_key: Ed25519PrivateKey = user.signing_key
    signing_public_key: bytes = signing_key.public_key().public_bytes_raw()
    public_packages: list[PublicKeyPackage] = []
    private_packages: dict[str, PrivateKeyPackage] = {}

    for _ in range(count):
        package_id: str = uuid4().hex
        init_key: X25519PrivateKey = X25519PrivateKey.generate()
        leaf_key: X25519PrivateKey = X25519PrivateKey.generate()

        unsigned: PublicKeyPackage = PublicKeyPackage(
            package_id=package_id,
            credential=credential,
            init_public_key=init_key.public_key().public_bytes_raw(),
            leaf_public_key=leaf_key.public_key().public_bytes_raw(),
            signing_public_key=signing_public_key,
        )
        signature: bytes = signing_key.sign(data=unsigned.serialize_unsigned())
        public_packages.append(replace(unsigned, signature=signature))

        private_packages[package_id] = PrivateKeyPackage(
            package_id=package_id,
            _init_private_key=init_key,
            _leaf_private_key=leaf_key,
        )

    user.private_packages.update(private_packages)
    return public_packages


def _verify_package(
    package: PublicKeyPackage, expected: TrustedIdentity
) -> bool:
    """Return whether the public package matches the expected identity and passes signature and encryption-key checks."""
    if (
        not package.package_id
        or package.credential != expected.credential
        or package.signing_public_key != expected.signing_public_key
        or package.init_public_key == package.leaf_public_key
    ):
        return False

    try:
        verify_ed25519(expected.signing_public_key, package.signature, package.serialize_unsigned())

        probe_key: X25519PrivateKey = X25519PrivateKey.generate()
        for raw_key in (package.init_public_key, package.leaf_public_key):
            # Require canonical X25519 encodings and reject unusable keys.
            if len(raw_key) != 32 or int.from_bytes(raw_key, "little") >= 2**255 - 19:
                return False
            _ = probe_key.exchange(X25519PublicKey.from_public_bytes(raw_key))
    except (InvalidSignature, ValueError, TypeError, OverflowError):
        return False

    return True


def _consume_package(user: _User, package_id: str) -> None:
    """Delete the private package identified by the package ID from the user’s local store and return None."""
    del user.private_packages[package_id]


def _replenish_packages(
    user: _User,
    credential: bytes,
    available_count: int,
    target_count: int,
) -> list[PublicKeyPackage]:
    """Use the user, credential and available count to return enough new public packages to reach the target count, storing their private counterparts locally."""
    if any(type(count) is not int or not 0 <= count <= 2**53 - 1 for count in (available_count, target_count)):
        raise ValueError("Package counts must be non-negative safe integers.")

    return _generate_packages(
        user, credential, max(0, target_count - available_count)
    )
