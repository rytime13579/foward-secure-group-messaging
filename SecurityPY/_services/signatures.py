"""Apply the shared Ed25519 point validation policy to protocol signatures."""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from nacl.bindings import crypto_core_ed25519_is_valid_point


def verify_ed25519(key: bytes, signature: bytes, data: bytes) -> None:
    """Verify using canonical, nonidentity prime-order points for the key and signature."""
    public_key = Ed25519PublicKey.from_public_bytes(key)
    if (len(signature) != 64 or not crypto_core_ed25519_is_valid_point(key)
            or not crypto_core_ed25519_is_valid_point(signature[:32])):
        raise InvalidSignature("Invalid Ed25519 signature or point.")
    public_key.verify(signature, data)
