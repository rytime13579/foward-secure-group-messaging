from dataclasses import replace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from SecurityPY import ClientSecurity, ServerSecurity


def test_verify_key_package_binds_exact_user_id_and_pinned_signing_key() -> None:
    user_id = "caf\u00e9"
    device = ClientSecurity(user_id, "Cafe", Ed25519PrivateKey.generate().private_bytes_raw())
    signing_key = device.signing_public_key
    generated, = device.generate_key_packages()
    package = generated.public_package

    assert ServerSecurity.verify_key_package(
        package, expected_user_id=user_id, expected_signing_key=signing_key,
    )
    assert not ServerSecurity.verify_key_package(
        package, expected_user_id="cafe\u0301", expected_signing_key=signing_key,
    )
    assert not ServerSecurity.verify_key_package(
        package, expected_user_id=user_id, expected_signing_key=bytes(32),
    )
    assert not ServerSecurity.verify_key_package(
        replace(package, package_id=package.package_id + "-changed"),
        expected_user_id=user_id, expected_signing_key=signing_key,
    )


def test_rejects_noncanonical_and_unusable_x25519_keys_with_valid_signatures() -> None:
    key = Ed25519PrivateKey.generate()
    device = ClientSecurity("bob", "Bob", key.private_bytes_raw())
    generated, = device.generate_key_packages()
    package = generated.public_package
    noncanonical = bytes.fromhex("ed" + "ff" * 30 + "7f")
    for public in (bytes(31), bytes(32), noncanonical, package.leaf_public_key):
        unsigned = replace(package, init_public_key=public)
        signed = replace(unsigned, signature=key.sign(unsigned.serialize_unsigned()))
        assert not ServerSecurity.verify_key_package(
            signed, expected_user_id="bob", expected_signing_key=device.signing_public_key,
        )


def test_rejects_identity_signing_key_and_invalid_signature_point() -> None:
    device = ClientSecurity("bob", "Bob", Ed25519PrivateKey.generate().private_bytes_raw())
    generated, = device.generate_key_packages()
    package = generated.public_package
    identity = bytes([1]) + bytes(31)
    altered = replace(package, signature=identity + package.signature[32:])
    assert not ServerSecurity.verify_key_package(altered, expected_user_id="bob", expected_signing_key=device.signing_public_key)
    weak = replace(package, signing_public_key=identity, signature=identity + bytes(32))
    assert not ServerSecurity.verify_key_package(weak, expected_user_id="bob", expected_signing_key=identity)
