"""Retrieve and validate the public root CA used by the local HTTPS stack."""

from datetime import UTC, datetime
from pathlib import Path
import re
from shutil import which
import subprocess
import sys
from tempfile import NamedTemporaryFile

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.hashes import SHA256

ROOT = Path(__file__).resolve().parent
OUTPUT = "group-chat-local-ca.crt"
CADDY_SERVICE = "web"
CADDY_ROOT = "/data/caddy/pki/authorities/local/root.crt"
TIMEOUT_SECONDS = 30
PEM_CERTIFICATE = re.compile(
    rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----"
)


class RetrievalError(Exception):
    """An operation failed with a message safe to print."""


def _run(args: list[str], root: Path, failure: str) -> bytes:
    try:
        return subprocess.run(
            args, cwd=root, capture_output=True, check=True, timeout=TIMEOUT_SECONDS,
        ).stdout
    except subprocess.TimeoutExpired:
        raise RetrievalError(f"{failure} The command timed out after {TIMEOUT_SECONDS} seconds.") from None
    except (subprocess.CalledProcessError, OSError):
        raise RetrievalError(failure) from None


def _retrieve(root: Path) -> bytes:
    docker = which("docker")
    if docker is None:
        raise RetrievalError("Docker was not found. Install Docker and Docker Compose, then start Docker.")

    compose = [docker, "compose"]
    _ = _run([*compose, "version"], root, "Docker Compose is unavailable. Install the Docker Compose plugin.")
    container = _run(
        [*compose, "--project-directory", str(root), "--file", str(root / "compose.yaml"),
         "ps", "--status", "running", "--quiet", CADDY_SERVICE],
        root, "Could not query Compose. Check that Docker is running and that the Compose configuration is valid.",
    ).strip()
    if not container:
        raise RetrievalError(f"Caddy is stopped. Run 'docker compose up -d --wait' from {root} and retry.")
    if not re.fullmatch(rb"[a-f0-9]{12,64}", container):
        raise RetrievalError("Expected exactly one running Caddy container for the web service.")

    command = [docker, "exec", container.decode("ascii")]
    _ = _run(
        [*command, "test", "-f", CADDY_ROOT], root,
        "Caddy's local root certificate is missing or unreadable. Check the web service and local HTTPS configuration.",
    )
    return _run([*command, "cat", CADDY_ROOT], root, "Could not retrieve the public root certificate from Caddy.")


def _validate(data: bytes) -> x509.Certificate:
    if not PEM_CERTIFICATE.fullmatch(data.strip()):
        raise RetrievalError("Caddy did not return a single PEM certificate.")
    try:
        certificate = x509.load_pem_x509_certificate(data.strip())
        now = datetime.now(UTC)
        if not certificate.not_valid_before_utc <= now <= certificate.not_valid_after_utc:
            raise RetrievalError("The Caddy root certificate is outside its validity period.")
        constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints)
        if not constraints.critical or not constraints.value.ca:
            raise RetrievalError("The certificate needs a critical CA Basic Constraints extension.")
        try:
            usage = certificate.extensions.get_extension_for_class(x509.KeyUsage)
        except x509.ExtensionNotFound:
            pass
        else:
            if not usage.value.key_cert_sign:
                raise RetrievalError("The certificate's Key Usage does not allow certificate signing.")
        certificate.verify_directly_issued_by(certificate)
    except x509.ExtensionNotFound:
        raise RetrievalError("The certificate is missing CA Basic Constraints.") from None
    except (ValueError, x509.DuplicateExtension, InvalidSignature, UnsupportedAlgorithm):
        raise RetrievalError("Caddy did not return a valid self-signed root CA certificate.") from None
    return certificate


def _replace(destination: Path, data: bytes) -> None:
    temporary: Path | None = None
    try:
        with NamedTemporaryFile(dir=destination.parent, prefix=".group-chat-local-ca.", suffix=".tmp",
                                delete=False) as output:
            temporary = Path(output.name)
            _ = output.write(data)
        _ = temporary.replace(destination)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main() -> int:
    destination = ROOT / OUTPUT
    try:
        data = _retrieve(ROOT)
        certificate = _validate(data)
        expiry = certificate.not_valid_after_utc.isoformat()
        fingerprint = certificate.fingerprint(SHA256()).hex(":").upper()
        _replace(destination, data)
    except (RetrievalError, OSError) as error:
        print(f"Certificate retrieval failed. {error}", file=sys.stderr)
        return 1

    print(f"Saved the public Caddy root CA to {destination}")
    print(f"Expires {expiry}")
    print(f"SHA-256 fingerprint {fingerprint}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
