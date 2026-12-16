"""Disposable, loopback-only Compose environment shared by TURN and reset checks."""

from collections.abc import Generator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
import os
from pathlib import Path
from secrets import randbelow, token_hex
from socket import AF_INET, SOCK_DGRAM, SOCK_STREAM, socket
import subprocess
from tempfile import TemporaryDirectory
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import SecretStr

from Server.services.turn import TurnSettings

ROOT = Path(__file__).resolve().parents[2]


def _port_range(count: int) -> int:
    for _ in range(40):
        start = 20000 + randbelow(24000)
        with ExitStack() as stack:
            try:
                for port in range(start, start + count):
                    for protocol in (SOCK_DGRAM, SOCK_STREAM):
                        listener = stack.enter_context(socket(AF_INET, protocol))
                        listener.bind(("127.0.0.1", port))
            except OSError:
                continue
            return start
    raise RuntimeError("No free loopback port range for the isolated relay")


def _tls(directory: Path) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    # Parent is a private temporary directory. Only this read-only subdirectory
    # is mounted for the image's unprivileged nobody user.
    directory.mkdir()
    directory.chmod(0o755)
    cert_path, key_path = directory / "fullchain.pem", directory / "privkey.pem"
    _ = cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    _ = key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
    cert_path.chmod(0o444)
    key_path.chmod(0o444)


@dataclass(frozen=True)
class VoiceStack:
    env: dict[str, str] = field(repr=False)
    env_file: Path
    name: str
    port: int
    tls: bool

    @property
    def settings(self) -> TurnSettings:
        return TurnSettings(shared_secret=SecretStr(self.env["TURN_SHARED_SECRET"]), host="localhost",
                            port=self.port, tls_port=self.port + 1, tls_enabled=self.tls, credential_seconds=900)

    @property
    def certificate(self) -> Path:
        return Path(self.env["TURN_TLS_DIRECTORY"]) / "fullchain.pem"

    def run(self, command: list[str], *, timeout: int = 90, failure: bool = False) -> str:
        result = subprocess.run(command, cwd=ROOT, env=self.env, timeout=timeout, text=True, capture_output=True)
        stream = result.stdout + result.stderr
        for name in ("TURN_SHARED_SECRET", "CHAT_APP_PASSWORD", "POSTGRES_PASSWORD"):
            if self.env[name] in stream:
                raise AssertionError("Compose output disclosed a credential")
        if (result.returncode != 0) != failure:
            raise AssertionError(f"Unexpected exit {result.returncode} for {command[0]} in {self.name}\n{stream[-2500:]}")
        return result.stdout

    def compose(self, *args: str, timeout: int = 90, failure: bool = False) -> str:
        return self.run([
            "docker", "compose", "--project-directory", str(ROOT), "--env-file", str(self.env_file),
            "--project-name", self.name, "-f", str(ROOT / "compose.yaml"), *args,
        ], timeout=timeout, failure=failure)


@contextmanager
def isolated_stack(*, tls: bool = False, allocations: int = 8) -> Generator[VoiceStack, None, None]:
    with TemporaryDirectory(prefix="group-chat-voice-") as private:
        env_file = Path(private) / "empty.env"
        env_file.touch()
        port = _port_range(allocations + 4)
        name = "group-chat-voice-" + uuid4().hex
        env = {k: v for k, v in os.environ.items() if not k.startswith(
            ("TURN_", "VOICE_", "MEDIA_", "BROWSER_", "SERVER_", "COMPOSE_")
        )}
        env.update(
            POSTGRES_PASSWORD=token_hex(32), CHAT_APP_PASSWORD=token_hex(32), COMPOSE_PROJECT_NAME=name,
            COMPOSE_PROFILES="voice", COMPOSE_DISABLE_ENV_FILE="1", TURN_SHARED_SECRET=token_hex(32),
            TURN_PORT=str(port), TURN_TLS_PORT=str(port + 1), TURN_MIN_PORT=str(port + 2), TURN_MAX_PORT=str(port + allocations + 1),
            TURN_TLS_ENABLED="true" if tls else "false", TURN_USER_QUOTA="3", TURN_TOTAL_QUOTA=str(allocations),
            SERVER_PUBLIC_SIGNUP_ENABLED="true", SERVER_BROWSER_ORIGIN=f"https://localhost:{port + allocations + 2}",
            BROWSER_HTTPS_PORT=str(port + allocations + 2), BROWSER_BIND_ADDRESS="127.0.0.1", TURN_BIND_ADDRESS="127.0.0.1",
        )
        if tls:
            tls_dir = Path(private) / "tls"
            _tls(tls_dir)
            env["TURN_TLS_DIRECTORY"] = str(tls_dir)
        project = VoiceStack(env, env_file, name, port, tls)
        try:
            _ = project.compose("config", "--quiet")
            yield project
        finally:
            _ = project.compose("down", "--volumes", "--remove-orphans")
