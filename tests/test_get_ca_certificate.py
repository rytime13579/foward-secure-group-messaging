from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
import subprocess

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
import pytest

import get_ca_certificate as utility

CONTAINER = b"0123456789ab"


def _docker_path(_: str) -> str:
    return "/fake Docker/docker"


def _missing_path(_: str) -> None:
    return None


def certificate(*, ca: bool | None = True, critical: bool = True, can_sign: bool = True,
                end: int = 30, different_signer: bool = False) -> x509.Certificate:
    now = datetime.now(UTC)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Synthetic test CA")])
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(days=60)).not_valid_after(now + timedelta(days=end)))
    if ca is not None:
        builder = builder.add_extension(x509.BasicConstraints(ca, None), critical=critical)
    builder = builder.add_extension(
        x509.KeyUsage(False, False, False, False, False, can_sign, False, False, False), critical=True,
    )
    return builder.sign(ec.generate_private_key(ec.SECP256R1()) if different_signer else key, hashes.SHA256())


@pytest.fixture
def root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    repo = tmp_path / "repository with spaces"
    repo.mkdir()
    monkeypatch.setattr(utility, "ROOT", repo)
    monkeypatch.setattr(utility, "which", _docker_path)
    return repo


def mock_docker(monkeypatch: pytest.MonkeyPatch, root: Path, responses: list[bytes | Exception]) -> list[list[str]]:
    calls: list[list[str]] = []

    def run(args: list[str], *, cwd: Path, capture_output: bool, check: bool,
            timeout: int) -> subprocess.CompletedProcess[bytes]:
        assert cwd == root and capture_output and check and timeout == utility.TIMEOUT_SECONDS
        calls.append(args)
        response = responses[len(calls) - 1]
        if isinstance(response, Exception):
            raise response
        return subprocess.CompletedProcess(args, 0, response, b"")

    monkeypatch.setattr(subprocess, "run", run)
    return calls


def test_retrieve_and_replace_from_outside_project(root: Path, monkeypatch: pytest.MonkeyPatch,
                                                   capsys: pytest.CaptureFixture[str]) -> None:
    old = root / utility.OUTPUT
    _ = old.write_bytes(b"previous certificate")
    cert = certificate()
    pem = cert.public_bytes(serialization.Encoding.PEM)
    monkeypatch.chdir(root.parent)
    calls = mock_docker(monkeypatch, root, [b"Compose", CONTAINER + b"\n", b"", pem])
    assert utility.main() == 0
    assert old.read_bytes() == pem
    assert not list(root.glob("*.tmp"))
    docker = "/fake Docker/docker"
    assert calls == [
        [docker, "compose", "version"],
        [docker, "compose", "--project-directory", str(root), "--file", str(root / "compose.yaml"),
         "ps", "--status", "running", "--quiet", "web"],
        [docker, "exec", CONTAINER.decode(), "test", "-f", utility.CADDY_ROOT],
        [docker, "exec", CONTAINER.decode(), "cat", utility.CADDY_ROOT],
    ]
    result = capsys.readouterr()
    assert str(old) in result.out
    assert cert.not_valid_after_utc.isoformat() in result.out
    assert cert.fingerprint(hashes.SHA256()).hex(":").upper() in result.out
    assert not result.err


def test_missing_docker(root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(utility, "which", _missing_path)
    assert utility.main() == 1
    assert "Docker was not found" in capsys.readouterr().err
    assert not (root / utility.OUTPUT).exists()


def _failed() -> subprocess.CalledProcessError:
    return subprocess.CalledProcessError(1, ["docker"], stderr=b"diagnostic should not be echoed")


@pytest.mark.parametrize(("responses", "message"), [
    ([_failed()], "Docker Compose is unavailable"),
    ([b"", _failed()], "Could not query Compose"),
    ([b"", b""], "docker compose up -d --wait"),
    ([b"", CONTAINER + b"\n" + CONTAINER], "exactly one running Caddy container"),
    ([b"", CONTAINER, _failed()], "local root certificate is missing"),
    ([b"", CONTAINER, b"", _failed()], "Could not retrieve the public root certificate"),
    ([b"", CONTAINER, b"", subprocess.TimeoutExpired(["docker"], 30)], "command timed out"),
])
def test_subprocess_failure_preserves_output(root: Path, monkeypatch: pytest.MonkeyPatch,
                                             capsys: pytest.CaptureFixture[str],
                                             responses: list[bytes | Exception], message: str) -> None:
    existing = root / utility.OUTPUT
    _ = existing.write_bytes(b"previous certificate")
    calls = mock_docker(monkeypatch, root, responses)
    assert utility.main() == 1
    result = capsys.readouterr()
    assert message in result.err and "diagnostic should not be echoed" not in result.err
    assert not result.out
    assert existing.read_bytes() == b"previous certificate"
    assert len(calls) == len(responses)
    assert not list(root.glob("*.tmp"))


@pytest.mark.parametrize(("payload", "message"), [
    (lambda: b"invalid", "single PEM certificate"),
    (lambda: b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", "valid self-signed"),
    (lambda: certificate().public_bytes(serialization.Encoding.PEM) + b"unexpected", "single PEM certificate"),
    (lambda: certificate(end=-1).public_bytes(serialization.Encoding.PEM), "validity period"),
    (lambda: certificate(ca=None).public_bytes(serialization.Encoding.PEM), "missing CA Basic Constraints"),
    (lambda: certificate(ca=False).public_bytes(serialization.Encoding.PEM), "critical CA Basic Constraints"),
    (lambda: certificate(critical=False).public_bytes(serialization.Encoding.PEM), "critical CA Basic Constraints"),
    (lambda: certificate(can_sign=False).public_bytes(serialization.Encoding.PEM), "does not allow certificate signing"),
    (lambda: certificate(different_signer=True).public_bytes(serialization.Encoding.PEM), "valid self-signed"),
])
def test_invalid_certificate_preserves_output(root: Path, monkeypatch: pytest.MonkeyPatch,
                                              capsys: pytest.CaptureFixture[str], payload: Callable[[], bytes],
                                              message: str) -> None:
    existing = root / utility.OUTPUT
    _ = existing.write_bytes(b"previous certificate")
    _ = mock_docker(monkeypatch, root, [b"", CONTAINER, b"", payload()])
    assert utility.main() == 1
    assert message in capsys.readouterr().err
    assert existing.read_bytes() == b"previous certificate"


def test_atomic_replace_failure_removes_temporary_file(root: Path, monkeypatch: pytest.MonkeyPatch,
                                                        capsys: pytest.CaptureFixture[str]) -> None:
    destination = root / utility.OUTPUT
    _ = destination.write_bytes(b"previous certificate")
    pem = certificate().public_bytes(serialization.Encoding.PEM)
    _ = mock_docker(monkeypatch, root, [b"", CONTAINER, b"", pem])

    def fail(temporary: Path, target: Path) -> Path:
        assert temporary.parent == root and temporary.read_bytes() == pem and target == destination
        assert destination.read_bytes() == b"previous certificate"
        raise PermissionError("destination locked")

    monkeypatch.setattr(Path, "replace", fail)
    assert utility.main() == 1
    assert "destination locked" in capsys.readouterr().err
    assert destination.read_bytes() == b"previous certificate"
    assert not list(root.glob("*.tmp"))
