"""Run the browser integration suite against a disposable HTTPS Compose deployment."""

import os
import sys
from collections.abc import Sequence
from base64 import b64encode
from hashlib import sha256
from http.client import HTTPSConnection
from pathlib import Path
from secrets import token_hex
from shutil import which
from socket import AF_INET, SOCK_STREAM, create_connection, socket
from ssl import create_default_context
from subprocess import CalledProcessError, TimeoutExpired, run
from tempfile import TemporaryDirectory
from typing import cast
from uuid import uuid4

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509 import load_der_x509_certificate

from run_all_tests import ROOT, compose
from Server.core.config import MEDIA_STORAGE_VARIABLES
from Server.services.media_storage import MediaStorage, MediaStorageError

BROWSER = ROOT / "BrowserClient"

LEGACY_BROWSER_FIXTURE = """
from uuid import uuid4
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from Server.core.database import get_session_factory
from Server.models import BrowserAccount, BrowserDevice, User
from Server.services.browser_auth import _password_hash

username = "migrated-root-browser"
device_id = "browser-" + "9" * 32
salt = bytes(16)
key = Ed25519PrivateKey.from_private_bytes(bytes(range(32))).public_key().public_bytes_raw()
account_id = uuid4()
with get_session_factory().begin() as db:
    db.add(BrowserAccount(account_id=account_id, username=username, password_salt=salt,
                          password_hash=_password_hash("test-only long passphrase", salt)))
    db.add(User(user_id=device_id, display_name=username, signing_public_key=key, websocket_url=""))
    db.flush()
    db.add(BrowserDevice(device_id=device_id, account_id=account_id, signing_public_key=key, group_approved=True))
"""


# The test Compose project has its own database and creates random attachment UUIDs.
MEDIA_FIXTURE_CLEANUP = """
import re
from sqlalchemy import select
from Server.core.config import get_media_storage_settings
from Server.core.database import get_session_factory
from Server.models import MediaAttachment
from Server.services.media_storage import get_media_storage, MediaStorageObjectMissing

settings = get_media_storage_settings()
labels = set(re.split(r"[.-]", settings.bucket)) if settings else set()
if not labels.intersection({"dev", "development", "test", "testing"}) or labels.intersection({"prod", "production"}):
    raise RuntimeError("Media test cleanup requires a development or testing bucket")
storage = get_media_storage()
assert storage is not None
with get_session_factory()() as db:
    for identifier, key in db.execute(select(MediaAttachment.attachment_id, MediaAttachment.storage_key)):
        if key != f"attachments/{identifier}":
            raise RuntimeError("Test attachment has an unexpected object key")
        for pending in storage.multipart_ids(key):
            storage.abort_multipart(key, pending)
        try:
            metadata = storage.metadata(key)
        except MediaStorageObjectMissing:
            continue
        if metadata.metadata.get("attachment-id") != str(identifier):
            raise RuntimeError("Test attachment object has an unexpected ownership marker")
        storage.delete(key)
        if storage.exists(key):
            raise RuntimeError("Media test object is still present after deletion")
"""


def verify_https(port: int, ca: Path) -> str:
    context = create_default_context(cafile=str(ca))
    for path in ("/", "/openapi.json"):
        connection = HTTPSConnection("localhost", port, context=context, timeout=10)
        try:
            connection.request("GET", path)
            with connection.getresponse() as response:
                if response.status != 200:
                    raise RuntimeError(f"Unexpected status {response.status} at {path}")
        finally:
            connection.close()
    # Chromium pins the test certificate key. Node's API calls use the test CA.
    with create_connection(("127.0.0.1", port), timeout=10) as connection:
        with context.wrap_socket(connection, server_hostname="localhost") as tls:
            certificate = tls.getpeercert(binary_form=True)
            if not certificate:
                raise RuntimeError("The HTTPS test deployment did not provide a certificate")
    key = load_der_x509_certificate(certificate).public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return b64encode(sha256(key).digest()).decode("ascii")


def test_port() -> int:
    with socket(AF_INET, SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return cast(tuple[str, int], listener.getsockname())[1]


def main(playwright_args: Sequence[str] = (), *, live_media: bool = False) -> int:
    npm = which("npm.cmd" if os.name == "nt" else "npm")
    if npm is None:
        raise RuntimeError("npm is required for live browser tests")
    port = test_port()
    project = f"group-chat-browser-tests-{uuid4().hex}"
    env = dict(
        os.environ, COMPOSE_PROJECT_NAME=project, POSTGRES_PASSWORD=token_hex(24), CHAT_APP_PASSWORD=token_hex(24),
        BROWSER_SITE="localhost", BROWSER_BIND_ADDRESS="127.0.0.1", BROWSER_HTTPS_PORT=str(port),
        SERVER_BROWSER_ORIGIN=f"https://localhost:{port}", SERVER_PUBLIC_SIGNUP_ENABLED="true",
        SERVER_BROWSER_SESSION_SECONDS="300" if live_media else "30",
    )
    for variable in MEDIA_STORAGE_VARIABLES.values():
        _ = env.pop(variable, None)
    _ = env.pop("BROWSER_CLIENT_TEST_MEDIA", None)
    _ = env.pop("BROWSER_CLIENT_TEST_MICROPHONE", None)
    if live_media:
        from Server.tests.media_server_integration import development_media_environment

        media_env, settings = development_media_environment()
        MediaStorage(settings).check_bucket()
        env.update(media_env)
        playwright_args = (*playwright_args, "--grep", "live Garage media")
    with TemporaryDirectory(prefix="group-chat-browser-tests-") as directory:
        env_file = Path(directory) / "test.env"
        env_file.touch()
        ca = Path(directory) / "root.crt"
        command = [
            "docker", "compose", "--project-directory", str(ROOT), "--env-file", str(env_file),
            "--project-name", project, "-f", str(ROOT / "compose.yaml"),
        ]
        primary_failure = ""
        browser_started = False
        try:
            _ = compose([*command, "up", "--build", "-d", "--wait", "--wait-timeout", "90"], env,
                        timeout=600, label="HTTPS Compose startup")
            for service, private_port in (("db", "5432"), ("api", "8000")):
                published = compose([*command, "ps", "--format", "{{.Ports}}", service], env,
                                    capture=True, label=f"HTTPS Compose {service} ports")
                if f"->{private_port}/" in published:
                    raise RuntimeError(f"The HTTPS deployment must keep {service} private")
            certificate = compose(
                [*command, "exec", "-T", "web", "cat", "/data/caddy/pki/authorities/local/root.crt"], env, capture=True,
                label="HTTPS Compose test CA",
            )
            _ = ca.write_text(certificate + "\n", encoding="ascii")
            fingerprint = verify_https(port, ca)
            _ = compose([*command, "exec", "-T", "api", "python", "-c", LEGACY_BROWSER_FIXTURE], env,
                        label="Seed a migrated approved browser")
            browser_env = {name: value for name, value in env.items() if name not in MEDIA_STORAGE_VARIABLES.values()}
            if live_media:
                browser_env["BROWSER_CLIENT_TEST_MEDIA"] = "1"
            browser_started = True
            result = run(
                [npm, "run", "test:auth", *(["--", *playwright_args] if playwright_args else [])], cwd=BROWSER, check=False,
                env=dict(browser_env, BROWSER_CLIENT_AUTH_URL=env["SERVER_BROWSER_ORIGIN"],
                         BROWSER_CLIENT_TEST_CERT_KEY=fingerprint, NODE_EXTRA_CA_CERTS=str(ca)),
            ).returncode
            if result:
                primary_failure = f"Playwright exited with status {result}"
        except (OSError, CalledProcessError, TimeoutExpired, RuntimeError) as error:
            primary_failure = f"{type(error).__name__}: {error}"
            raise
        finally:
            try:
                try:
                    if live_media and browser_started:
                        _ = compose([*command, "exec", "-T", "api", "python", "-c", MEDIA_FIXTURE_CLEANUP], env,
                                    timeout=60, label="Remove development media test objects")
                finally:
                    _ = compose([*command, "down", "--volumes"], env, timeout=60, label="HTTPS Compose cleanup")
            except (OSError, CalledProcessError, TimeoutExpired):
                if primary_failure:
                    print(f"Original HTTPS integration failure before cleanup: {primary_failure}",
                          file=sys.stderr, flush=True)
                raise
        return result


if __name__ == "__main__":
    try:
        arguments = sys.argv[1:]
        live = arguments[:1] == ["--live-media"]
        raise SystemExit(main(arguments[1:] if live else arguments, live_media=live))
    except (OSError, CalledProcessError, TimeoutExpired, RuntimeError, ValueError, MediaStorageError) as error:
        raise SystemExit(f"HTTPS browser integration failed: {error}") from None
