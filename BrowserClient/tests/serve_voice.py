"""Run real browser calls on a disposable local HTTPS, PostgreSQL and coturn stack."""

from collections.abc import Sequence
import json
from math import sin, tau
import os
from pathlib import Path
from shutil import which
from struct import pack
import subprocess
import sys
import wave

from BrowserClient.tests.serve_auth import BROWSER, verify_https
from Server.tests.voice_stack import ROOT, isolated_stack


# The same in-memory ciphertext store used by the attachment route tests.
# The application, database, session, signaling, media and relay are real.
TEST_API = """
import uvicorn
from Server.routes import attachments
from garage_double import GarageDouble
store = GarageDouble()
attachments.get_media_storage = lambda: store
uvicorn.run("Server.main:app", host="0.0.0.0", port=8000, proxy_headers=False,
            ws_max_size=65536, ws_max_queue=8, ws_per_message_deflate=False)
"""


def tone(path: Path) -> None:
    with wave.open(str(path), "wb") as sound:
        sound.setparams((1, 2, 48000, 0, "NONE", "uncompressed"))
        sound.writeframes(b"".join(pack("<h", int(8500 * sin(tau * 440 * i / 48000))) for i in range(48000)))


def main(args: Sequence[str]) -> int:
    npm = which("npm.cmd" if os.name == "nt" else "npm")
    if not npm:
        raise RuntimeError("npm is required for browser voice tests")
    with isolated_stack(allocations=32) as stack:
        directory = stack.env_file.parent
        microphone = directory / "test.wav"
        tone(microphone)
        # Allow a real scheduled renewal during a test. Multi-slot admission
        # is exercised explicitly. Keep all published ports on loopback.
        stack.env.update(SERVER_BROWSER_SESSION_SECONDS="240", VOICE_MAX_CALLS_PER_GROUP="2",
                         TURN_CREDENTIAL_SECONDS="60", TURN_USER_QUOTA="16")
        override = directory / "voice.json"
        _ = override.write_text(json.dumps({"services": {"api": {
            "volumes": [f"{ROOT / 'Server/tests/garage_double.py'}:/app/garage_double.py:ro"],
            "command": ["python", "-c", TEST_API],
        }}}), encoding="utf-8")
        print("Starting isolated HTTPS voice tests", flush=True)
        _ = stack.compose("-f", str(override), "up", "--build", "-d", "--wait", "--wait-timeout", "90", timeout=600)
        ca = directory / "root.crt"
        _ = ca.write_text(stack.compose("exec", "-T", "web", "cat", "/data/caddy/pki/authorities/local/root.crt"),
                          encoding="ascii")
        fingerprint = verify_https(int(stack.env["BROWSER_HTTPS_PORT"]), ca)
        browser_env = {k: v for k, v in os.environ.items() if not k.startswith(
            ("MEDIA_", "TURN_", "VOICE_", "SERVER_", "COMPOSE_", "BROWSER_CLIENT_TEST_")
        )}
        browser_env.update(BROWSER_CLIENT_AUTH_URL=stack.env["SERVER_BROWSER_ORIGIN"],
                           BROWSER_CLIENT_TEST_CERT_KEY=fingerprint, NODE_EXTRA_CA_CERTS=str(ca),
                           BROWSER_CLIENT_TEST_MICROPHONE=str(microphone))
        return subprocess.run([npm, "run", "test:auth", "--", *args], cwd=BROWSER, env=browser_env).returncode


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
