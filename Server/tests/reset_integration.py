"""Exercise the real reset command only against a newly created, isolated local stack."""

import ssl
import sys
from secrets import token_urlsafe
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from httpx2 import Client
from pydantic import SecretStr
from websockets.sync.client import connect
from websockets.typing import Origin, Subprotocol

from Server.schemas.browser_identity import BrowserSessionView
from Server.schemas.public_key_package import encode_binary
from Server.schemas.voice import ActiveCalls, CallView, TurnCredentials
from Server.schemas.voice_signal import Bind, Bound
from Server.services.browser_auth import COOKIE

from .client_account import ClientAccount
from .test_browser_auth import proof
from .turn_protocol import connection
from .voice_stack import ROOT, VoiceStack, isolated_stack


def _sql(stack: VoiceStack, statement: str) -> str:
    return stack.compose("exec", "-T", "db", "psql", "-U", "chat_demo_app", "-d", "chat_demo",
                         "-At", "-v", "ON_ERROR_STOP=1", "-c", statement).strip()


def _root(stack: VoiceStack) -> str:
    return stack.compose("exec", "-T", "web", "cat", "/data/caddy/pki/authorities/local/root.crt")


def _call(stack: VoiceStack, root: str, old_cookie: SecretStr | None = None) -> tuple[UUID, SecretStr]:
    origin = stack.env["SERVER_BROWSER_ORIGIN"]
    tls = ssl.create_default_context(cadata=root)
    headers = {"Origin": origin, "X-Chat-CSRF": "1"}
    with Client(base_url=origin, verify=tls, headers=headers, trust_env=False) as client:
        if old_cookie:
            previous = client.get("/api/browser/session", headers={"Cookie": old_cookie.get_secret_value()})
            assert previous.status_code == 401
        signup = client.post("/api/browser/signup", json={"username": "reset-user", "password": token_urlsafe(32)})
        assert signup.status_code == 201
        key = Ed25519PrivateKey.generate()
        bind = client.post("/api/browser/device", json=proof(key, BrowserSessionView.model_validate_json(signup.content)))
        assert bind.status_code == 200
        device = BrowserSessionView.model_validate_json(bind.content).device_id
        assert device and client.get("/api/browser/devices").status_code == 200
        token = client.cookies.get(COOKIE)
        assert token
        cookie = SecretStr(f"{COOKIE}={token}")

        state = ClientAccount(device, "Reset", key).security().create_group("reset-room", "Reset")
        group = "/api/groups/reset-room"
        create = client.put(group, json={
            "group_name": "Reset", "policy": "equal-member",
            "founder_leaf_public_key": encode_binary(state.ratchet_tree.get_leaf(0).public_key),
        })
        assert create.status_code == 200
        assert not ActiveCalls.model_validate_json(client.get(group + "/calls/active").content).calls
        started = client.post(group + "/calls")
        assert started.status_code == 200
        call = CallView.model_validate_json(started.content)
        assert call.participation and call.participation.device_id == device
        with connect(
            origin.replace("https:", "wss:") + "/api/browser/live", ssl=tls, origin=Origin(origin), proxy=None,
            additional_headers={"Cookie": cookie.get_secret_value()}, subprotocols=[Subprotocol("voice.v1")],
        ) as ws:
            assert ws.subprotocol == "voice.v1" and ws.recv(timeout=5) == "sync"
            ws.send(Bind(type="voice.bind", call_id=call.call_id, generation=call.participation.generation).model_dump_json())
            for _ in range(5):
                message = ws.recv(timeout=5)
                if message not in ("sync", "heartbeat"):
                    bound = Bound.model_validate_json(message)
                    assert bound.call_id == call.call_id and bound.participant.connected
                    break
            else:
                raise AssertionError("Did not receive voice.bound through the HTTPS proxy")
            response = client.post(f"/api/calls/{call.call_id}/turn-credentials")
            assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
            credentials = TurnCredentials.model_validate_json(response.content)
            with connection(stack.port) as peer:
                peer.bind()
                assert peer.allocate(credentials.ice_servers[-1])
                peer.refresh(0)
        return call.call_id, cookie


def test_disposable_voice_reset_and_restart() -> None:
    with isolated_stack(tls=True) as stack:
        # Guard the destructive subprocess separately from Compose fixture teardown.
        assert stack.name.startswith("group-chat-voice-") and stack.env["COMPOSE_PROJECT_NAME"] == stack.name
        assert stack.env_file.is_file() and not stack.env_file.read_bytes()
        assert stack.env["COMPOSE_DISABLE_ENV_FILE"] == "1"
        _ = stack.compose("up", "--build", "-d", "--wait", "--wait-timeout", "90", timeout=600)
        cert = stack.certificate.read_bytes()
        before = _root(stack)
        old_call, cookie = _call(stack, before)
        command = [sys.executable, str(ROOT / "reset_project.py"), "--env-file", str(stack.env_file), "--restart"]
        preview = stack.run(command)
        assert "Preview" in preview and "--volumes" in preview and "--profile voice" in preview and "--wait" in preview
        assert _sql(stack, "SELECT call_id FROM voice_participants") == str(old_call)
        assert _sql(stack, "SELECT credentials FROM voice_request_windows") == "1"

        result = stack.run([*command, "--yes"], timeout=600)
        assert "Docker data reset complete." in result
        assert stack.certificate.read_bytes() == cert
        assert _sql(stack, "SELECT version_num FROM alembic_version") == "0017_voice_calls"
        tables = ("browser_accounts", "browser_sessions", "browser_live_connections", "chat_groups",
                  "voice_calls", "voice_participants", "voice_dismissals", "voice_request_windows")
        counts = _sql(stack, " UNION ALL ".join(f"SELECT count(*) FROM {table}" for table in tables))
        assert counts.splitlines() == ["0"] * len(tables)
        after = _root(stack)
        assert before != after
        new_call, _ = _call(stack, after, cookie)
        assert old_call != new_call
        assert _sql(stack, "SELECT call_id FROM voice_participants") == str(new_call)
