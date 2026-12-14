from datetime import UTC, datetime, timedelta
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from starlette.websockets import WebSocketDisconnect
import pytest

from Server.main import app
from Server.models import BrowserDevice, BrowserSession, ChatGroup
from Server.services import browser_presence
from Server.services.browser_auth import COOKIE
from Server.services.groups import store_epoch

from .test_browser_auth import HEADERS, ORIGIN, approve_signin, auth, bind, browser_settings as browser_settings
from .test_user_directory_and_key_packages import engine as engine


@pytest.mark.parametrize("origin", [None, "https://elsewhere.test", ORIGIN])
def test_handshake_rejects_wrong_origin_or_unenrolled_sessions(origin: str | None) -> None:
    with TestClient(app, base_url=ORIGIN) as client:
        pending = auth(client, "signup")
        if origin != ORIGIN:
            _ = bind(client, Ed25519PrivateKey.generate(), pending)
        token = client.cookies.get(COOKIE)
        assert token is not None
        headers = {"Cookie": f"{COOKIE}={token}"}
        if origin is not None:
            headers["Origin"] = origin
        with pytest.raises(WebSocketDisconnect) as closed, client.websocket_connect("/api/browser/live", headers=headers):
            pytest.fail("Unauthorized WebSocket opened")
        assert closed.value.code == 1008
        assert client.post("/api/browser/signout", headers=HEADERS).status_code == 204


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_presence_preserves_continuity_across_tabs_and_expires_stale_sockets(engine: Engine) -> None:
    with TestClient(app, base_url=ORIGIN) as first, TestClient(app, base_url=ORIGIN) as second:
        root_key = Ed25519PrivateKey.generate()
        older = bind(first, root_key, auth(first, "signup"))
        younger = approve_signin(first, root_key, second, Ed25519PrivateKey.generate(), auth(second, "signin"))
        original, other_tab, peer = uuid4(), uuid4(), uuid4()
        start = datetime.now(UTC)

        with Session(engine) as db, db.begin():
            sessions = {session.device_id: session for session in db.scalars(select(BrowserSession))}
            db.add(ChatGroup(group_id="presence", group_name="Presence", founder_user_id=older, policy="equal-member"))
            db.flush()
            store_epoch(db, "presence", 0, [older, younger])
            assert browser_presence.connect(db, sessions[older], original, start)
            assert browser_presence.connect(db, sessions[younger], peer, start)
            assert browser_presence.connected_devices(db, "presence", 0, start) == [
                (device_id, start) for device_id in sorted([older, younger])
            ]

            assert browser_presence.connect(db, sessions[older], other_tab, start + timedelta(seconds=2))
            browser_presence.disconnect(db, older, original, start + timedelta(seconds=3))
            assert browser_presence.refresh(db, other_tab, start + timedelta(seconds=20))
            assert browser_presence.connected_devices(db, "presence", 0, start + timedelta(seconds=40)) == [(older, start)]
            assert not browser_presence.refresh(db, peer, start + timedelta(seconds=40))

            returned = start + timedelta(seconds=42)
            browser_presence.disconnect(db, older, other_tab, returned)
            assert browser_presence.connect(db, sessions[older], uuid4(), returned)
            assert browser_presence.connected_devices(db, "presence", 0, returned) == [(older, returned)]

        # Renewal immediately invalidates sockets authenticated with the old cookie.
        assert first.post("/api/browser/session/renew", headers=HEADERS).status_code == 200
        with Session(engine) as db, db.begin():
            assert browser_presence.connected_devices(db, "presence", 0, returned) == []
            session = db.scalars(select(BrowserSession).where(BrowserSession.device_id == older)).one()
            assert browser_presence.connect(db, session, uuid4(), returned)
            assert browser_presence.connected_devices(db, "presence", 0, returned) == [(older, returned)]
            db.get_one(BrowserDevice, older).revoked_at = returned
            assert browser_presence.connected_devices(db, "presence", 0, returned) == []
