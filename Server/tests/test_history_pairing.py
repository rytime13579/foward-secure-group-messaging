from datetime import timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session
from starlette.websockets import WebSocketDisconnect

from Server.main import app
from Server.models import HistoryPairing
from Server.schemas.browser_identity import BrowserSessionView
from Server.schemas.history_pairing import PairingEnvelope, PairingView
from Server.schemas.public_key_package import encode_binary
from Server.services import browser_auth, history_pairing

from .test_browser_auth import ACCOUNT, HEADERS, ORIGIN, approve_signin, auth, bind, browser_settings as browser_settings
from .test_user_directory_and_key_packages import engine as engine

pytestmark = pytest.mark.parametrize("engine", ["postgres"], indirect=True)
BASE = "/api/browser/history-pairing"
PUBLIC = encode_binary(b"\x04" + bytes(64))
OPAQUE = {"public_key": PUBLIC, "ciphertext": encode_binary(bytes(48))}


def token(client: TestClient) -> str:
    cookie = client.cookies.get(browser_auth.COOKIE)
    assert cookie is not None
    return cookie


def socket_headers(client: TestClient, origin: str = ORIGIN) -> dict[str, str]:
    return {"Cookie": f"{browser_auth.COOKIE}={token(client)}", "Origin": origin}


def create(client: TestClient) -> PairingView:
    response = client.post(BASE, headers=HEADERS, json={"public_key": PUBLIC})
    assert response.status_code == 201
    return PairingView.model_validate_json(response.content)


def denied(client: TestClient, path: str, origin: str = ORIGIN) -> None:
    with pytest.raises(WebSocketDisconnect) as closed, client.websocket_connect(
        path + "/relay", headers=socket_headers(client, origin),
    ):
        pytest.fail("Unauthorized history pairing relay opened")
    assert closed.value.code == 1008


def test_pairing_rejects_cross_account_wrong_origin_and_replay(engine: Engine) -> None:
    with (
        TestClient(app, base_url=ORIGIN) as requester,
        TestClient(app, base_url=ORIGIN) as trusted,
        TestClient(app, base_url=ORIGIN) as outsider,
    ):
        pending = auth(requester, "signup")
        assert requester.post(BASE, headers=HEADERS, json={"public_key": PUBLIC}).status_code == 403
        root_key = Ed25519PrivateKey.generate()
        _ = bind(requester, root_key, pending)
        _ = approve_signin(requester, root_key, trusted, Ed25519PrivateKey.generate(), auth(trusted, "signin"))
        other = outsider.post("/api/browser/signup", headers=HEADERS, json=ACCOUNT | {"username": "other-pairing"})
        assert other.status_code == 201
        _ = bind(outsider, Ed25519PrivateKey.generate(), BrowserSessionView.model_validate_json(other.content))
        pairing = create(requester)
        path = f"{BASE}/{pairing.pairing_id}"
        assert requester.get(path).status_code == 404
        assert outsider.get(path).status_code == 404
        denied(outsider, path)
        denied(trusted, path, "https://other.test")
        assert PairingView.model_validate_json(trusted.get(path).content) == pairing

        with trusted.websocket_connect(path + "/relay", headers=socket_headers(trusted)) as relay:
            relay.send_json(OPAQUE)
            assert relay.receive_text() == "approved"
        denied(trusted, path)
        with Session(engine) as db, db.begin():
            available, envelope = history_pairing.consume(db, token(requester), pairing.pairing_id)
            assert available and envelope == PairingEnvelope.model_validate(OPAQUE)
        assert trusted.get(path).status_code == 404
        denied(requester, path)
        denied(trusted, path)


def test_pairing_rejects_expired_and_revoked_requests(engine: Engine) -> None:
    with TestClient(app, base_url=ORIGIN) as requester, TestClient(app, base_url=ORIGIN) as trusted:
        root_key = Ed25519PrivateKey.generate()
        _ = bind(requester, root_key, auth(requester, "signup"))
        device = approve_signin(requester, root_key, trusted, Ed25519PrivateKey.generate(), auth(trusted, "signin"))
        expired = create(requester)
        with Session(engine) as db, db.begin():
            db.get_one(HistoryPairing, expired.pairing_id).expires_at = browser_auth.now() - timedelta(seconds=1)
        expired_path = f"{BASE}/{expired.pairing_id}"
        assert trusted.get(expired_path).status_code == 404
        denied(trusted, expired_path)
        denied(requester, expired_path)

        pairing = create(requester)
        path = f"{BASE}/{pairing.pairing_id}"
        with trusted.websocket_connect(path + "/relay", headers=socket_headers(trusted)) as relay:
            relay.send_json(OPAQUE)
            assert relay.receive_text() == "approved"
        assert requester.delete(f"/api/browser/devices/{device}", headers=HEADERS).status_code == 204
        denied(trusted, path)
        with Session(engine) as db, db.begin():
            assert history_pairing.consume(db, token(requester), pairing.pairing_id) == (False, None)
        denied(requester, path)
