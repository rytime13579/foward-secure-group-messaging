from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from pydantic import TypeAdapter
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from Server.main import app
from Server.models import BrowserDevice, BrowserLoginRequest
from Server.schemas.browser_identity import LoginRequestView
from Server.schemas.public_key_package import decode_binary, encode_binary
from Server.services import browser_auth

from .test_browser_auth import (
    ACCOUNT, HEADERS, ORIGIN, approval_proof, approve_signin, auth, bind, decide_login, exchange_proof,
    proof, read_session, start_login,
    browser_settings as browser_settings, engine as engine,
)

PATH = "/api/browser"
EXCHANGE = PATH + "/pending-login/exchange"


def test_signup_bootstrap_belongs_to_signup_session() -> None:
    with TestClient(app, base_url=ORIGIN) as root, TestClient(app, base_url=ORIGIN) as other:
        original = auth(root, "signup")
        password_only = auth(other, "signin")
        key = Ed25519PrivateKey.generate()
        response = other.post(PATH + "/device", headers=HEADERS, json=proof(key, password_only))
        assert response.status_code == 403 and "already approved browser" in response.text
        assert other.put(PATH + "/root-device", headers=HEADERS, json={"proof_b64": encode_binary(bytes(64))}).status_code == 403
        device = bind(root, Ed25519PrivateKey.generate(), original)
        assert root.get(PATH + "/devices").json() == [{
            "device_id": device, "group_approved": True, "is_root": True, "revoked": False,
            "browser_name": None, "os_name": None, "label": None,
        }]
        assert start_login(other, key, password_only).device_id is None


def test_pending_login_is_isolated_and_exchange_proves_the_exact_key_and_request(engine: Engine) -> None:
    with (
        TestClient(app, base_url=ORIGIN) as root,
        TestClient(app, base_url=ORIGIN, headers={"User-Agent": "Mozilla Android Firefox/132.0"}) as requester,
        TestClient(app, base_url=ORIGIN) as another,
        TestClient(app, base_url=ORIGIN) as stranger,
    ):
        root_key, key, other_key, stranger_key = (Ed25519PrivateKey.generate() for _ in range(4))
        root_id = bind(root, root_key, auth(root, "signup"))
        assert root.patch(f"{PATH}/devices/{root_id}", headers=HEADERS, json={"label": "Desk browser"}).status_code == 200
        _ = bind(stranger, stranger_key, auth(stranger, "signup", ACCOUNT | {"username": "different-account"}))
        pending = start_login(requester, key, auth(requester, "signin"))
        details = pending.pending_login
        assert details is not None and details.code is not None
        assert details.root_label == "Desk browser" and details.state == "pending"
        assert details.code.isdecimal() and len(details.code) == 6
        assert read_session(requester) == pending
        other = start_login(another, other_key, auth(another, "signin"))
        assert other.pending_login is not None
        response = root.get(PATH + "/login-requests")
        assert response.status_code == 200
        listing = TypeAdapter(list[LoginRequestView]).validate_json(response.content)
        first, second = listing
        assert (first.request_id, first.browser_name, first.os_name) == (details.request_id, "Firefox", "Android")
        assert second.request_id == other.pending_login.request_id
        assert first.created_at <= second.created_at <= browser_auth.now()
        assert '"code"' not in response.text
        assert decide_login(stranger, stranger_key, pending, "deny") == 404
        assert decide_login(root, stranger_key, pending, "deny") == 403
        for path in (
            "/api/users", "/api/groups", "/api/membership-inbox", PATH + "/devices", PATH + "/accounts",
            PATH + "/friends", PATH + "/discover?q=abc", PATH + "/friend-requests", PATH + "/login-requests",
            PATH + "/history/same-account/backup", PATH + "/history/same-account/entries",
        ):
            assert requester.get(path).status_code in (401, 403), path
        assert requester.post(PATH + "/session/renew", headers=HEADERS).status_code == 403
        assert requester.delete(f"{PATH}/pending-login/{other.pending_login.request_id}", headers=HEADERS).status_code == 404
        assert requester.post(PATH + "/device", headers=HEADERS, json=proof(root_key, pending)).status_code == 409
        assert root.put(f"{PATH}/devices/{details.request_id}/group-approval", headers=HEADERS,
                        json=approval_proof(root, root_key, str(details.request_id))).status_code == 404
        assert requester.post(EXCHANGE, headers=HEADERS, json=exchange_proof(key, pending)).status_code == 403
        assert decide_login(root, root_key, pending, "approve", details.code) == 204
        assert decide_login(root, root_key, pending, "approve", details.code) == 409
        assert decide_login(root, root_key, pending, "deny") == 409
        assert requester.post(EXCHANGE, headers=HEADERS, json=exchange_proof(other_key, pending)).status_code == 403
        assert requester.post(EXCHANGE, headers=HEADERS, json=exchange_proof(key, other)).status_code == 403
        assert another.post(EXCHANGE, headers=HEADERS, json=exchange_proof(key, pending)).status_code == 403
        assert requester.get("/api/groups").status_code == 403
        token = requester.cookies.get(browser_auth.COOKIE)
        assert token is not None
        response = requester.post(EXCHANGE, headers=HEADERS, json=exchange_proof(key, pending))
        assert response.status_code == 200, response.text
        device_id = read_session(requester).device_id
        assert device_id is not None and requester.cookies.get(browser_auth.COOKIE) != token
        assert requester.get("/api/groups").status_code == 200
        with TestClient(app, base_url=ORIGIN, cookies={browser_auth.COOKIE: token}) as stale:
            assert stale.post(EXCHANGE, headers=HEADERS, json=exchange_proof(key, pending)).status_code == 401
        with Session(engine) as db:
            assert db.get_one(BrowserDevice, device_id).group_approved
            assert db.get(BrowserLoginRequest, details.request_id) is None
        assert another.delete(f"{PATH}/pending-login/{other.pending_login.request_id}", headers=HEADERS).status_code == 204
        assert decide_login(root, root_key, other, "deny") == 404
        assert root.get(PATH + "/login-requests").json() == []


def test_code_attempt_limit_denial_and_expiry(engine: Engine) -> None:
    with TestClient(app, base_url=ORIGIN) as root, TestClient(app, base_url=ORIGIN) as requester:
        root_key, key = (Ed25519PrivateKey.generate() for _ in range(2))
        _ = bind(root, root_key, auth(root, "signup"))
        pending = start_login(requester, key, auth(requester, "signin"))
        details = pending.pending_login
        assert details is not None
        wrong = "000001" if details.code == "000000" else "000000"
        for status in (422, 422, 422, 422, 429):
            assert decide_login(root, root_key, pending, "approve", wrong) == status
        denied = read_session(requester).pending_login
        assert denied is not None and denied.state == "denied" and denied.code is None
        assert decide_login(root, root_key, pending, "deny") == 409
        assert requester.post(EXCHANGE, headers=HEADERS, json=exchange_proof(key, pending)).status_code == 403

        pending = start_login(requester, key, auth(requester, "signin"))
        assert decide_login(root, root_key, pending, "deny") == 204
        assert requester.post(EXCHANGE, headers=HEADERS, json=exchange_proof(key, pending)).status_code == 403

        pending = start_login(requester, key, auth(requester, "signin"))
        details = pending.pending_login
        assert details is not None
        with Session(engine) as db, db.begin():
            db.get_one(BrowserLoginRequest, details.request_id).expires_at = browser_auth.now() - timedelta(seconds=1)
        expired = read_session(requester).pending_login
        assert expired is not None and expired.state == "expired" and expired.code is None
        assert root.get(PATH + "/login-requests").json() == []
        assert decide_login(root, root_key, pending, "deny") == 410
        assert requester.post(EXCHANGE, headers=HEADERS, json=exchange_proof(key, pending)).status_code == 410

        pending = start_login(requester, key, auth(requester, "signin"))
        details = pending.pending_login
        assert details is not None and details.code is not None
        assert decide_login(root, root_key, pending, "approve", details.code) == 204
        with Session(engine) as db, db.begin():
            db.get_one(BrowserLoginRequest, details.request_id).expires_at = browser_auth.now() - timedelta(seconds=1)
        assert requester.post(EXCHANGE, headers=HEADERS, json=exchange_proof(key, pending)).status_code == 410


def test_non_root_and_revoked_root_cannot_decide_or_replace_root() -> None:
    with (
        TestClient(app, base_url=ORIGIN) as root,
        TestClient(app, base_url=ORIGIN) as trusted,
        TestClient(app, base_url=ORIGIN) as requester,
        TestClient(app, base_url=ORIGIN) as fresh,
    ):
        root_key, trusted_key, key = (Ed25519PrivateKey.generate() for _ in range(3))
        root_id = bind(root, root_key, auth(root, "signup"))
        trusted_id = approve_signin(root, root_key, trusted, trusted_key, auth(trusted, "signin"))
        pending = start_login(requester, key, auth(requester, "signin"))
        details = pending.pending_login
        assert details is not None and details.code is not None
        assert trusted.get(PATH + "/login-requests").json() == []
        assert decide_login(trusted, trusted_key, pending, "approve", details.code) == 403
        assert decide_login(root, root_key, pending, "approve", details.code) == 204
        old_session = read_session(root)
        token = root.cookies.get(browser_auth.COOKIE)
        assert token
        assert root.delete(f"{PATH}/devices/{root_id}", headers=HEADERS).status_code == 204
        root.cookies.set(browser_auth.COOKIE, token)
        assert decide_login(root, root_key, pending, "deny", session=old_session) == 401
        assert requester.post(EXCHANGE, headers=HEADERS, json=exchange_proof(key, pending)).status_code == 403
        assert bind(trusted, trusted_key, auth(trusted, "signin")) == trusted_id
        message = b"6200 browser root setup v1\x00" + decode_binary(read_session(trusted).device_challenge)
        assert trusted.put(PATH + "/root-device", headers=HEADERS,
                           json={"proof_b64": encode_binary(trusted_key.sign(message))}).status_code == 409
        response = fresh.post(PATH + "/device", headers=HEADERS, json=proof(key, auth(fresh, "signin")))
        assert response.status_code == 403 and "root device is unavailable" in response.text


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_competing_root_decisions_commit_exactly_one_outcome(engine: Engine) -> None:
    with TestClient(app, base_url=ORIGIN) as root, TestClient(app, base_url=ORIGIN) as requester:
        root_key, key = (Ed25519PrivateKey.generate() for _ in range(2))
        _ = bind(root, root_key, auth(root, "signup"))
        pending = start_login(requester, key, auth(requester, "signin"))
        details = pending.pending_login
        assert details is not None and details.code is not None
        code = details.code
        # Distinct root sessions exercise serialization on the account and request.
        with TestClient(app, base_url=ORIGIN) as root_tab:
            _ = bind(root_tab, root_key, auth(root_tab, "signin"))
            gate = Barrier(2)

            def compete(client: TestClient, decision: str, candidate: str | None = None) -> int:
                session = read_session(client)
                _ = gate.wait(timeout=5)
                return decide_login(client, root_key, pending, decision, candidate, session=session)

            with ThreadPoolExecutor(max_workers=2) as pool:
                approve = pool.submit(compete, root, "approve", code)
                deny = pool.submit(compete, root_tab, "deny")
                assert sorted((approve.result(), deny.result())) == [204, 409]
                expected = "approved" if approve.result() == 204 else "denied"
        with Session(engine) as db:
            assert db.scalar(select(BrowserLoginRequest.state)) == expected
        response = requester.post(EXCHANGE, headers=HEADERS, json=exchange_proof(key, pending))
        assert response.status_code == (200 if expected == "approved" else 403)
