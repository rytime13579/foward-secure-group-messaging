from datetime import timedelta
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, generate_private_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from Server.main import app
from Server.models import BrowserLoginRequest
from Server.schemas.browser_identity import ApprovedLoginHistory, BrowserSessionView
from Server.schemas.public_key_package import decode_binary, encode_binary
from Server.services import browser_auth

from .test_browser_auth import (
    ACCOUNT, HEADERS, ORIGIN, approve_signin, auth, bind, decide_login, exchange_proof, proof, read_session,
    browser_settings as browser_settings, engine as engine,
)

PATH = "/api/browser"
TRANSFER = PATH + "/login-history"
EXCHANGE = PATH + "/pending-login/exchange"


def pairing_key() -> str:
    key = generate_private_key(SECP256R1()).public_key()
    return encode_binary(key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))


def start_transfer(client: TestClient, key: Ed25519PrivateKey, recipient: str) -> BrowserSessionView:
    session = auth(client, "signin")
    challenge = b"6200 browser device v1\x00" + decode_binary(session.device_challenge)
    payload = proof(key, session) | {"history_recipient_key": recipient}
    assert client.post(PATH + "/device", headers=HEADERS, json=payload).status_code == 403
    payload["proof_b64"] = encode_binary(key.sign(challenge + recipient.encode()))
    response = client.post(PATH + "/device", headers=HEADERS, json=payload)
    assert response.status_code == 200, response.text
    return BrowserSessionView.model_validate_json(response.content)


def approve_payload(root: TestClient, key: Ed25519PrivateKey, pending: BrowserSessionView, recipient: str,
                    history: dict[str, str] | str) -> tuple[str, dict[str, str | dict[str, str]]]:
    login = pending.pending_login
    assert login is not None and login.code is not None
    challenge = decode_binary(read_session(root).device_challenge)
    context = str(login.request_id) + "approve" + login.code + "history\x00" + recipient
    if isinstance(history, dict):
        context += history["public_key"] + history["ciphertext"]
    signature = encode_binary(key.sign(b"6200 browser login decision v1\x00" + challenge + context.encode()))
    return f"{PATH}/login-requests/{login.request_id}/decision", {
        "decision": "approve", "code": login.code, "history": history, "proof_b64": signature,
    }


def backup(root: TestClient) -> dict[str, str]:
    encrypted = encode_binary(b"c" * 64)
    assert root.put(f"{PATH}/history/{ACCOUNT['username']}/backup", headers=HEADERS, json={
        "expected_version": 0, "salt": encode_binary(b"s" * 16), "ciphertext": encrypted,
    }).status_code == 200
    return {"public_key": pairing_key(), "ciphertext": encrypted}


@pytest.mark.parametrize("engine", ["sqlite", "postgres"], indirect=True)
def test_approved_history_is_bound_to_the_claim_and_retries_until_acknowledged() -> None:
    with (
        TestClient(app, base_url=ORIGIN) as root,
        TestClient(app, base_url=ORIGIN) as recipient,
        TestClient(app, base_url=ORIGIN) as sibling,
    ):
        root_key, recipient_key, sibling_key = (Ed25519PrivateKey.generate() for _ in range(3))
        root_id = bind(root, root_key, auth(root, "signup"))
        _ = approve_signin(root, root_key, sibling, sibling_key, auth(sibling, "signin"))
        envelope = backup(root)
        target = pairing_key()
        pending = start_transfer(recipient, recipient_key, target)
        path, decision = approve_payload(root, root_key, pending, target, envelope)
        _, wrong_recipient = approve_payload(root, root_key, pending, pairing_key(), envelope)
        assert root.put(path, headers=HEADERS, json=wrong_recipient).status_code == 403
        assert root.put(path, headers=HEADERS, json=decision | {"history": envelope | {"ciphertext": encode_binary(b"x" * 64)}}).status_code == 403
        assert root.put(path, headers=HEADERS, json=decision).status_code == 204
        assert root.put(path, headers=HEADERS, json=decision).status_code == 409
        assert recipient.get(TRANSFER).status_code == 403
        assert recipient.post(EXCHANGE, headers=HEADERS, json=exchange_proof(sibling_key, pending)).status_code == 403
        assert recipient.post(EXCHANGE, headers=HEADERS, json=exchange_proof(recipient_key, pending)).status_code == 200
        transfer = recipient.get(TRANSFER)
        assert transfer.status_code == 200 and transfer.headers["Cache-Control"] == "no-store"
        delivered = ApprovedLoginHistory.model_validate_json(transfer.content)
        assert delivered.recipient_key == decode_binary(target)
        assert delivered.envelope is not None and delivered.envelope.model_dump(mode="json") == envelope
        ack = f"{TRANSFER}/{delivered.request_id}/ack"
        assert sibling.get(TRANSFER).json() is None
        assert sibling.put(ack, headers=HEADERS).status_code == 404
        assert recipient.put(f"{TRANSFER}/{uuid4()}/ack", headers=HEADERS).status_code == 404
        assert root.post(PATH + "/signout", headers=HEADERS).status_code == 204
        assert bind(root, root_key, auth(root, "signin")) == root_id
        assert recipient.post(PATH + "/session/renew", headers=HEADERS).status_code == 200
        assert recipient.get(TRANSFER).content == transfer.content
        assert recipient.put(ack, headers=HEADERS).status_code == 204
        assert recipient.get(TRANSFER).json() is None
        assert recipient.put(ack, headers=HEADERS).status_code == 404
        assert root.put(path, headers=HEADERS, json=decision).status_code == 404


@pytest.mark.parametrize("blocked", ["denied", "expired", "revoked recipient", "revoked root"])
def test_approved_history_is_withheld_if_authorization_ends(engine: Engine, blocked: str) -> None:
    with TestClient(app, base_url=ORIGIN) as root, TestClient(app, base_url=ORIGIN) as recipient:
        root_key, recipient_key = (Ed25519PrivateKey.generate() for _ in range(2))
        root_id = bind(root, root_key, auth(root, "signup"))
        envelope = backup(root)
        target = pairing_key()
        pending = start_transfer(recipient, recipient_key, target)
        login = pending.pending_login
        assert login is not None
        path, decision = approve_payload(root, root_key, pending, target, envelope)
        if blocked == "denied":
            assert decide_login(root, root_key, pending, "deny") == 204
            assert root.put(path, headers=HEADERS, json=decision).status_code == 409
            assert recipient.post(EXCHANGE, headers=HEADERS, json=exchange_proof(recipient_key, pending)).status_code == 403
            assert recipient.get(TRANSFER).status_code == 403
            return
        assert root.put(path, headers=HEADERS, json=decision).status_code == 204
        assert recipient.post(EXCHANGE, headers=HEADERS, json=exchange_proof(recipient_key, pending)).status_code == 200
        if blocked == "expired":
            with Session(engine) as db, db.begin():
                db.get_one(BrowserLoginRequest, login.request_id).expires_at = browser_auth.now() - timedelta(seconds=1)
            expected = 410
        else:
            device = root_id if blocked == "revoked root" else read_session(recipient).device_id
            assert root.delete(f"{PATH}/devices/{device}", headers=HEADERS).status_code == 204
            expected = 403 if blocked == "revoked root" else 401
        assert recipient.get(TRANSFER).status_code == expected
        assert recipient.put(f"{TRANSFER}/{login.request_id}/ack", headers=HEADERS).status_code == expected


def test_no_backup_has_a_distinct_acknowledged_result() -> None:
    with TestClient(app, base_url=ORIGIN) as root, TestClient(app, base_url=ORIGIN) as recipient:
        root_key, recipient_key = (Ed25519PrivateKey.generate() for _ in range(2))
        _ = bind(root, root_key, auth(root, "signup"))
        target = pairing_key()
        pending = start_transfer(recipient, recipient_key, target)
        path, mismatched = approve_payload(root, root_key, pending, target, {
            "public_key": pairing_key(), "ciphertext": encode_binary(b"c" * 64),
        })
        assert root.put(path, headers=HEADERS, json=mismatched).status_code == 409
        _, decision = approve_payload(root, root_key, pending, target, "no_backup")
        assert root.put(path, headers=HEADERS, json=decision).status_code == 204
        assert recipient.post(EXCHANGE, headers=HEADERS, json=exchange_proof(recipient_key, pending)).status_code == 200
        transfer = ApprovedLoginHistory.model_validate_json(recipient.get(TRANSFER).content)
        assert transfer.envelope is None
        assert recipient.put(f"{TRANSFER}/{transfer.request_id}/ack", headers=HEADERS).status_code == 204
        assert recipient.get(TRANSFER).json() is None
