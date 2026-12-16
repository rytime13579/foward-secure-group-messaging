import base64
from datetime import UTC, datetime, timedelta
import hashlib
import hmac
from secrets import token_hex
from uuid import uuid4

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from Server.models import BrowserSession, ChatGroup, GroupAccountMember
from Server.schemas.voice import TurnCredentials
from Server.services import group_access, turn

from .test_browser_auth import HEADERS, browser_settings as browser_settings
from .test_user_directory_and_key_packages import engine as engine
from .voice_support import Room, freeze_minute, limits, room as room

ACTION = "turn-credentials"


@pytest.fixture
def secret(monkeypatch: pytest.MonkeyPatch) -> str:
    value = token_hex(32)
    monkeypatch.setenv("TURN_SHARED_SECRET", value)
    monkeypatch.setenv("TURN_HOST", "relay.example.test")
    monkeypatch.setenv("TURN_TLS_ENABLED", "true")
    turn.get_turn_settings.cache_clear()
    return value


@pytest.mark.parametrize("engine", ["sqlite", "postgres"], indirect=True)
def test_temporary_credentials_and_limits(room: Room, secret: str, monkeypatch: pytest.MonkeyPatch,
                                          caplog: pytest.LogCaptureFixture) -> None:
    at = freeze_minute(monkeypatch)
    limits(monkeypatch, credentials_per_minute=2)
    c, a = room.client, room.alice
    call = a.start(c)
    response = a.post(c, call, ACTION)
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    issued = TurnCredentials.model_validate_json(response.content)
    stun, relay = issued.ice_servers
    assert issued.ice_transport_policy == "all" and stun.urls == ["stun:relay.example.test:3478"]
    assert stun.credential is None and stun.username is None
    assert relay.urls == [
        "turn:relay.example.test:3478?transport=udp", "turn:relay.example.test:3478?transport=tcp",
        "turns:relay.example.test:5349?transport=tcp",
    ]
    assert relay.username and relay.credential
    expires, subject = relay.username.split(":")
    assert expires == str(int(issued.expires_at.timestamp()))
    assert int(issued.expires_at.timestamp()) == int(at.timestamp()) + 900
    assert issued.expires_at - issued.renew_at == timedelta(minutes=5)
    assert len(subject) == 32 and str(a.account_id) not in subject
    expected = base64.b64encode(hmac.new(secret.encode(), relay.username.encode(), hashlib.sha1).digest()).decode()
    assert relay.credential == expected
    assert secret not in response.text and secret not in caplog.text and relay.credential not in caplog.text
    assert relay.credential not in repr(issued) and secret not in repr(turn.get_turn_settings())
    renewal = TurnCredentials.model_validate_json(a.post(c, call, ACTION + "?relay_only=true").content)
    assert renewal.ice_transport_policy == "relay" and len(renewal.ice_servers) == 1
    assert renewal.ice_servers[0].urls == relay.urls
    assert call.participation is not None
    assert a.leave(c, call, call.participation).status_code == 204
    another = a.start(c)
    denied = a.post(c, another, ACTION)
    assert denied.status_code == 429 and denied.headers["retry-after"]


def test_renewal_preserves_quota_identity_and_changes_password(secret: str) -> None:
    settings = turn.get_turn_settings()
    assert settings is not None and secret not in repr(settings)
    at = datetime.now(UTC)
    account = uuid4()
    initial = turn.issue(settings, account, at, relay_only=True)
    renewed = turn.issue(settings, account, initial.renew_at, relay_only=True)
    old, new = initial.ice_servers[0], renewed.ice_servers[0]
    assert old.username and new.username and old.username.split(":")[1] == new.username.split(":")[1]
    assert old.credential != new.credential and renewed.expires_at > initial.expires_at


def test_only_active_authorized_participants_receive_credentials(room: Room, engine: Engine, secret: str) -> None:
    _ = secret
    a, b, c = room.alice, room.bob, room.client
    call = a.start(c)
    path = f"/api/calls/{call.call_id}/{ACTION}"
    assert c.post(path, headers=HEADERS).status_code == 401
    assert b.post(c, call, ACTION).status_code == 403
    for denied in (room.unapproved, room.outsider, room.pending):
        assert denied.post(c, call, ACTION).status_code == 404
    _ = b.join(c, call)
    assert room.sibling.post(c, call, ACTION).status_code == 403
    assert b.post(c, call, ACTION).status_code == 200
    with Session(engine) as db, db.begin():
        group_access.remove_account(db, db.get_one(ChatGroup, "lounge"),
                                    db.get_one(GroupAccountMember, ("lounge", b.account_id)))
    assert b.post(c, call, ACTION).status_code == 404
    _ = room.carol.join(c, call)
    with Session(engine) as db, db.begin():
        db.get_one(BrowserSession, room.carol.session_id).expires_at = datetime.now(UTC) - timedelta(seconds=1)
    assert room.carol.post(c, call, ACTION).status_code == 401
    assert call.participation is not None
    assert a.leave(c, call, call.participation).status_code == 204
    assert a.post(c, call, ACTION).status_code == 409
    another = a.start(c)
    assert c.delete(f"/api/browser/devices/{a.device_id}", headers=a.headers).status_code == 204
    assert a.post(c, another, ACTION).status_code == 401


@pytest.mark.parametrize("key,value", [
    ("TURN_SHARED_SECRET", ""), ("TURN_SHARED_SECRET", "invalid-value"), ("TURN_HOST", "bad.example/test"),
    ("TURN_PORT", "0"), ("TURN_CREDENTIAL_SECONDS", "0"), ("TURN_TLS_PORT", "99999"),
])
def test_disabled_and_malformed_configuration_fails_closed(
    room: Room, secret: str, key: str, value: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(key, value)
    turn.get_turn_settings.cache_clear()
    call = room.alice.start(room.client)
    result = room.alice.post(room.client, call, ACTION)
    assert result.status_code == 503 and secret not in result.text
    assert result.json() == {"detail": "TURN unavailable"}
