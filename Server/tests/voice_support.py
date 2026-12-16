"""Isolated browser identities for call and live signaling tests."""

from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from secrets import token_bytes, token_urlsafe
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from httpx2 import Response
import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from SecurityPY import ClientSecurity
from Server.core.config import get_voice_settings
from Server.main import app
from Server.models import BrowserAccount, BrowserDevice, BrowserSession, ChatGroup, GroupAccountMember, User
from Server.models.api_credential import digest_api_token
from Server.schemas.voice import ActiveCalls, CallView, VoicePeer
from Server.services import browser_auth
from Server.services.browser_auth import COOKIE
from Server.services.groups import store_epoch

from .test_browser_auth import HEADERS, ORIGIN

GROUP = "/api/groups/lounge/calls"


@dataclass(frozen=True)
class Device:
    account_id: UUID
    device_id: str
    session_id: UUID
    token: str = field(repr=False)
    security: ClientSecurity = field(repr=False)

    @property
    def headers(self) -> dict[str, str]:
        return HEADERS | {"Cookie": f"{COOKIE}={self.token}"}

    def start(self, client: TestClient, path: str = GROUP) -> CallView:
        response = client.post(path, headers=self.headers)
        assert response.status_code == 200, response.text
        assert response.headers["cache-control"] == "no-store"
        call = CallView.model_validate_json(response.content)
        assert call.participation is not None
        return call

    def active(self, client: TestClient, path: str = GROUP) -> list[CallView]:
        result = client.get(path + "/active", headers=self.headers)
        assert result.status_code == 200, result.text
        return ActiveCalls.model_validate_json(result.content).calls

    def join(self, client: TestClient, call: CallView) -> VoicePeer:
        response = self.post(client, call, "join")
        assert response.status_code == 200, response.text
        return VoicePeer.model_validate_json(response.content)

    def post(self, client: TestClient, call: CallView, action: str) -> Response:
        return client.post(f"/api/calls/{call.call_id}/{action}", headers=self.headers)

    def leave(self, client: TestClient, call: CallView, participant: VoicePeer) -> Response:
        return self.post(client, call, f"leave?generation={participant.generation}")


def browser(db: Session, name: str, *, account: UUID | None = None, approved: bool = True) -> Device:
    account_id = account or uuid4()
    if account is None:
        db.add(BrowserAccount(account_id=account_id, username=name, password_hash=token_bytes(64),
                              password_salt=token_bytes(16)))
    device_id = "browser-" + uuid4().hex
    security = ClientSecurity(device_id, name, token_bytes(32))
    db.add(User(user_id=device_id, display_name=name, websocket_url="", signing_public_key=security.signing_public_key))
    db.flush()
    db.add(BrowserDevice(account_id=account_id, device_id=device_id, signing_public_key=security.signing_public_key,
                         group_approved=approved, is_root=account is None and approved))
    db.flush()
    user = Device(account_id, device_id, uuid4(), token_urlsafe(32), security)
    db.add(BrowserSession(account_id=account_id, device_id=device_id, session_id=user.session_id,
                          token_digest=digest_api_token(user.token), expires_at=datetime.now(UTC) + timedelta(hours=1)))
    return user


def group(db: Session, name: str, *devices: Device) -> None:
    db.add(ChatGroup(group_id=name, group_name=name, policy="equal-member", founder_user_id=devices[0].device_id))
    db.flush()
    store_epoch(db, name, 0, [d.device_id for d in devices])
    for account_id in {d.account_id for d in devices}:
        db.add(GroupAccountMember(group_id=name, account_id=account_id))


@dataclass(frozen=True)
class Room:
    client: TestClient
    alice: Device
    bob: Device
    carol: Device
    sibling: Device
    outsider: Device
    unapproved: Device
    pending: Device


@pytest.fixture
def room(engine: Engine, browser_settings: None) -> Iterator[Room]:
    _ = browser_settings
    get_voice_settings.cache_clear()
    with Session(engine) as db, db.begin():
        alice, bob, carol, outsider = (browser(db, name) for name in ("alice", "bob", "carol", "outsider"))
        sibling = browser(db, "bob", account=bob.account_id)
        unapproved = browser(db, "carol", account=carol.account_id, approved=False)
        pending = browser(db, "alice", account=alice.account_id)
        group(db, "lounge", alice, bob, sibling, carol, unapproved)
        group(db, "other", alice, bob, sibling, outsider)
    try:
        with TestClient(app, base_url=ORIGIN) as client:
            yield Room(client, alice, bob, carol, sibling, outsider, unapproved, pending)
    finally:
        get_voice_settings.cache_clear()


def limits(monkeypatch: pytest.MonkeyPatch, **values: int) -> None:
    for name, value in values.items():
        monkeypatch.setenv(f"VOICE_{name.upper()}", str(value))
    get_voice_settings.cache_clear()


def freeze_minute(monkeypatch: pytest.MonkeyPatch) -> datetime:
    """Run budget assertions in the same UTC minute even at a window boundary."""
    at = browser_auth.now()
    monkeypatch.setattr(browser_auth, "now", lambda: at)
    return at
