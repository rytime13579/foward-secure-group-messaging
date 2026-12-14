from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fastapi.testclient import TestClient
from pydantic import TypeAdapter
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from Server.main import app
from Server.models import BrowserAccount, BrowserSession, FriendRequest, Friendship, User
from Server.schemas.browser_identity import BrowserSessionView
from Server.schemas.people import DiscoveryResult, FriendRequestInbox, FriendView
from Server.schemas.public_key_package import encode_binary
from Server.services import browser_presence, people

from .legacy_groups import seed_legacy_group
from .test_browser_auth import ACCOUNT, HEADERS, ORIGIN, approve_signin, bind
from .test_browser_auth import browser_settings as browser_settings
from .test_browser_auth import engine as engine

REQUESTS = "/api/browser/friend-requests"
FRIENDS = "/api/browser/friends"
DISCOVER = "/api/browser/discover"


def sign_in(client: TestClient, username: str, *, signup: bool = False,
            key: Ed25519PrivateKey | None = None, root: tuple[TestClient, Ed25519PrivateKey] | None = None) -> str:
    response = client.post(
        "/api/browser/signup" if signup else "/api/browser/signin",
        headers=HEADERS, json=ACCOUNT | {"username": username},
    )
    assert response.status_code == (201 if signup else 200), response.text
    session = BrowserSessionView.model_validate_json(response.content)
    key = key or Ed25519PrivateKey.generate()
    return approve_signin(*root, client, key, session) if root else bind(client, key, session)


def discover(client: TestClient, term: str) -> list[DiscoveryResult]:
    response = client.get(DISCOVER, params={"q": term})
    assert response.status_code == 200, response.text
    assert response.headers["Cache-Control"] == "no-store"
    return TypeAdapter(list[DiscoveryResult]).validate_json(response.content)


def inbox(client: TestClient) -> FriendRequestInbox:
    response = client.get(REQUESTS)
    assert response.status_code == 200
    return FriendRequestInbox.model_validate_json(response.content)


def friends(client: TestClient) -> list[FriendView]:
    response = client.get(FRIENDS)
    assert response.status_code == 200
    return TypeAdapter(list[FriendView]).validate_json(response.content)


def send(client: TestClient, target: UUID) -> DiscoveryResult:
    response = client.post(REQUESTS, headers=HEADERS, json={"recipient_id": str(target)})
    assert response.status_code == 200, response.text
    return DiscoveryResult.model_validate_json(response.content)


def decide(client: TestClient, request_id: UUID, decision: str) -> int:
    return client.put(f"{REQUESTS}/{request_id}/decision", headers=HEADERS, json={"decision": decision}).status_code


def test_discovery_normalizes_usernames_and_keeps_protocol_directory(engine: Engine) -> None:
    with (
        TestClient(app, base_url=ORIGIN) as viewer,
        TestClient(app, base_url=ORIGIN) as peer,
        TestClient(app, base_url=ORIGIN) as anonymous,
    ):
        assert anonymous.get(DISCOVER, params={"q": "alpha"}).status_code == 401
        assert anonymous.get(REQUESTS).status_code == 401
        assert anonymous.get(FRIENDS).status_code == 401
        assert anonymous.post(REQUESTS, headers=HEADERS, json={"recipient_id": str(uuid4())}).status_code == 401
        assert decide(anonymous, uuid4(), "accept") == 401
        _ = sign_in(viewer, "  ALPHA-SELF  ", signup=True)
        peer_key = Ed25519PrivateKey.generate()
        peer_device = sign_in(peer, "Alpha_Peer", signup=True, key=peer_key)
        assert sign_in(peer, "  ALPHA_PEER ", key=peer_key) == peer_device
        with Session(engine) as db, db.begin():
            db.add(User(user_id="alpha-legacy", display_name="Alpha", signing_public_key=b"k" * 32, websocket_url=""))
        first, = discover(viewer, " \t@aLpHa_  ")
        assert (first.username, first.relationship) == ("alpha_peer", "none")
        assert discover(viewer, "alpha") == [first]
        assert discover(viewer, "alpha-self") == []
        assert discover(viewer, "username-missing") == []
        assert peer_device in viewer.get("/api/users").text
        assert "alpha-legacy" in viewer.get("/api/users").text
        assert viewer.get(DISCOVER, params={"q": "%"}).status_code == 422
        assert viewer.post(REQUESTS, json={"recipient_id": str(first.account_id)}).status_code == 403
        assert viewer.post(REQUESTS, headers=HEADERS, json={"recipient_id": str(uuid4())}).status_code == 404
        with Session(engine) as db:
            viewer_id = db.scalars(select(BrowserAccount.account_id).where(BrowserAccount.username == "alpha-self")).one()
        assert viewer.post(REQUESTS, headers=HEADERS, json={"recipient_id": str(viewer_id)}).status_code == 404


@pytest.mark.parametrize("engine", ["sqlite", "postgres"], indirect=True)
def test_inbox_decisions_require_recipient_and_decline_allows_new_request() -> None:
    with (
        TestClient(app, base_url=ORIGIN) as alice,
        TestClient(app, base_url=ORIGIN) as bob,
        TestClient(app, base_url=ORIGIN) as bob_other,
        TestClient(app, base_url=ORIGIN) as outsider,
    ):
        _ = sign_in(alice, "friend-alice", signup=True)
        bob_key = Ed25519PrivateKey.generate()
        bob_device = sign_in(bob, "friend-bob", signup=True, key=bob_key)
        assert sign_in(bob_other, "friend-bob", root=(bob, bob_key)) != bob_device
        _ = sign_in(outsider, "friend-outsider", signup=True)
        target, = discover(alice, "friend-bob")
        sender, = discover(bob, "friend-alice")
        assert send(alice, target.account_id).relationship == "sent"
        assert send(alice, target.account_id).relationship == "sent"
        assert send(bob, sender.account_id).relationship == "incoming"
        incoming, = inbox(bob_other).incoming
        assert inbox(bob).incoming == [incoming]
        assert inbox(alice).sent[0].request_id == incoming.request_id
        assert inbox(outsider) == FriendRequestInbox(incoming=[], sent=[])
        assert discover(bob_other, "friend-alice")[0].relationship == "incoming"
        assert decide(alice, incoming.request_id, "accept") == 404
        assert decide(outsider, incoming.request_id, "decline") == 404
        assert bob.put(f"{REQUESTS}/{incoming.request_id}/decision", json={"decision": "accept"}).status_code == 403
        assert decide(bob_other, incoming.request_id, "decline") == 204
        assert decide(bob, incoming.request_id, "decline") == 204
        assert decide(bob, incoming.request_id, "accept") == 409
        assert [row.status for row in inbox(alice).sent] == ["declined"]
        assert friends(alice) == friends(bob) == []
        assert discover(alice, "friend-bob")[0].relationship == "none"
        _ = send(alice, target.account_id)
        retry, = inbox(bob).incoming
        assert retry.request_id != incoming.request_id


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_crossed_sends_and_concurrent_acceptance_create_one_mutual_friendship(engine: Engine) -> None:
    with (
        TestClient(app, base_url=ORIGIN) as alice,
        TestClient(app, base_url=ORIGIN) as alice_other,
        TestClient(app, base_url=ORIGIN) as bob,
        TestClient(app, base_url=ORIGIN) as bob_other,
        ThreadPoolExecutor(max_workers=3) as pool,
    ):
        alice_key = Ed25519PrivateKey.generate()
        _ = sign_in(alice, "race-alice", signup=True, key=alice_key)
        _ = sign_in(alice_other, "race-alice", root=(alice, alice_key))
        bob_key = Ed25519PrivateKey.generate()
        _ = sign_in(bob, "race-bob", signup=True, key=bob_key)
        _ = sign_in(bob_other, "race-bob", root=(bob, bob_key))
        a, = discover(bob, "race-alice")
        b, = discover(alice, "race-bob")
        sends_start = Barrier(3, timeout=10)

        def simultaneous_send(client: TestClient, account_id: UUID) -> str:
            _ = sends_start.wait()
            return send(client, account_id).relationship

        first = pool.submit(simultaneous_send, alice, b.account_id)
        duplicate = pool.submit(simultaneous_send, alice_other, b.account_id)
        crossed = pool.submit(simultaneous_send, bob, a.account_id)
        first_state = first.result(timeout=15)
        assert duplicate.result(timeout=15) == first_state
        assert {first_state, crossed.result(timeout=15)} == {"incoming", "sent"}
        recipient, recipient_other = (alice, alice_other) if first_state == "incoming" else (bob, bob_other)
        pending, = inbox(recipient).incoming
        assert inbox(recipient_other).incoming == [pending]
        assert decide(recipient, uuid4(), "accept") == 404
        decisions_start = Barrier(2, timeout=10)

        def accept(client: TestClient) -> int:
            _ = decisions_start.wait()
            return decide(client, pending.request_id, "accept")

        decision = pool.submit(accept, recipient)
        retry = pool.submit(accept, recipient_other)
        assert decision.result(timeout=15) == retry.result(timeout=15) == 204
        assert decide(recipient, pending.request_id, "decline") == 409
        for client, expected in ((alice, b), (alice_other, b), (bob, a), (bob_other, a)):
            assert friends(client) == [FriendView(account_id=expected.account_id, username=expected.username,
                                                  online=False, invitable_group_ids=[])]
            mailbox = inbox(client)
            assert mailbox.incoming == []
            assert [item.status for item in mailbox.sent] == ([] if client in (recipient, recipient_other) else ["accepted"])
            assert discover(client, expected.username)[0].relationship == "friend"
            assert send(client, expected.account_id).relationship == "friend"
        with Session(engine) as db:
            assert db.scalar(select(func.count()).select_from(FriendRequest)) == 1
            assert db.scalar(select(func.count()).select_from(Friendship)) == 1


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_friend_invite_eligibility_and_presence_lease(engine: Engine, monkeypatch: pytest.MonkeyPatch) -> None:
    with (TestClient(app, base_url=ORIGIN) as alice, TestClient(app, base_url=ORIGIN) as bob,
          TestClient(app, base_url=ORIGIN) as bob_other, TestClient(app, base_url=ORIGIN) as outsider):
        alice_device = sign_in(alice, "presence-alice", signup=True)
        bob_key = Ed25519PrivateKey.generate()
        bob_device = sign_in(bob, "presence-bob", signup=True, key=bob_key)
        other_device = sign_in(bob_other, "presence-bob", root=(bob, bob_key))
        _ = sign_in(outsider, "presence-outsider", signup=True)
        bob_account, = discover(alice, "presence-bob")
        alice_account, = discover(bob, "presence-alice")
        group = "/api/groups/friend-eligible"
        assert alice.put(group, headers=HEADERS, json={
            "group_name": "Friend eligible", "policy": "equal-member",
            "founder_leaf_public_key": encode_binary(X25519PrivateKey.generate().public_key().public_bytes_raw()),
        }).status_code == 200
        path = f"{group}/invitations/friends/{bob_account.account_id}"
        legacy = "/api/groups/friend-legacy/invitations"
        seed_legacy_group("friend-legacy", alice_device, "Legacy")
        assert alice.post(path, headers=HEADERS).status_code == 403
        _ = send(alice, bob_account.account_id)
        assert alice.post(path, headers=HEADERS).status_code == 403
        assert decide(bob_other, inbox(bob).incoming[0].request_id, "accept") == 204
        assert friends(alice)[0].invitable_group_ids == ["friend-eligible"]
        assert friends(bob)[0].invitable_group_ids == []
        assert bob.post(f"{group}/invitations/friends/{alice_account.account_id}", headers=HEADERS).status_code == 403
        assert alice.post(f"{legacy}/friends/{bob_account.account_id}", headers=HEADERS).status_code == 403
        assert alice.post(path).status_code == 403
        result = alice.post(path, headers=HEADERS)
        assert result.status_code == 201, result.text
        assert alice.post(path, headers=HEADERS).json() == result.json()
        assert friends(alice)[0].invitable_group_ids == []
        assert alice.post(legacy, headers=HEADERS, json={"invitee_user_id": bob_device}).status_code == 201

        clock = [datetime.now(UTC)]
        monkeypatch.setattr(people, "now", lambda: clock[0])
        first_socket, second_socket = uuid4(), uuid4()
        with Session(engine) as db, db.begin():
            sessions = {session.device_id: session for session in db.scalars(select(BrowserSession))}
            assert browser_presence.connect(db, sessions[bob_device], first_socket, clock[0])
            assert browser_presence.connect(db, sessions[other_device], second_socket, clock[0])
        assert friends(alice)[0].online
        assert friends(outsider) == []
        assert "online" not in outsider.get(DISCOVER, params={"q": "presence-bob"}).json()[0]
        with Session(engine) as db, db.begin():
            browser_presence.disconnect(db, bob_device, first_socket, clock[0])
        assert friends(alice)[0].online
        clock[0] += timedelta(seconds=2 * browser_presence.HEARTBEAT_SECONDS + 6)
        assert not friends(alice)[0].online
        with Session(engine) as db, db.begin():
            session = db.scalars(select(BrowserSession).where(BrowserSession.device_id == other_device)).one()
            assert browser_presence.connect(db, session, uuid4(), clock[0])
        assert friends(alice)[0].online
