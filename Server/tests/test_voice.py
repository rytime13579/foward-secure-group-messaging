from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe
from threading import Barrier
from time import monotonic, sleep
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest
from pydantic import TypeAdapter
from sqlalchemy import Engine, delete, select
from sqlalchemy.orm import Session

from Server.core.config import get_voice_settings
from Server.main import app
from Server.models import (
    BrowserDevice, BrowserSession, ChatGroup, GroupAccountMember, VoiceCall, VoiceDismissal,
    VoiceParticipant, VoiceRequestWindow,
)
from Server.models.api_credential import digest_api_token
from Server.schemas.group_roster import GroupRoster
from Server.schemas.voice import ActiveCalls, VoicePeer
from Server.services import group_access, voice_maintenance
from Server.services.groups import store_epoch

from .test_browser_auth import HEADERS, ORIGIN, browser_settings as browser_settings
from .test_group_registration_and_epoch_roster import race
from .test_user_directory_and_key_packages import engine as engine
from .voice_support import Device, GROUP, Room, browser, freeze_minute, group, limits, room as room

OTHER = "/api/groups/other/calls"


@pytest.mark.parametrize("engine", ["sqlite", "postgres"], indirect=True)
def test_hostless_lifecycle_and_idempotency(room: Room, engine: Engine) -> None:
    c, a, b = room.client, room.alice, room.bob
    assert a.active(c) == []
    call = a.start(c)
    assert call == a.start(c)
    assert call.participation is not None and call.participation.username == "alice"
    assert call.participant_count == 1 and call.participant_limit == 20
    assert c.post(GROUP, headers=b.headers).status_code == 409
    for _ in range(2):
        assert b.post(c, call, "decline").status_code == 204
    assert b.active(c)[0].dismissed and not a.active(c)[0].dismissed
    original = b.join(c, call)
    assert b.join(c, call) == original and not b.active(c)[0].dismissed
    assert room.sibling.post(c, call, "join").status_code == 409
    assert c.post(OTHER, headers=room.sibling.headers).status_code == 409
    assert a.active(c, OTHER) == []
    path = f"/api/calls/{call.call_id}/participants"
    peers = TypeAdapter(list[VoicePeer]).validate_json(c.get(path, headers=room.carol.headers).content)
    assert {p.username for p in peers} == {"alice", "bob"}
    assert peers[1] == original
    assert b.leave(c, call, original).status_code == 204
    returned = b.join(c, call)
    assert returned.generation != original.generation
    assert b.leave(c, call, original).status_code == 204
    assert a.leave(c, call, call.participation).status_code == 204
    assert b.active(c)[0].participant_count == 1
    assert room.carol.active(c)[0].creator_device_id == a.device_id
    for _ in range(2):
        assert b.leave(c, call, returned).status_code == 204
    assert b.active(c) == []
    assert b.post(c, call, "join").status_code == 409
    assert c.get(path, headers=a.headers).status_code == 409
    with Session(engine) as db:
        assert not db.get_one(VoiceCall, call.call_id).active
        assert db.scalar(select(VoiceParticipant)) is None
        assert db.scalar(select(VoiceDismissal)) is None
    assert b.start(c).call_id != call.call_id


def test_client_limits_and_eligible_roster_bindings(room: Room, monkeypatch: pytest.MonkeyPatch) -> None:
    limits(monkeypatch, reconnect_seconds=16, frame_bytes=8192, max_calls_per_group=3)
    c, a, b = room.client, room.alice, room.bob
    active = ActiveCalls.model_validate_json(c.get(GROUP + "/active", headers=a.headers).content)
    assert active.call_limit == 3
    assert active.limits.frame_bytes == 8192 and active.limits.reconnect_seconds == 16
    path = "/api/groups/lounge/roster"
    assert "signing_public_key_b64" not in c.get(path, headers=b.headers).text
    for device in (room.outsider, room.unapproved, room.pending):
        assert c.get(path + "?voice=true", headers=device.headers).status_code == 403
    roster = GroupRoster.model_validate_json(c.get(path + "?voice=true", headers=b.headers).content)
    keys = {m.device_id: (m.account_id, m.signing_public_key_b64) for m in roster.members if m.signing_public_key_b64}
    assert keys == {d.device_id: (d.account_id, d.security.signing_public_key) for d in (a, b, room.carol, room.sibling)}


def test_session_approval_membership_roster_and_request_guards(room: Room, engine: Engine) -> None:
    c, a, b = room.client, room.alice, room.bob
    assert c.post(GROUP, headers=HEADERS).status_code == 401
    assert c.get(GROUP + "/active", headers={"Authorization": "Bearer invalid"}).status_code == 401
    assert c.post(GROUP, headers=a.headers | {"X-Chat-CSRF": "0"}).status_code == 403
    assert c.post(GROUP, headers=a.headers | {"Origin": "https://unknown.test"}).status_code == 403
    call = a.start(c)
    for device in (room.outsider, room.unapproved, room.pending):
        assert c.get(GROUP + "/active", headers=device.headers).status_code == 403
        assert c.post(GROUP, headers=device.headers).status_code == 403
        for action in ("join", "decline", f"leave?generation={uuid4()}"):
            assert device.post(c, call, action).status_code == 404
        assert c.get(f"/api/calls/{call.call_id}/participants", headers=device.headers).status_code == 404
    with Session(engine) as db, db.begin():
        _ = db.execute(delete(GroupAccountMember).where(GroupAccountMember.account_id == b.account_id))
        db.get_one(BrowserSession, room.carol.session_id).expires_at = datetime.now(UTC) - timedelta(seconds=1)
        db.get_one(BrowserDevice, room.sibling.device_id).revoked_at = datetime.now(UTC)
    assert b.post(c, call, "join").status_code == 404
    assert room.carol.post(c, call, "join").status_code == 401
    assert room.sibling.post(c, call, "join").status_code == 401
    assert c.post(f"/api/calls/{uuid4()}/join", headers=a.headers).status_code == 404
    assert c.post("/api/calls/no/join", headers=a.headers).status_code == 422


def test_legacy_device_roster_and_session_ownership(room: Room, engine: Engine) -> None:
    c, a, b = room.client, room.alice, room.bob
    alternative = replace(a, session_id=uuid4(), token=token_urlsafe(32))
    with Session(engine) as db, db.begin():
        db.add(BrowserSession(
            session_id=alternative.session_id, device_id=a.device_id, account_id=a.account_id,
            token_digest=digest_api_token(alternative.token), expires_at=datetime.now(UTC) + timedelta(hours=1),
        ))
        db.add(ChatGroup(group_id="legacy", group_name="Legacy", founder_user_id=a.device_id, policy="legacy"))
        db.flush()
        store_epoch(db, "legacy", 0, [a.device_id, b.device_id, room.unapproved.device_id])
    path = "/api/groups/legacy/calls"
    roster = GroupRoster.model_validate_json(c.get("/api/groups/legacy/roster?voice=true", headers=a.headers).content)
    assert {m.account_id for m in roster.members if m.signing_public_key_b64} == {a.account_id, b.account_id}
    call = a.start(c, path)
    assert call.participation
    assert alternative.active(c, path)[0].participation is None
    assert alternative.post(c, call, "join").status_code == 409
    assert alternative.post(c, call, "turn-credentials").status_code == 403
    assert alternative.leave(c, call, call.participation).status_code == 204
    assert a.active(c, path)[0].participation == call.participation
    assert room.unapproved.post(c, call, "join").status_code == 404
    _ = b.join(c, call)
    with Session(engine) as db, db.begin():
        store_epoch(db, "legacy", 1, [a.device_id])
    assert b.post(c, call, "join").status_code == 404
    assert a.active(c, path)[0].participant_count == 1


@pytest.mark.parametrize("engine", ["sqlite", "postgres"], indirect=True)
def test_account_cleanup_and_device_revocation(room: Room, engine: Engine, monkeypatch: pytest.MonkeyPatch) -> None:
    limits(monkeypatch, max_devices_per_account=2)
    c, a, b = room.client, room.alice, room.bob
    call = a.start(c)
    _ = b.join(c, call)
    _ = room.sibling.join(c, call)
    with Session(engine) as db, db.begin():
        group_access.remove_account(db, db.get_one(ChatGroup, "lounge"),
                                    db.get_one(GroupAccountMember, ("lounge", b.account_id)))
    with Session(engine) as db:
        assert list(db.scalars(select(VoiceParticipant.device_id))) == [a.device_id]
    assert b.post(c, call, "join").status_code == 404
    assert c.delete(f"/api/browser/devices/{a.device_id}", headers=a.headers).status_code == 204
    with Session(engine) as db:
        assert db.get_one(VoiceCall, call.call_id).ended_at is not None
        assert db.scalar(select(VoiceParticipant)) is None
    assert c.get(GROUP + "/active", headers=a.headers).status_code == 401


@pytest.mark.parametrize("engine", ["sqlite", "postgres"], indirect=True)
def test_signout_ends_last_participation_and_rotation_preserves_it(room: Room, engine: Engine) -> None:
    c, a = room.client, room.alice
    call = a.start(c)
    with Session(engine) as db, db.begin():
        store_epoch(db, "lounge", 1, [a.device_id], message_count=7)
    assert a.active(c)[0].participation == call.participation
    assert c.post("/api/browser/signout", headers=a.headers).status_code == 204
    with Session(engine) as db:
        assert db.get_one(VoiceCall, call.call_id).ended_at is not None
        assert db.scalar(select(VoiceParticipant)) is None


def test_budgets_and_configurable_group_slots(room: Room, monkeypatch: pytest.MonkeyPatch) -> None:
    _ = freeze_minute(monkeypatch)
    limits(monkeypatch, max_calls_per_group=2, actions_per_minute=3)
    c, a, b = room.client, room.alice, room.bob
    first = a.start(c)
    second = b.start(c, GROUP + "?slot=2")
    assert [v.call_id for v in a.active(c)] == [first.call_id, second.call_id]
    assert c.post(GROUP + "?slot=3", headers=a.headers).status_code == 409
    response = c.post(GROUP, headers=a.headers)
    assert response.status_code == 429 and int(response.headers["Retry-After"]) > 0


def test_call_start_budget_across_groups_and_devices(room: Room, monkeypatch: pytest.MonkeyPatch) -> None:
    from Server.services import browser_auth

    at = freeze_minute(monkeypatch)
    limits(monkeypatch, starts_per_minute=1)
    c, b = room.client, room.bob
    call = b.start(c)
    assert call.participation is not None
    assert b.leave(c, call, call.participation).status_code == 204
    assert c.post(OTHER, headers=room.sibling.headers).status_code == 429
    assert room.sibling.active(c, OTHER) == []
    monkeypatch.setattr(browser_auth, "now", lambda: at + timedelta(seconds=60))
    assert room.sibling.start(c, OTHER).participant_count == 1


@pytest.mark.parametrize("engine", ["sqlite", "postgres"], indirect=True)
def test_stale_restart_expiry_and_bounded_history(room: Room, engine: Engine) -> None:
    c, a, b = room.client, room.alice, room.bob
    call = a.start(c)
    _ = b.join(c, call)
    with TestClient(app, base_url=ORIGIN) as restarted:
        assert b.active(restarted)[0].participant_count == 2
    now = datetime.now(UTC)
    with Session(engine) as db, db.begin():
        db.get_one(BrowserSession, b.session_id).expires_at = now - timedelta(seconds=1)
    voice_maintenance.sweep(now)
    assert a.active(c)[0].participant_count == 1
    voice_maintenance.sweep(now + timedelta(seconds=get_voice_settings().reconnect_seconds + 1))
    assert a.active(c) == []
    assert a.post(c, call, "join").status_code == 409
    voice_maintenance.sweep(now + timedelta(days=2))
    with Session(engine) as db:
        assert db.scalar(select(VoiceCall)) is None
        assert db.scalar(select(VoiceParticipant)) is None
        assert db.scalar(select(VoiceRequestWindow)) is None
    assert a.start(c).call_id != call.call_id


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_creation_join_capacity_and_final_departure_races(room: Room, monkeypatch: pytest.MonkeyPatch) -> None:
    limits(monkeypatch, max_participants=2)
    c, a, b, d = room.client, room.alice, room.bob, room.carol
    results = race(lambda i: c.post(GROUP, headers=(a, b)[i].headers))
    assert sorted(r.status_code for r in results) == [200, 409]
    creator, other = (a, b) if results[0].status_code == 200 else (b, a)
    call = creator.active(c)[0]
    assert call.participation is not None
    results = race(lambda i: (other, d)[i].post(c, call, "join"))
    assert sorted(r.status_code for r in results) == [200, 409]
    joined, loser = (other, d) if results[0].status_code == 200 else (d, other)
    assert creator.active(c)[0].participant_count == 2
    current = joined.join(c, call)
    assert joined.leave(c, call, current).status_code == 204
    owner = call.participation
    results = race(lambda i: creator.leave(c, call, owner) if i == 0 else loser.post(c, call, "join"))
    assert results[0].status_code == 204 and results[1].status_code in (200, 409)
    active = creator.active(c)
    assert ([v.participant_count for v in active] == ([1] if results[1].status_code == 200 else []))


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_default_twenty_device_capacity_under_load(room: Room, engine: Engine) -> None:
    with Session(engine) as db, db.begin():
        candidates = [browser(db, f"guest-{i}") for i in range(24)]
        group(db, "crowded", room.alice, *candidates)
    call = room.alice.start(room.client, "/api/groups/crowded/calls")
    gate = Barrier(len(candidates))

    def attempt(device: Device) -> int:
        _ = gate.wait(timeout=10)
        return device.post(room.client, call, "join").status_code

    with ThreadPoolExecutor(max_workers=len(candidates)) as pool:
        results = list(pool.map(attempt, candidates))
    assert results.count(200) == 19 and results.count(409) == 5
    roster = room.client.get(f"/api/calls/{call.call_id}/participants", headers=room.alice.headers)
    peers = TypeAdapter(list[VoicePeer]).validate_json(roster.content)
    assert len(peers) == len({peer.device_id for peer in peers}) == len({peer.generation for peer in peers}) == 20


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_simultaneous_sibling_admissions_across_groups(room: Room) -> None:
    c = room.client
    calls = room.alice.start(c), room.outsider.start(c, OTHER)
    results = race(lambda i: (room.bob, room.sibling)[i].post(c, calls[i], "join"))
    assert sorted(r.status_code for r in results) == [200, 409]
    assert sum(device.active(c, group)[0].participant_count
               for device, group in ((room.alice, GROUP), (room.outsider, OTHER))) == 3


def test_maintenance_expires_abandoned_call_without_client_traffic(
    room: Room, engine: Engine, monkeypatch: pytest.MonkeyPatch,
) -> None:
    call = room.alice.start(room.client)
    with Session(engine) as db, db.begin():
        lease = db.get_one(VoiceParticipant, room.alice.device_id)
        lease.last_activity_at = datetime.now(UTC) - timedelta(seconds=10)
        lease.expires_at = lease.last_activity_at + timedelta(seconds=5)
    limits(monkeypatch, cleanup_seconds=1)
    with TestClient(app, base_url=ORIGIN):
        deadline = monotonic() + 5
        while monotonic() < deadline:
            with Session(engine) as db:
                if db.get_one(VoiceCall, call.call_id).ended_at is not None:
                    assert db.scalar(select(VoiceParticipant)) is None
                    return
            sleep(0.1)
    pytest.fail("Abandoned voice lease survived background cleanup")


def test_maintenance_shutdown(monkeypatch: pytest.MonkeyPatch) -> None:
    from threading import Event

    started, stopped = Event(), Event()

    async def track_maintenance() -> None:
        import asyncio

        try:
            started.set()
            _ = await asyncio.Event().wait()
        finally:
            stopped.set()

    monkeypatch.setattr("Server.main.maintain", track_maintenance)
    with TestClient(app, base_url=ORIGIN):
        assert started.wait(2) and not stopped.is_set()
    assert stopped.is_set()
