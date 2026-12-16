import asyncio
from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta
import json
from time import monotonic, time
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import Engine, delete, select
from sqlalchemy.orm import Session
from starlette.testclient import WebSocketTestSession
from starlette.websockets import WebSocketDisconnect

from SecurityPY import VoiceContext, VoiceSignal, voice_connection_id
from Server.core.config import get_settings, get_voice_settings
from Server.main import app
from Server.models import (
    BrowserLiveConnection, BrowserSession, ChatGroup, EpochMember, GroupAccountMember, GroupEpoch, VoiceCall,
    VoiceParticipant, VoiceRequestWindow,
)
from Server.routes.browser_live import VOICE_PROTOCOL
from Server.schemas.public_key_package import encode_binary
from Server.schemas.voice import CallNotice, CallView, DepartureNotice, PeerNotice, VoicePeer
from Server.schemas.voice_signal import Bound, OUTBOUND, Outbound, Rejected, SignedSignal, parse_frame
from Server.services import browser_presence, group_access, voice_maintenance, voice_signaling
from Server.services.browser_auth import COOKIE
from Server.services.live_updates import VoiceInbox

from .test_browser_auth import ORIGIN, browser_settings as browser_settings
from .test_user_directory_and_key_packages import engine as engine
from .voice_support import Device, Room, freeze_minute, limits, room as room

LIVE = "/api/browser/live"
SDP = (
    "v=0\r\no=- 123 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n"
    + "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\na=mid:0\r\n"
    + "a=ice-ufrag:abcd\r\na=ice-pwd:abcdefghijklmnopqrstuvwxyz\r\n"
    + "a=fingerprint:sha-256 " + ":".join(["AB"] * 32) + "\r\na=setup:actpass\r\na=rtpmap:111 opus/48000/2\r\n"
)
CANDIDATE = "candidate:123 1 udp 2130706431 192.0.2.1 3478 typ host generation 0 ufrag abcd"


def message(call: CallView, sender: VoicePeer, recipient: VoicePeer, seq: int,
            kind: str = "offer", negotiation: UUID | None = None) -> VoiceSignal:
    ctx = VoiceContext(
        call.group_id, str(call.call_id), str(sender.account_id), sender.device_id, str(sender.generation),
        str(recipient.account_id), recipient.device_id, str(recipient.generation),
        voice_connection_id(str(sender.generation), str(recipient.generation)),
    )
    payload: dict[str, str | int | None] = {}
    if kind in ("offer", "answer"):
        payload = {"sdp": SDP if kind == "offer" else SDP.replace("actpass", "active")}
    elif kind == "ice_candidate":
        payload = {"candidate": CANDIDATE, "sdpMid": "0", "sdpMLineIndex": 0, "usernameFragment": "abcd"}
    return VoiceSignal(1, "voice.signal." + kind, ctx, str(negotiation or uuid4()), seq, int(time()), payload)


def signed(device: Device, signal: VoiceSignal) -> str:
    return json.dumps({"signal": asdict(signal), "signature": encode_binary(device.security.sign_voice_signal(signal))})


def event(socket: WebSocketTestSession) -> Outbound:
    deadline = monotonic() + 5
    while monotonic() < deadline:
        body = socket.receive_text()
        if body not in {"sync", "heartbeat"}:
            return OUTBOUND.validate_json(body)
    pytest.fail("No voice event before deadline")


@contextmanager
def connect(client: TestClient, device: Device) -> Generator[WebSocketTestSession, None, None]:
    with client.websocket_connect(LIVE, headers=device.headers, subprotocols=[VOICE_PROTOCOL]) as socket:
        assert socket.accepted_subprotocol == VOICE_PROTOCOL
        assert socket.receive_text() == "sync"
        yield socket


def request_bind(socket: WebSocketTestSession, call: CallView, peer: VoicePeer) -> None:
    socket.send_json({"type": "voice.bind", "call_id": str(call.call_id), "generation": str(peer.generation)})


def bind(socket: WebSocketTestSession, call: CallView, peer: VoicePeer) -> VoicePeer:
    request_bind(socket, call, peer)
    response = event(socket)
    assert isinstance(response, Bound) and response.call_id == call.call_id and response.participant.connected
    return response.participant


@pytest.fixture
def live(room: Room, engine: Engine, monkeypatch: pytest.MonkeyPatch) -> Room:
    monkeypatch.setenv("SERVER_DATABASE_URL", engine.url.render_as_string(hide_password=False))
    monkeypatch.setattr(browser_presence, "HEARTBEAT_SECONDS", 1)
    get_settings.cache_clear()
    return room


def test_bounded_inbox_reassembles_and_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    limits(monkeypatch, queue_size=2)
    wake = asyncio.Event()
    inbox = VoiceInbox(wake)
    inbox.receive("0/2:part")
    assert not wake.is_set()
    inbox.receive("1/2:two")
    assert wake.is_set() and inbox.pop() == "parttwo" and inbox.used == 0
    for _ in range(3):
        inbox.put("x")
    assert inbox.overflow and not inbox.queue
    for bad in ("1/2:truncated", "0/8:missing", "bad", "0/1:" + "x" * 7501):
        inbox = VoiceInbox(wake)
        inbox.receive(bad)
        inbox.receive("0/1:another")
        assert inbox.overflow
    inbox = VoiceInbox(wake)
    inbox.put("x" * (512 * 1024 + 1))
    assert inbox.overflow
    get_voice_settings.cache_clear()


def test_only_valid_audio_sdp_and_typed_ice_are_accepted(room: Room) -> None:
    a, b, client = room.alice, room.bob, room.client
    call = a.start(client)
    assert call.participation is not None
    target = b.join(client, call)
    offer = message(call, call.participation, target, 1)
    candidate = message(call, call.participation, target, 2, "ice_candidate")
    assert isinstance(parse_frame(signed(a, offer)), SignedSignal)
    assert isinstance(parse_frame(signed(a, candidate)), SignedSignal)
    for valid in (
        CANDIDATE.replace("192.0.2.1", "2391f08d-551c-4040-858f-1bde7cc6731e.local"),
        CANDIDATE.replace("udp", "TCP").replace("192.0.2.1", "2001:db8::1") + " tcptype active",
        CANDIDATE.replace("host", "relay") + " raddr 0.0.0.0 rport 0 network-cost 50",
    ):
        trickle = replace(candidate, payload=candidate.payload | {"candidate": valid})
        assert isinstance(parse_frame(signed(a, trickle)), SignedSignal)
        inline = replace(offer, payload={"sdp": SDP + "a=" + valid + "\r\n"})
        assert isinstance(parse_frame(signed(a, inline)), SignedSignal)
    password = "a=ice-pwd:abcdefghijklmnopqrstuvwxyz\r\n"
    session_ice = SDP.replace(password, "").replace("m=audio", password + "m=audio")
    assert isinstance(parse_frame(signed(a, replace(offer, payload={"sdp": session_ice}))), SignedSignal)
    with pytest.raises(ValueError):
        _ = parse_frame(signed(a, replace(offer, type="voice.signal.answer")))
    for malformed in (
        SDP.replace("m=audio", "m=video"), SDP.replace("a=fingerprint:", "a=ignored:"),
        SDP.replace("AB:AB:", "00:"), SDP + "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
        SDP + "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n", SDP + "a=crypto:no\r\n", SDP.replace("TLS/", ""),
        SDP + "a=" + "x" * 33000, SDP.replace("actpass", "active"), SDP.replace("actpass", ""),
        SDP.replace("abcd", ""), SDP.replace(password, "a=ice-pwd:x\r\n"), SDP + password,
        SDP.replace("111", "999"), SDP.replace("t=0 0", "t=no"), SDP + "a=candidate:bad\r\n",
    ):
        with pytest.raises(ValueError):
            _ = parse_frame(signed(a, replace(offer, payload={"sdp": malformed})))
    for invalid in ("bytes", CANDIDATE + "\r\nm=video", CANDIDATE.replace("3478", "65536"),
                    CANDIDATE.replace("192.0.2.1", "invalid"), CANDIDATE.replace(" udp ", " media "),
                    CANDIDATE.replace("abcd", "other"), CANDIDATE.replace("udp", "tcp"),
                    CANDIDATE + " rport 70000", CANDIDATE + " raddr invalid", CANDIDATE + " generation 1"):
        with pytest.raises(ValueError):
            _ = parse_frame(signed(a, replace(candidate, payload=candidate.payload | {"candidate": invalid})))
    raw = signed(a, offer)
    for invalid in (raw.replace('"sequence": 1', '"sequence": true'), raw.replace('"context":', '"extra":1,"context":'),
                    raw.replace('"signal":', '"signal":null,"signal":'), raw.replace(offer.context.connection_id, "bad"),
                    raw.replace('"payload":', '"payload":null,"modified":'), "{}", "x" * 49153):
        with pytest.raises(ValueError):
            _ = parse_frame(invalid)


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_notifications_and_private_cross_worker_perfect_negotiation(live: Room, engine: Engine) -> None:
    c, a, b = live.client, live.alice, live.bob
    with (
        TestClient(app, base_url=ORIGIN) as other_worker,
        connect(c, a) as alice, connect(other_worker, b) as bob,
        connect(c, live.carol) as observer, connect(c, live.sibling) as sibling, connect(c, live.outsider) as outsider,
    ):
        call = a.start(c)
        assert call.participation is not None
        for socket in (alice, bob, sibling, observer):
            assert event(socket) == CallNotice(type="voice.call.started", group_id="lounge", call_id=call.call_id)
        owner = bind(alice, call, call.participation)
        joined = b.join(c, call)
        assert event(alice) == PeerNotice(type="voice.participant.joined", group_id="lounge",
                                         call_id=call.call_id, participant=joined)
        peer = bind(bob, call, joined)
        assert event(alice) == PeerNotice(type="voice.participant.ready", group_id="lounge",
                                         call_id=call.call_id, participant=peer)
        assert bind(bob, call, peer) == peer
        offer = message(call, owner, peer, 1)
        # Exercise several NOTIFY chunks, including a simultaneous reverse offer.
        offer = replace(offer, payload={"sdp": SDP + ("a=x-test:" + "z" * 200 + "\r\n") * 100})
        collision = message(call, peer, owner, 1)
        alice.send_text(signed(a, offer))
        bob.send_text(signed(b, collision))
        for socket, value in ((bob, offer), (alice, collision)):
            received = event(socket)
            assert isinstance(received, SignedSignal) and received.signal == value
        for index, kind in enumerate(("answer", "ice_candidate", "ice_complete", "restart", "offer"), 2):
            value = message(call, peer, owner, index, kind, UUID(offer.negotiation_id) if index < 5 else None)
            bob.send_text(signed(b, value))
            received = event(alice)
            assert isinstance(received, SignedSignal) and received.signal == value
        # An error on each nonparticipant socket is an ordered marker. There
        # must be no queued peer or signaling traffic in front of it.
        for socket in (observer, sibling, outsider):
            request_bind(socket, call, owner)
            assert event(socket) == Rejected(code="rejected")
        assert a.leave(c, call, owner).status_code == 204
        departure = DepartureNotice(type="voice.participant.left", call_id=call.call_id, group_id="lounge",
                                    device_id=a.device_id, generation=owner.generation)
        assert event(bob) == departure
        assert event(alice) == departure
        assert b.leave(c, call, peer).status_code == 204
        assert isinstance(event(bob), DepartureNotice)
        for socket in (alice, bob, observer, sibling):
            assert event(socket) == CallNotice(type="voice.call.ended", group_id="lounge", call_id=call.call_id)
        with Session(engine) as db:
            assert db.scalar(select(VoiceParticipant)) is None
            assert db.get_one(VoiceRequestWindow, b.account_id).signals == 6


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_malformed_frames_oversize_and_legacy_clients(live: Room) -> None:
    c = live.client
    with pytest.raises(WebSocketDisconnect) as rejected, connect(c, live.unapproved):
        pytest.fail("Unapproved voice socket")
    assert rejected.value.code == 1008
    with c.websocket_connect(LIVE, headers=live.alice.headers) as legacy:
        assert legacy.accepted_subprotocol is None
        assert legacy.receive_text() == "sync"
        legacy.send_text("{}")
        with pytest.raises(WebSocketDisconnect) as closed:
            _ = event(legacy)
        assert closed.value.code == 1008
    for body, code in ((b"binary", 1008), ("x" * 49153, 1009), ("{", 1008), ("[]", 1008)):
        with connect(c, live.alice) as alice:
            if isinstance(body, bytes):
                alice.send_bytes(body)
            else:
                alice.send_text(body)
            with pytest.raises(WebSocketDisconnect) as closed:
                _ = event(alice)
            assert closed.value.code == code


@contextmanager
def pair(live: Room) -> Generator[tuple[CallView, VoicePeer, VoicePeer, WebSocketTestSession, WebSocketTestSession],
                                 None, None]:
    c = live.client
    call = live.alice.start(c)
    assert call.participation is not None
    joined = live.bob.join(c, call)
    with connect(c, live.alice) as alice, connect(c, live.bob) as bob:
        owner = bind(alice, call, call.participation)
        peer = bind(bob, call, joined)
        assert isinstance(event(alice), PeerNotice)
        yield call, owner, peer, alice, bob


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_voice_subscription_limits_leave_sync_available(
    live: Room, engine: Engine, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ = freeze_minute(monkeypatch)
    limits(monkeypatch, sockets_per_worker=1, sockets_per_device=1, actions_per_minute=2)
    c, a, b = live.client, live.alice, live.bob
    with TestClient(app, base_url=ORIGIN) as other, connect(c, a):
        with pytest.raises(WebSocketDisconnect) as full, connect(c, b):
            pytest.fail("Exceeded worker capacity")
        assert full.value.code == 1013
        with pytest.raises(WebSocketDisconnect) as duplicate, connect(other, a):
            pytest.fail("Exceeded cross-worker device capacity")
        assert duplicate.value.code == 1008
        with connect(other, b), c.websocket_connect(LIVE, headers=a.headers) as legacy:
            assert legacy.receive_text() == "sync"
            with Session(engine) as db:
                assert sorted(db.scalars(select(BrowserLiveConnection.voice_enabled))) == [False, True, True]
    with pytest.raises(WebSocketDisconnect) as excessive, connect(c, a):
        pytest.fail("Exceeded subscription attempt budget")
    assert excessive.value.code == 1008
    with c.websocket_connect(LIVE, headers=a.headers) as legacy:
        assert legacy.receive_text() == "sync"


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_scope_authentication_replay_and_signal_budget(live: Room, monkeypatch: pytest.MonkeyPatch) -> None:
    _ = freeze_minute(monkeypatch)
    a, b = live.alice, live.bob
    with pair(live) as (call, owner, peer, alice, bob):
        offer = message(call, owner, peer, 1)
        sent = signed(a, offer)
        alice.send_text(sent)
        assert isinstance(event(bob), SignedSignal)
        alice.send_text(sent)
        assert event(alice) == Rejected(code="rejected")
        next_offer = replace(offer, sequence=2)
        ctx = offer.context
        for invalid in (
            signed(a, replace(next_offer, context=replace(ctx, group_id="other"))),
            signed(a, replace(next_offer, context=replace(ctx, call_id=str(uuid4())))),
            signed(a, replace(next_offer, context=replace(ctx, recipient_device_id=live.carol.device_id))),
            signed(a, replace(next_offer, context=replace(ctx, recipient_account_id=str(live.carol.account_id)))),
            signed(a, replace(next_offer, context=replace(ctx, sender_account_id=str(live.carol.account_id)))),
            signed(a, replace(next_offer, issued_at=int(time()) - 120)),
            signed(a, next_offer).replace("AB:AB", "CD:CD"),
            signed(b, message(call, peer, owner, 2)),
        ):
            alice.send_text(invalid)
            assert event(alice) == Rejected(code="rejected")
        alice.send_text(signed(a, next_offer))
        received = event(bob)
        assert isinstance(received, SignedSignal) and received.signal == next_offer
        # The per-account budget persists across sockets and workers.
        limits(monkeypatch, signals_per_minute=1)
        alice.send_text(signed(a, replace(offer, sequence=3)))
        assert event(alice) == Rejected(code="rate_limited")


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_private_three_peer_mesh_uses_one_sender_sequence(live: Room) -> None:
    with pair(live) as (call, owner, peer, alice, bob):
        joined = live.carol.join(live.client, call)
        with connect(live.client, live.carol) as carol:
            third = bind(carol, call, joined)
            for socket in (alice, bob):
                for kind in ("voice.participant.joined", "voice.participant.ready"):
                    notice = event(socket)
                    assert isinstance(notice, PeerNotice) and notice.type == kind
            for seq, target, socket in ((1, peer, bob), (2, third, carol), (3, peer, bob)):
                signal = message(call, owner, target, seq)
                alice.send_text(signed(live.alice, signal))
                received = event(socket)
                assert isinstance(received, SignedSignal) and received.signal == signal
            # A valid signature to another participant cannot reuse sequence 3.
            alice.send_text(signed(live.alice, message(call, owner, third, 3)))
            assert event(alice) == Rejected(code="rejected")
            final = message(call, peer, third, 1)
            bob.send_text(signed(live.bob, final))
            received = event(carol)
            assert isinstance(received, SignedSignal) and received.signal == final


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_signaling_byte_limit_survives_reconnect(live: Room, monkeypatch: pytest.MonkeyPatch) -> None:
    _ = freeze_minute(monkeypatch)
    limits(monkeypatch, signal_bytes_per_minute=65536)
    large = {"sdp": SDP + ("a=x-padding:" + "x" * 300 + "\r\n") * 90}
    with pair(live) as (call, owner, peer, alice, bob):
        for seq in (1, 2):
            offer = replace(message(call, owner, peer, seq), payload=large)
            alice.send_text(signed(live.alice, offer))
            assert isinstance(event(bob), SignedSignal)
        with connect(live.client, live.alice) as replacement:
            recovered = bind(replacement, call, owner)
            assert isinstance(event(bob), PeerNotice)
            offer = replace(message(call, recovered, peer, 1), payload=large)
            replacement.send_text(signed(live.alice, offer))
            assert event(replacement) == Rejected(code="rate_limited")


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_disconnect_rebind_and_rejoin_reject_delayed_frames(live: Room, engine: Engine) -> None:
    c, a, b = live.client, live.alice, live.bob
    call = a.start(c)
    assert call.participation is not None
    joined = b.join(c, call)
    with connect(c, a) as alice:
        owner = bind(alice, call, call.participation)
        with connect(c, b) as original:
            peer = bind(original, call, joined)
            _ = event(alice)
            stale = signed(b, message(call, peer, owner, 1))
            to_stale = signed(a, message(call, owner, peer, 1))
        assert b.active(c)[0].participant_count == 2
        with connect(c, b) as replacement:
            with ThreadPoolExecutor(max_workers=1) as pool:
                cleanup = pool.submit(voice_maintenance.sweep)
                recovered = bind(replacement, call, peer)
                cleanup.result(timeout=5)
            assert recovered.generation != peer.generation and recovered.joined_at == peer.joined_at
            assert event(alice) == PeerNotice(type="voice.participant.reconnected", group_id="lounge",
                                             call_id=call.call_id, participant=recovered)
            assert b.join(c, call) == recovered
            replacement.send_text(stale)
            assert event(replacement) == Rejected(code="rejected")
            alice.send_text(to_stale)
            assert event(alice) == Rejected(code="rejected")
            replacement.send_text(signed(b, message(call, recovered, owner, 1)))
            assert isinstance(event(alice), SignedSignal)
            assert b.leave(c, call, recovered).status_code == 204
            for socket in (alice, replacement):
                assert isinstance(event(socket), DepartureNotice)
            fresh = b.join(c, call)
            assert fresh.generation != recovered.generation
            assert isinstance(event(alice), PeerNotice)
            request_bind(replacement, call, recovered)
            assert event(replacement) == Rejected(code="rejected")
            _ = bind(replacement, call, fresh)
            assert isinstance(event(alice), PeerNotice)
            replacement.send_text(signed(b, message(call, recovered, owner, 2)))
            assert event(replacement) == Rejected(code="rejected")
        with Session(engine) as db, db.begin():
            old = datetime.now(UTC) - timedelta(seconds=20)
            participant = db.get_one(VoiceParticipant, b.device_id)
            participant.last_activity_at, participant.expires_at = old, old + timedelta(seconds=5)
        voice_maintenance.sweep()
        assert isinstance(event(alice), DepartureNotice)
        with connect(c, b) as expired:
            request_bind(expired, call, fresh)
            assert event(expired) == Rejected(code="rejected")
        assert b.join(c, call).generation != fresh.generation


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
@pytest.mark.parametrize("action", ["revoke", "remove", "expire", "signout", "group_delete"])
def test_revocation_instructions_and_queued_frame_reauthorization(live: Room, engine: Engine, action: str) -> None:
    c, b = live.client, live.bob
    with pair(live) as (call, owner, peer, alice, bob):
        frame = signed(b, message(call, peer, owner, 1))
        bob.send_text(frame)
        assert isinstance(event(alice), SignedSignal)
        with Session(engine) as db:
            socket_id = db.get_one(VoiceParticipant, live.alice.device_id).socket_id
            assert socket_id is not None
        assert voice_signaling.deliverable(frame, socket_id, live.alice.device_id, live.alice.token)
        if action == "revoke":
            assert c.delete(f"/api/browser/devices/{b.device_id}", headers=b.headers).status_code == 204
        elif action == "signout":
            assert c.post("/api/browser/signout", headers=b.headers).status_code == 204
        elif action == "remove":
            with Session(engine) as db, db.begin():
                group_access.remove_account(db, db.get_one(ChatGroup, "lounge", with_for_update=True),
                                            db.get_one(GroupAccountMember, ("lounge", b.account_id)))
        elif action == "expire":
            with Session(engine) as db, db.begin():
                db.get_one(BrowserSession, b.session_id).expires_at = datetime.now(UTC) - timedelta(seconds=1)
            voice_maintenance.sweep()
        else:
            with Session(engine) as db, db.begin():
                _ = db.execute(delete(EpochMember).where(EpochMember.group_id == "lounge"))
                _ = db.execute(delete(GroupEpoch).where(GroupEpoch.group_id == "lounge"))
                _ = db.execute(delete(GroupAccountMember).where(GroupAccountMember.group_id == "lounge"))
                _ = db.execute(delete(ChatGroup).where(ChatGroup.group_id == "lounge"))
        assert not voice_signaling.deliverable(frame, socket_id, live.alice.device_id, live.alice.token)
        if action == "group_delete":
            assert event(alice) == CallNotice(type="voice.call.ended", call_id=call.call_id, group_id="lounge")
            with Session(engine) as db:
                assert db.get(VoiceCall, call.call_id) is None
        else:
            assert event(alice) == DepartureNotice(type="voice.participant.removed", call_id=call.call_id,
                                                  group_id="lounge", device_id=b.device_id, generation=peer.generation)
        alice.send_text(signed(live.alice, message(call, owner, peer, 1)))
        assert event(alice) == Rejected(code="rejected")


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_signal_races_with_call_termination(live: Room, engine: Engine) -> None:
    with pair(live) as (call, owner, peer, alice, _):
        frame = signed(live.alice, message(call, owner, peer, 1))
        with ThreadPoolExecutor(max_workers=2) as pool:
            sent = pool.submit(alice.send_text, frame)
            left = pool.submit(live.bob.leave, live.client, call, peer)
            assert live.alice.leave(live.client, call, owner).status_code == 204
            assert left.result(timeout=10).status_code == 204
            sent.result(timeout=10)
        with Session(engine) as db:
            assert not db.get_one(VoiceCall, call.call_id).active
            assert db.scalar(select(VoiceParticipant)) is None
            socket_id = db.scalar(select(BrowserLiveConnection.connection_id).where(
                BrowserLiveConnection.device_id == owner.device_id,
            ))
            assert socket_id is not None
        assert not voice_signaling.deliverable(frame, socket_id, owner.device_id, live.alice.token)


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_cookie_rotation_rejects_old_socket_and_recovers(live: Room, engine: Engine) -> None:
    c, a = live.client, live.alice
    with pair(live) as (call, owner, peer, _, bob):
        with Session(engine) as db:
            old = db.get_one(VoiceParticipant, a.device_id).socket_id
            assert old is not None
        token = c.post("/api/browser/session/renew", headers=a.headers)
        assert token.status_code == 200
        replacement = token.cookies.get(COOKIE)
        assert replacement is not None
        value = parse_frame(signed(a, message(call, owner, peer, 1)))
        assert isinstance(value, SignedSignal)
        with Session(engine) as db:
            assert not voice_signaling.relay(db, old, a.account_id, a.device_id, value)
        c.cookies.clear()
        renewed = replace(a, token=replacement)
        with connect(c, renewed) as new:
            recovered = bind(new, call, owner)
            assert recovered.generation != owner.generation
            assert isinstance(event(bob), PeerNotice)
            new.send_text(signed(renewed, message(call, recovered, peer, 1)))
            assert isinstance(event(bob), SignedSignal)


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_heartbeat_cannot_extend_another_sockets_lease(live: Room, engine: Engine) -> None:
    with pair(live) as (call, owner, _, first, _):
        with Session(engine) as db:
            old = db.get_one(VoiceParticipant, owner.device_id).socket_id
        assert old is not None
        with connect(live.client, live.alice) as replacement:
            active = bind(replacement, call, owner)
            assert isinstance(event(first), DepartureNotice)
            with Session(engine) as db, db.begin():
                before = db.get_one(VoiceParticipant, owner.device_id).last_activity_at
                voice_signaling.refresh(db, old, datetime.now(UTC) + timedelta(seconds=30))
                lease = db.get_one(VoiceParticipant, owner.device_id)
                assert lease.generation == active.generation and lease.last_activity_at == before
