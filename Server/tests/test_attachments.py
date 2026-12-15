from collections.abc import Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from io import BytesIO
from threading import Barrier
from typing import cast, final
from uuid import UUID, uuid4

import pytest
from botocore.response import StreamingBody
from fastapi.testclient import TestClient
from sqlalchemy import Engine, delete, event, select, update
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session, sessionmaker

from Server.core import dependencies
from Server.core.config import MIB, get_attachment_settings, get_settings
from Server.main import app
from Server.models import (
    AttachmentPart, AttachmentRecipient, BrowserAccount, BrowserDevice, BrowserSession, ChatGroup,
    EpochMember, GroupAccountMember, GroupEpoch, MediaAttachment, MembershipDelivery, Message, MessageAttachment, User,
)
from Server.models.api_credential import digest_api_token
from Server.routes import attachments as routes
from Server.schemas.archive_batch import ArchiveBatch
from Server.schemas.archive_receipt import ArchiveReceipt
from Server.schemas.archived_message_response import ArchivedMessageResponse
from Server.schemas.media_attachment import AttachmentReservation, AttachmentStatus
from Server.services import attachments
from Server.services.attachment_layout import AttachmentLayout
from Server.services.browser_auth import COOKIE
from Server.services.delivery_retention import prune
from Server.services.media_storage import MediaStorage, MediaStorageConnectionError, MediaStorageObjectMissing, ObjectMetadata, ObjectStream

from .test_browser_auth import HEADERS, ORIGIN
from .test_message_archive import packet
from .test_registration_and_invitation_migration import migrated as migrated, migration_engine as migration_engine


BASE = "/api/groups/chat/attachments"
OTHER = "/api/groups/other/attachments"
BINARY = {**HEADERS, "Content-Type": "application/octet-stream"}
DATA = b"c" * 64
CHUNK = 5 * MIB


@final
@dataclass
class GarageDouble:
    pending: dict[str, tuple[str, str, dict[int, bytes]]] = field(default_factory=dict)
    objects: dict[str, tuple[str, bytes]] = field(default_factory=dict)
    streams: list[BytesIO] = field(default_factory=list)
    fail_create: bool = False
    fail_part: bool = False
    fail_delete: bool = False
    fail_db_commit: bool = False
    completed: int = 0

    def multipart_ids(self, key: str) -> list[str]:
        return [upload_id for upload_id, (stored, _, _) in self.pending.items() if key == stored]

    def initiate_multipart(self, key: str, attachment_id: str) -> str:
        upload_id = str(uuid4())
        self.pending[upload_id] = (key, attachment_id, {})
        if self.fail_create:
            self.fail_create = False
            raise MediaStorageConnectionError("Synthetic lost initiation response")
        return upload_id

    def upload_part(self, key: str, upload_id: str, number: int, data: bytes) -> str:
        stored, _, parts = self.pending[upload_id]
        assert stored == key
        parts[number] = data
        if self.fail_part:
            self.fail_part = False
            raise MediaStorageConnectionError("Synthetic lost part response")
        return sha256(data).hexdigest()

    def complete_multipart(self, key: str, upload_id: str, parts: Sequence[tuple[int, str]]) -> None:
        stored, marker, uploaded = self.pending.pop(upload_id)
        assert stored == key and key not in self.objects
        assert list(parts) == [(number, sha256(part).hexdigest()) for number, part in sorted(uploaded.items())]
        self.objects[key] = (marker, b"".join(uploaded[number] for number, _ in parts))
        self.completed += 1

    def abort_multipart(self, key: str, upload_id: str) -> None:
        if upload_id in self.pending:
            assert self.pending[upload_id][0] == key
            del self.pending[upload_id]

    def metadata(self, key: str) -> ObjectMetadata:
        if key not in self.objects:
            raise MediaStorageObjectMissing("Synthetic missing object")
        marker, data = self.objects[key]
        return ObjectMetadata(len(data), {"attachment-id": marker})

    def open_download(self, key: str, byte_range: tuple[int, int] | None = None) -> ObjectStream:
        if key not in self.objects:
            raise MediaStorageObjectMissing("Synthetic missing object")
        _, data = self.objects[key]
        content_range = None
        if byte_range is not None:
            start, end = byte_range
            content_range = f"bytes {start}-{end}/{len(data)}"
            data = data[start:end + 1]
        raw = BytesIO(data)
        self.streams.append(raw)
        return ObjectStream(StreamingBody(raw, len(data)), len(data), content_range)

    def delete(self, key: str) -> None:
        if self.fail_delete:
            raise MediaStorageConnectionError("Synthetic deletion failure")
        del self.objects[key]


@dataclass(frozen=True)
class Rig:
    factory: sessionmaker[Session]
    garage: GarageDouble
    accounts: dict[str, UUID]
    message_id: UUID

    def client(self, device: str | None = "owner") -> TestClient:
        cookies = {} if device is None else {COOKIE: device + "-token"}
        return TestClient(app, base_url=ORIGIN, cookies=cookies)

    @property
    def storage(self) -> MediaStorage:
        return cast(MediaStorage, cast(object, self.garage))


@pytest.fixture
def rig(migrated: Engine, monkeypatch: pytest.MonkeyPatch) -> Iterator[Rig]:
    monkeypatch.setenv("SERVER_DATABASE_URL", "postgresql+psycopg://unused/test")
    monkeypatch.setenv("SERVER_BROWSER_ORIGIN", ORIGIN)
    monkeypatch.setenv("MEDIA_ATTACHMENT_CHUNK_BYTES", str(CHUNK))
    get_settings.cache_clear()
    get_attachment_settings.cache_clear()
    factory = sessionmaker(migrated)
    garage = GarageDouble()
    monkeypatch.setattr(dependencies, "get_session_factory", lambda: factory)
    monkeypatch.setattr(routes, "get_media_storage", lambda: garage)
    accounts = {name: uuid4() for name in ("owner", "recipient", "newcomer")}
    message_id = uuid4()
    with factory.begin() as db:
        db.add_all(BrowserAccount(account_id=account, username=name, password_hash=b"h", password_salt=b"s")
                   for name, account in accounts.items())
        for device in ("owner", "replacement", "unapproved", "recipient", "newcomer"):
            key = sha256(device.encode()).digest()
            account_id = accounts[device if device in accounts else "owner"]
            db.add(User(user_id=device, display_name=device, websocket_url="", signing_public_key=key))
            db.flush()
            db.add(BrowserDevice(device_id=device, account_id=account_id, signing_public_key=key,
                                 group_approved=device != "unapproved"))
            db.flush()
            db.add(BrowserSession(session_id=uuid4(), device_id=device, account_id=account_id,
                                  token_digest=digest_api_token(device + "-token"),
                                  expires_at=datetime.now(UTC) + timedelta(days=1)))
        for group in ("chat", "other"):
            db.add(ChatGroup(group_id=group, group_name=group, founder_user_id="owner", policy="equal-member",
                             next_transcript_index=2 if group == "chat" else 1))
            db.flush()
            for name in ("owner", "recipient"):
                db.add(GroupAccountMember(group_id=group, account_id=accounts[name]))
            db.add(GroupEpoch(group_id=group, epoch=0))
            db.flush()
            db.add_all(EpochMember(group_id=group, epoch=0, user_id=name) for name in ("owner", "recipient"))
        db.flush()
        db.add(Message(group_id="chat", message_id=message_id, epoch=0, transcript_index=1,
                       encrypted_sender_data=b"sender", ciphertext=b"message"))
    try:
        yield Rig(factory, garage, accounts, message_id)
    finally:
        get_settings.cache_clear()
        get_attachment_settings.cache_clear()


def reservation(size: int = 12, digest: str | None = None) -> AttachmentReservation:
    return AttachmentReservation(
        reservation_id=uuid4(), format_version=1, chunk_bytes=CHUNK, plaintext_bytes=size,
        ciphertext_bytes=AttachmentLayout(size, CHUNK).ciphertext_bytes,
        ciphertext_sha256=digest if digest is not None else sha256(DATA).hexdigest(),
    )


def reserve(client: TestClient, data: AttachmentReservation | None = None) -> AttachmentStatus:
    request = data or reservation()
    response = client.post(BASE, json=request.model_dump(mode="json"), headers=HEADERS)
    assert response.status_code == 200, response.text
    return AttachmentStatus.model_validate_json(response.content)


def upload(client: TestClient, data: AttachmentReservation | None = None) -> str:
    item = reserve(client, data)
    url = f"{BASE}/{item.attachment_id}"
    assert client.put(url + "/parts/1", content=DATA, headers=BINARY).status_code == 200
    return url


def publish(rig: Rig, attachment_id: UUID) -> None:
    url = "/api/groups/chat/messages/" + str(uuid4())
    with rig.client() as client:
        response = client.put(url, json={**packet(), "attachment_ids": [str(attachment_id)]}, headers=HEADERS)
        assert response.status_code == 200, response.text


def test_reservation_and_exact_maximum_without_allocating_a_large_body(rig: Rig) -> None:
    with rig.client() as client:
        limits = client.get(BASE)
        assert limits.status_code == 200 and limits.json()["chunk_bytes"] == CHUNK
        data = reservation(5_000_000_000)
        item = reserve(client, data)
        assert item.state == "pending" and not item.parts and not rig.garage.pending
        assert item.plaintext_bytes == 5_000_000_000
        assert item.ciphertext_bytes == 5_000_000_000 + 32 + 20 * item.part_count
        assert reserve(client, data) == item
        conflict = data.model_copy(update={"ciphertext_sha256": "0" * 64})
        assert client.post(BASE, json=conflict.model_dump(mode="json"), headers=HEADERS).status_code == 409
        oversized = reservation(5_000_000_001)
        assert client.post(BASE, json=oversized.model_dump(mode="json"), headers=HEADERS).status_code == 413
        incorrect = reservation().model_copy(update={"ciphertext_bytes": len(DATA) - 1})
        assert client.post(BASE, json=incorrect.model_dump(mode="json"), headers=HEADERS).status_code == 422
        assert client.post(BASE, content=b"x" * 4097, headers={
            **HEADERS, "Content-Type": "application/json",
        }).status_code == 413


def test_out_of_order_multipart_and_idempotent_retries(rig: Rig) -> None:
    first = b"a" * (CHUNK + 52)
    last = b"b" * 21
    digest = sha256(first)
    digest.update(last)
    with rig.client() as client:
        item = reserve(client, reservation(CHUNK + 1, digest.hexdigest()))
        url = f"{BASE}/{item.attachment_id}"
        assert client.post(url + "/complete", headers=HEADERS).status_code == 409
        assert client.put(url + "/parts/2", content=last, headers=BINARY).status_code == 200
        assert client.post(url + "/complete", headers=HEADERS).status_code == 409
        result = client.get(url)
        assert result.status_code == 200
        assert [part.number for part in AttachmentStatus.model_validate_json(result.content).parts] == [2]
        assert client.put(url + "/parts/2", content=b"x" * len(last), headers=BINARY).status_code == 409
        assert client.put(url + "/parts/3", content=last, headers=BINARY).status_code == 422
        assert client.put(url + "/parts/1", content=first, headers=BINARY).status_code == 200
        assert client.put(url + "/parts/1", content=first, headers=BINARY).status_code == 200
        result = client.post(url + "/complete", headers=HEADERS)
        assert result.status_code == 200, result.text
        uploaded = AttachmentStatus.model_validate_json(result.content)
        assert uploaded.state == "uploaded" and uploaded.actual_bytes == len(first) + len(last)
        assert [part.number for part in uploaded.parts] == [1, 2]
        assert client.post(url + "/complete", headers=HEADERS).content == result.content
        assert client.put(url + "/parts/2", content=last, headers=BINARY).status_code == 200
        assert client.get(url + "/content").status_code == 404
    assert rig.garage.completed == 1 and all(stream.closed for stream in rig.garage.streams)


def test_received_part_size_content_type_and_cancellation(rig: Rig) -> None:
    with rig.client() as client:
        first = reserve(client, reservation(CHUNK + 1))
        url = f"{BASE}/{first.attachment_id}"
        path = url + "/parts/2"
        assert client.put(path, content=b"x" * 21, headers=HEADERS).status_code == 415
        assert client.put(path, content=b"x" * 20, headers=BINARY).status_code == 422
        assert client.put(path, content=iter([b"x" * 11, b"x" * 11]), headers={
            **BINARY, "Content-Length": "21",
        }).status_code == 413
        assert client.put(path, content=b"x" * 21, headers=BINARY).status_code == 200
        assert client.delete(url, headers=HEADERS).status_code == 204
        assert client.delete(url, headers=HEADERS).status_code == 204
        assert client.put(path, content=b"x" * 21, headers=BINARY).status_code == 410
        with rig.factory() as db:
            assert attachments.cleanup_batch(db, rig.storage, 10) == (1, 0)
        item = AttachmentStatus.model_validate_json(client.get(url).content)
        assert item.state == "deleted" and item.cleanup_reason == "cancelled" and not item.parts
    assert not rig.garage.pending and not rig.garage.objects


def test_download_authorization_cross_group_and_committed_immutability(rig: Rig) -> None:
    with (rig.client() as owner, rig.client("recipient") as recipient, rig.client("replacement") as replacement,
          rig.client("newcomer") as newcomer, rig.client("unapproved") as unapproved, rig.client(None) as anonymous):
        assert anonymous.get(BASE).status_code == 401
        assert unapproved.get(BASE).status_code == 403
        assert owner.post(BASE, json=reservation().model_dump(mode="json")).status_code == 403
        assert newcomer.get(BASE).status_code == 403
        item = reserve(owner)
        url = f"{BASE}/{item.attachment_id}"
        download = url + "/content"
        cross = f"{OTHER}/{item.attachment_id}"
        for client in (recipient, replacement):
            assert client.get(url).status_code == 404
            assert client.get(download).status_code == 404
            assert client.put(url + "/parts/1", content=DATA, headers=BINARY).status_code == 404
            assert client.post(url + "/complete", headers=HEADERS).status_code == 404
            assert client.delete(url, headers=HEADERS).status_code == 404
        assert owner.put(cross + "/parts/1", content=DATA, headers=BINARY).status_code == 404
        assert owner.put(url + "/parts/1", content=DATA, headers=BINARY).status_code == 200
        assert owner.post(url + "/complete", headers=HEADERS).status_code == 200
        publish(rig, item.attachment_id)
        with rig.factory.begin() as db:
            db.add(GroupAccountMember(group_id="chat", account_id=rig.accounts["newcomer"]))
        assert newcomer.get(download).status_code == 404
        assert owner.get(cross + "/content").status_code == 404
        response = recipient.get(download)
        assert response.status_code == 200 and response.content == DATA
        assert response.headers["Content-Type"] == "application/octet-stream"
        assert response.headers["Cache-Control"] == "private, no-store"
        response = replacement.get(download, headers={"Range": "bytes=4-8"})
        assert response.status_code == 206 and response.content == DATA[4:9]
        assert response.headers["Content-Range"] == f"bytes 4-8/{len(DATA)}"
        assert replacement.get(download, headers={"Range": "bytes=99-"}).status_code == 416
        assert replacement.get(download, headers=[("Range", "bytes=0-1"), ("Range", "bytes=2-3")]).status_code == 416
        assert owner.put(url + "/parts/1", content=DATA, headers=BINARY).status_code == 409
        assert owner.post(url + "/complete", headers=HEADERS).status_code == 409
        assert owner.delete(url, headers=HEADERS).status_code == 409
        with rig.factory.begin() as db:
            _ = db.execute(delete(GroupAccountMember).where(
                GroupAccountMember.group_id == "chat", GroupAccountMember.account_id == rig.accounts["recipient"],
            ))
            db.get_one(BrowserDevice, "owner").revoked_at = datetime.now(UTC)
        assert recipient.get(download).status_code == 403
        assert owner.get(download).status_code == 401
        assert replacement.get(download).status_code == 200
    assert all(stream.closed for stream in rig.garage.streams)


@pytest.mark.parametrize(("variable", "value", "different_device"), [
    ("DEVICE_UPLOADS", "1", False), ("ACCOUNT_PENDING_COUNT", "1", True),
    ("ACCOUNT_PENDING_BYTES", "127", True), ("ACCOUNT_STORAGE_BYTES", "127", True),
])
def test_concurrent_reservations_respect_quotas(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, variable: str, value: str, different_device: bool,
) -> None:
    # The pending budget must fit inside the storage budget. For the latter test,
    # make the first quota consumer committed so it only charges total storage.
    monkeypatch.setenv("MEDIA_ATTACHMENT_" + variable, value)
    if variable == "ACCOUNT_STORAGE_BYTES":
        monkeypatch.setenv("MEDIA_ATTACHMENT_ACCOUNT_PENDING_BYTES", value)
        with rig.client() as client:
            url = upload(client)
            assert client.post(url + "/complete", headers=HEADERS).status_code == 200
            publish(rig, UUID(url.rsplit("/", 1)[1]))
        with rig.client("replacement") as client:
            assert client.post(BASE, json=reservation().model_dump(mode="json"), headers=HEADERS).status_code == 429
        return

    barrier = Barrier(2)

    def attempt(device: str) -> int:
        with rig.client(device) as client:
            _ = barrier.wait(timeout=10)
            return client.post(BASE, json=reservation().model_dump(mode="json"), headers=HEADERS).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        result = list(pool.map(attempt, ["owner", "replacement" if different_device else "owner"]))
    assert sorted(result) == [200, 429]


def test_attachment_request_limit_is_shared_across_devices(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MEDIA_ATTACHMENT_ACCOUNT_REQUESTS_PER_MINUTE", "1")
    with rig.client() as owner, rig.client("replacement") as replacement, rig.client("recipient") as other:
        assert owner.get(BASE).status_code == 200
        response = replacement.get(BASE)
        assert response.status_code == 429 and int(response.headers["Retry-After"]) > 0
        assert other.get(BASE).status_code == 200


def test_invalid_digest_cancels_upload_and_retries_cleanup(rig: Rig) -> None:
    with rig.client() as client:
        url = upload(client, reservation(digest=sha256(b"other").hexdigest()))
        assert client.post(url + "/complete", headers=HEADERS).status_code == 422
        assert client.post(url + "/complete", headers=HEADERS).status_code == 410
    rig.garage.fail_delete = True
    with rig.factory() as db:
        assert attachments.cleanup_batch(db, rig.storage, 10) == (0, 1)
        assert attachments.cleanup_batch(db, rig.storage, 10) == (0, 0)
    assert len(rig.garage.objects) == 1
    with rig.factory.begin() as db:
        recovered = db.get_one(MediaAttachment, UUID(url.rsplit("/", 1)[1]))
        assert recovered.state == "cleanup_pending"
        recovered.cleanup_after = datetime.now(UTC)
    rig.garage.fail_delete = False
    with rig.factory() as db:
        assert attachments.cleanup_batch(db, rig.storage, 10) == (1, 0)
    assert not rig.garage.objects


def test_expiry_cleanup_skips_locked_and_committed_rows(rig: Rig) -> None:
    with rig.client() as client:
        committed_url = upload(client)
        assert client.post(committed_url + "/complete", headers=HEADERS).status_code == 200
        committed = UUID(committed_url.rsplit("/", 1)[1])
        publish(rig, committed)
        abandoned_url = upload(client)
        assert client.post(abandoned_url + "/complete", headers=HEADERS).status_code == 200
        uncommitted = reserve(client).attachment_id
        with rig.factory.begin() as db:
            expiry = datetime.now(UTC) - timedelta(seconds=1)
            _ = db.execute(update(MediaAttachment).values(
                created_at=expiry - timedelta(seconds=1), expires_at=expiry,
            ))
        with rig.factory.begin() as publisher:
            _ = publisher.get_one(MediaAttachment, uncommitted, with_for_update=True)
            with rig.factory() as db:
                assert attachments.cleanup_batch(db, rig.storage, 10) == (1, 0)
        with rig.factory() as db:
            assert attachments.cleanup_batch(db, rig.storage, 10) == (1, 0)
        assert list(rig.garage.objects) == [f"attachments/{committed}"]
        assert client.get(committed_url + "/content").status_code == 200
        assert client.post(f"{BASE}/{uncommitted}/complete", headers=HEADERS).status_code == 410


def test_reconciles_garage_success_with_lost_replies_and_postgres_failure(rig: Rig) -> None:
    # Fail the real database transaction immediately before committing the completed state.
    def fail_completion_commit(_session: Session) -> None:
        if rig.garage.fail_db_commit and rig.garage.completed:
            rig.garage.fail_db_commit = False
            raise OperationalError("synthetic SQL", None, RuntimeError("synthetic database failure"))

    event.listen(rig.factory, "before_commit", fail_completion_commit)
    try:
        with rig.client() as client:
            item = reserve(client)
            url = f"{BASE}/{item.attachment_id}"
            part = url + "/parts/1"
            rig.garage.fail_create = True
            assert client.put(part, content=DATA, headers=BINARY).status_code == 503
            assert len(rig.garage.pending) == 1
            rig.garage.fail_part = True
            assert client.put(part, content=DATA, headers=BINARY).status_code == 503
            assert len(rig.garage.pending) == 1
            status = AttachmentStatus.model_validate_json(client.get(url).content)
            assert not status.parts and status.state == "uploading"
            assert client.put(part, content=b"w" * len(DATA), headers=BINARY).status_code == 409
            assert client.put(part, content=DATA, headers=BINARY).status_code == 200
            rig.garage.fail_db_commit = True
            response = client.post(url + "/complete", headers=HEADERS)
            assert response.status_code == 503 and "synthetic" not in response.text
            assert rig.garage.completed == 1
            assert client.post(url + "/complete", headers=HEADERS).status_code == 200
            assert rig.garage.completed == 1
    finally:
        event.remove(rig.factory, "before_commit", fail_completion_commit)


def test_migrated_constraints_reject_invalid_and_cross_group_rows(rig: Rig) -> None:
    with rig.client() as client:
        item = reserve(client)
    with pytest.raises(IntegrityError), rig.factory.begin() as db:
        db.add(AttachmentPart(attachment_id=item.attachment_id, number=0, size_bytes=64, digest=bytes(32)))
    with pytest.raises(IntegrityError), rig.factory.begin() as db:
        db.get_one(MediaAttachment, item.attachment_id).state = "committed"
    with pytest.raises(IntegrityError), rig.factory.begin() as db:
        db.add(MessageAttachment(group_id="other", message_id=rig.message_id, attachment_id=item.attachment_id, position=0))
    with pytest.raises(IntegrityError), rig.factory.begin() as db:
        db.add(AttachmentRecipient(attachment_id=item.attachment_id, account_id=uuid4()))
    with rig.factory() as db:
        assert db.scalar(select(MediaAttachment.state)) == "pending"


def test_unconfigured_storage_preserves_text_api(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(routes, "get_media_storage", lambda: None)
    with rig.client() as client:
        assert client.get(BASE).status_code == 503
        assert client.get("/api/browser/session").status_code == 200
        assert client.get("/openapi.json").status_code == 200


def test_cancelled_initiation_recovers_an_unrecorded_multipart_session(rig: Rig) -> None:
    with rig.client() as client:
        item = reserve(client)
        url = f"{BASE}/{item.attachment_id}"
        rig.garage.fail_create = True
        assert client.put(url + "/parts/1", content=DATA, headers=BINARY).status_code == 503
        assert len(rig.garage.pending) == 1
        assert client.delete(url, headers=HEADERS).status_code == 204
    with rig.factory() as db:
        assert attachments.cleanup_batch(db, rig.storage, 10) == (0, 0)
    with rig.factory.begin() as db:
        row = db.get_one(MediaAttachment, item.attachment_id)
        assert row.state == "cleanup_pending" and row.storage_write_until == row.cleanup_after
        row.cleanup_after = datetime.now(UTC)
    with rig.factory() as db:
        assert attachments.cleanup_batch(db, rig.storage, 10) == (1, 0)
    assert not rig.garage.pending


def test_cleanup_recovers_after_postgres_commit_failure(rig: Rig) -> None:
    with rig.client() as client:
        url = upload(client)
        assert client.post(url + "/complete", headers=HEADERS).status_code == 200
        assert client.delete(url, headers=HEADERS).status_code == 204

    def fail_delete_commit(_session: Session) -> None:
        if not rig.garage.objects:
            raise OperationalError("synthetic SQL", None, RuntimeError("synthetic database failure"))

    event.listen(rig.factory, "before_commit", fail_delete_commit)
    try:
        with pytest.raises(OperationalError), rig.factory() as db:
            _ = attachments.cleanup_batch(db, rig.storage, 10)
    finally:
        event.remove(rig.factory, "before_commit", fail_delete_commit)

    assert not rig.garage.objects
    with rig.factory() as db:
        assert db.scalar(select(MediaAttachment.state)) == "cleanup_pending"
    with rig.factory() as db:
        assert attachments.cleanup_batch(db, rig.storage, 10) == (1, 0)
    with rig.factory() as db:
        assert db.scalar(select(MediaAttachment.state)) == "deleted"


def test_publication_links_snapshot_epoch_accounts_and_retry_after_pruning(rig: Rig) -> None:
    with rig.factory.begin() as db:
        # Current group access alone is insufficient to become a recipient.
        db.add(GroupAccountMember(group_id="chat", account_id=rig.accounts["newcomer"]))
    with rig.client() as owner, rig.client("newcomer") as newcomer, rig.client("replacement") as replacement:
        attachment_ids: list[str] = []
        for _ in range(2):
            url = upload(owner)
            assert owner.post(url + "/complete", headers=HEADERS).status_code == 200
            attachment_ids.append(url.rsplit("/", 1)[1])
        archive_url = "/api/groups/chat/messages/" + str(uuid4())
        payload = {**packet(), "attachment_ids": attachment_ids}
        result = owner.put(archive_url, json=payload, headers=HEADERS)
        assert result.status_code == 200 and ArchiveReceipt.model_validate_json(result.content).transcript_index == 2
        assert owner.put(archive_url, json=payload, headers=HEADERS).json() == result.json()
        archive = ArchiveBatch.model_validate_json(owner.get("/api/groups/chat/epochs/0/messages").content)
        assert archive.accepted == 2 and archive.messages[1].attachment_ids == [UUID(value) for value in attachment_ids]
        history = ArchivedMessageResponse.model_validate_json(owner.get("/api/groups/chat/messages/2").content)
        assert history.attachment_ids == [UUID(value) for value in attachment_ids]
        assert owner.put(archive_url, json=packet(), headers=HEADERS).status_code == 409
        assert owner.put(archive_url, json={**payload, "attachment_ids": attachment_ids[::-1]}, headers=HEADERS).status_code == 409
        assert owner.put("/api/groups/chat/messages/" + str(uuid4()), json=payload, headers=HEADERS).status_code == 409

        with rig.factory.begin() as db:
            assert set(db.scalars(select(AttachmentRecipient.account_id))) == {rig.accounts["owner"], rig.accounts["recipient"]}
            group = db.get_one(ChatGroup, "chat")
            assert group.next_transcript_index == 3
            db.add(GroupEpoch(group_id="chat", epoch=1))
            db.flush()
            for device in ("owner", "recipient"):
                db.add(MembershipDelivery(
                    delivery_id=uuid4(), group_id="chat", epoch=1, recipient_user_id=device,
                    kind="rotation", payload=b"commit", leaf_user_ids=["owner", "recipient", "newcomer"],
                    acknowledged=True,
                ))
            db.flush()
            prune(db, group, 1)
            db.add(EpochMember(group_id="chat", epoch=1, user_id="newcomer"))
        assert owner.get("/api/groups/chat/epochs/0/messages").status_code == 410
        assert owner.put(archive_url, json=payload, headers=HEADERS).json() == result.json()
        assert owner.put(archive_url, json={**payload, "attachment_ids": attachment_ids[::-1]}, headers=HEADERS).status_code == 409
        assert owner.put(archive_url, json={**payload, "ciphertext": "YQ=="}, headers=HEADERS).status_code == 409
        for attachment_id in attachment_ids:
            path = BASE + "/" + attachment_id + "/content"
            assert replacement.get(path).content == DATA
            assert newcomer.get(path).status_code == 404


def test_failed_attachment_publication_is_atomic_and_does_not_consume_seventh_slot(
    rig: Rig, monkeypatch: pytest.MonkeyPatch,
) -> None:
    with rig.client() as client, rig.client("recipient") as recipient:
        ready_url = upload(client)
        assert client.post(ready_url + "/complete", headers=HEADERS).status_code == 200
        ready_id = ready_url.rsplit("/", 1)[1]
        incomplete = str(reserve(client).attachment_id)
        message_base = "/api/groups/chat/messages/"
        message = message_base + str(uuid4())
        for _ in range(5):
            assert client.put(message_base + str(uuid4()), json=packet(), headers=HEADERS).status_code == 200
        assert client.put(message, json={**packet(), "attachment_ids": [ready_id, ready_id]}, headers=HEADERS).status_code == 422
        for payload, browser, path in (
            ({**packet(), "attachment_ids": [ready_id, incomplete]}, client, message),
            ({**packet(), "attachment_ids": [ready_id]}, recipient, message),
            ({**packet(), "attachment_ids": [ready_id]}, client, "/api/groups/other/messages/" + str(uuid4())),
        ):
            denied = browser.put(path, json=payload, headers=HEADERS)
            assert denied.status_code == 409 and denied.headers["X-Archive-Rejection"] == "attachment-unavailable"
        assert client.get("/api/groups/chat/epochs/0/messages").json()["accepted"] == 6
        assert AttachmentStatus.model_validate_json(client.get(ready_url).content).state == "uploaded"
        with rig.factory() as db:
            assert db.scalar(select(MessageAttachment.attachment_id)) is None
            assert db.scalar(select(AttachmentRecipient.attachment_id)) is None

        monkeypatch.setenv("MEDIA_ATTACHMENT_MAX_MESSAGE_PLAINTEXT_BYTES", "11")
        get_attachment_settings.cache_clear()
        assert client.put(message, json={**packet(), "attachment_ids": [ready_id]}, headers=HEADERS).status_code == 409
        monkeypatch.setenv("MEDIA_ATTACHMENT_MAX_MESSAGE_PLAINTEXT_BYTES", "5000000000")
        get_attachment_settings.cache_clear()
        assert client.put(message, json={**packet(), "attachment_ids": [ready_id]}, headers=HEADERS).json()["transcript_index"] == 7
        assert client.get("/api/groups/chat/epochs/0/messages").json()["accepted"] == 7
        assert client.put(message_base + str(uuid4()), json=packet(), headers=HEADERS).headers["X-Archive-Rejection"] == "epoch-full"


def test_archive_handles_epoch_change_while_file_uploads_and_expired_upload(rig: Rig) -> None:
    with rig.client() as client:
        url = upload(client)
        attachment_id = url.rsplit("/", 1)[1]
        with rig.factory.begin() as db:
            db.add(GroupEpoch(group_id="chat", epoch=1))
            db.flush()
            db.add(EpochMember(group_id="chat", epoch=1, user_id="owner"))
        assert client.post(url + "/complete", headers=HEADERS).status_code == 200
        archive_url = "/api/groups/chat/messages/" + str(uuid4())
        assert client.put(archive_url, json={**packet(), "attachment_ids": [attachment_id]},
                          headers=HEADERS).headers["X-Archive-Rejection"] == "epoch-closed"
        with rig.factory.begin() as db:
            row = db.get_one(MediaAttachment, UUID(attachment_id))
            row.created_at = datetime.now(UTC) - timedelta(hours=2)
            row.expires_at = datetime.now(UTC) - timedelta(hours=1)
        assert client.put(archive_url, json={**packet(1), "attachment_ids": [attachment_id]},
                          headers=HEADERS).headers["X-Archive-Rejection"] == "attachment-unavailable"
        good_url = upload(client)
        assert client.post(good_url + "/complete", headers=HEADERS).status_code == 200
        assert client.put(archive_url, json={**packet(1), "attachment_ids": [good_url.rsplit("/", 1)[1]]},
                          headers=HEADERS).status_code == 200
        with rig.factory() as db:
            assert list(db.scalars(select(AttachmentRecipient.account_id))) == [rig.accounts["owner"]]


def test_membership_removal_blocks_publication_and_missing_ciphertext_returns_not_found(rig: Rig) -> None:
    with rig.client() as owner, rig.client("recipient") as recipient:
        first = upload(owner)
        assert owner.post(first + "/complete", headers=HEADERS).status_code == 200
        committed = UUID(first.rsplit("/", 1)[1])
        publish(rig, committed)
        rig.garage.delete(f"attachments/{committed}")
        assert recipient.get(first + "/content").status_code == 404

        pending = upload(owner)
        assert owner.post(pending + "/complete", headers=HEADERS).status_code == 200
        with rig.factory.begin() as db:
            _ = db.execute(delete(GroupAccountMember).where(
                GroupAccountMember.group_id == "chat", GroupAccountMember.account_id == rig.accounts["owner"],
            ))
        assert owner.put("/api/groups/chat/messages/" + str(uuid4()),
                         json={**packet(), "attachment_ids": [pending.rsplit("/", 1)[1]]},
                         headers=HEADERS).status_code == 403
        with rig.factory() as db:
            assert db.get_one(MediaAttachment, UUID(pending.rsplit("/", 1)[1])).state == "uploaded"
            assert db.get_one(ChatGroup, "chat").next_transcript_index == 3
