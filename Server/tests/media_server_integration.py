"""Opt-in live tests. Select this file explicitly to contact the configured Garage server."""

import os
import re
from collections.abc import Iterator
from contextlib import closing
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from pathlib import Path
from secrets import token_bytes, token_hex
from urllib.parse import urlsplit
from uuid import uuid4

import pytest
from dotenv import dotenv_values
from pydantic import SecretStr

from Server.core.config import MEDIA_STORAGE_VARIABLES, MediaStorageSettings, get_media_storage_settings
from Server.services.media_storage import MediaStorage, MediaStorageAccessError, MediaStorageError, MediaStorageObjectMissing


def development_media_environment() -> tuple[dict[str, str], MediaStorageSettings]:
    repo_env = Path(__file__).resolve().parents[2] / ".env"
    file_values = dotenv_values(repo_env, interpolate=False)
    media_env = {
        name: os.environ.get(name, file_values.get(name) or "")
        for name in MEDIA_STORAGE_VARIABLES.values()
    }
    config = get_media_storage_settings(media_env)
    if config is None:
        raise ValueError("Live media tests require all five MEDIA_STORAGE_* settings")

    bucket_labels = set(re.split(r"[.-]", config.bucket))
    if (
        not bucket_labels.intersection({"dev", "development", "test", "testing"})
        or bucket_labels.intersection({"prod", "production"})
    ):
        raise ValueError("Live media tests require a dedicated development or testing bucket")
    return media_env, config


@pytest.fixture(scope="module")
def settings() -> MediaStorageSettings:
    try:
        return development_media_environment()[1]
    except ValueError as error:
        pytest.fail(str(error), pytrace=False)


@pytest.fixture(scope="module")
def storage(settings: MediaStorageSettings) -> MediaStorage:
    return MediaStorage(settings)


@pytest.fixture
def temporary_object(storage: MediaStorage) -> Iterator[tuple[str, bytes]]:
    storage.check_bucket()
    key = f"integration-tests/{uuid4()}/test.bin"
    data = b"\x00\xffGarage integration\r\n" + token_bytes(32)
    if storage.exists(key):
        pytest.fail("The generated media test key already exists", pytrace=False)

    try:
        storage.upload(key, data)
        yield key, data
    finally:
        # A lost PUT response can leave an object behind. Only delete data owned by this test.
        try:
            try:
                stored = storage.download(key)
            except MediaStorageObjectMissing:
                stored = None
            if stored == data:
                storage.delete(key)
                if storage.exists(key):
                    pytest.fail(f"Media test cleanup left {key} accessible", pytrace=False)
            elif stored is not None:
                pytest.fail(f"Media test cleanup found unexpected content at {key}", pytrace=False)
        except MediaStorageError as error:
            pytest.fail(f"Media test cleanup could not verify removal of {key} ({error})", pytrace=False)


def test_configured_credentials_can_access_bucket(storage: MediaStorage) -> None:
    storage.check_bucket()


def test_invalid_credentials_are_rejected(settings: MediaStorageSettings, storage: MediaStorage) -> None:
    storage.check_bucket()
    invalid = settings.model_copy(update={"secret_key": SecretStr(token_hex(32))})
    with pytest.raises(MediaStorageAccessError):
        MediaStorage(invalid).check_bucket()


def _unsigned_status(settings: MediaStorageSettings, key: str) -> int:
    endpoint = urlsplit(settings.endpoint)
    connection = HTTPSConnection if endpoint.scheme == "https" else HTTPConnection
    try:
        with closing(connection(endpoint.hostname or "", endpoint.port, timeout=5)) as client:
            client.request("GET", f"{endpoint.path}/{settings.bucket}/{key}")
            with client.getresponse() as response:
                return response.status
    except (OSError, HTTPException):
        pass
    pytest.fail("Unsigned media storage request could not reach the server", pytrace=False)


def test_private_binary_object_round_trip(
    storage: MediaStorage, settings: MediaStorageSettings, temporary_object: tuple[str, bytes],
) -> None:
    key, data = temporary_object
    assert storage.exists(key)
    assert storage.download(key) == data
    assert _unsigned_status(settings, key) in {401, 403}

    storage.delete(key)
    assert not storage.exists(key)
    with pytest.raises(MediaStorageObjectMissing):
        _ = storage.download(key)


def test_multipart_round_trip_and_range(storage: MediaStorage) -> None:
    storage.check_bucket()
    attachment_id = str(uuid4())
    key = f"integration-tests/{attachment_id}/multipart.bin"
    first = b"\x00" * (5 * 1024 * 1024)
    last = b"\x01Garage multipart\xff"
    try:
        upload_id = storage.initiate_multipart(key, attachment_id)
        assert upload_id in storage.multipart_ids(key)
        etag2 = storage.upload_part(key, upload_id, 2, last)
        etag1 = storage.upload_part(key, upload_id, 1, first)
        storage.complete_multipart(key, upload_id, [(1, etag1), (2, etag2)])
        meta = storage.metadata(key)
        assert meta.size == len(first) + len(last)
        assert meta.metadata["attachment-id"] == attachment_id
        with closing(storage.open_download(key)) as download:
            offset = 0
            while block := download.read():
                expected = first[offset:offset + len(block)] + last[max(0, offset - len(first)):
                                                                    max(0, offset - len(first) + len(block))]
                assert block == expected
                offset += len(block)
            assert offset == meta.size
        with closing(storage.open_download(key, (len(first) - 1, len(first) + 1))) as download:
            assert download.content_range == f"bytes {len(first) - 1}-{len(first) + 1}/{meta.size}"
            assert download.read() == b"\x00" + last[:2]
            assert not download.read()
    finally:
        for pending_id in storage.multipart_ids(key):
            storage.abort_multipart(key, pending_id)
        if storage.exists(key):
            if storage.metadata(key).metadata.get("attachment-id") == attachment_id:
                storage.delete(key)
            assert not storage.exists(key)


def test_abort_partial_multipart(storage: MediaStorage) -> None:
    storage.check_bucket()
    attachment_id = str(uuid4())
    key = f"integration-tests/{attachment_id}/aborted.bin"
    try:
        upload_id = storage.initiate_multipart(key, attachment_id)
        _ = storage.upload_part(key, upload_id, 1, b"partial test data")
        storage.abort_multipart(key, upload_id)
        storage.abort_multipart(key, upload_id)
        assert not storage.multipart_ids(key)
        assert not storage.exists(key)
    finally:
        for pending_id in storage.multipart_ids(key):
            storage.abort_multipart(key, pending_id)


def test_encrypted_attachment_archive_and_authorized_read_from_garage(storage: MediaStorage) -> None:
    from datetime import UTC, datetime, timedelta
    from hashlib import sha256

    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    from SecurityPY import (
        AttachmentEncryptor, AttachmentIdentity, AttachmentLayout, AttachmentMetadata, decrypt_attachment_chunk,
    )
    from Server.core.database import Base
    from Server.models import (
        BrowserAccount, BrowserDevice, ChatGroup, EpochMember, GroupAccountMember, GroupEpoch, MediaAttachment, User,
    )
    from Server.schemas.encrypted_message_upload import EncryptedMessageUpload
    from Server.services import archive, attachments

    storage.check_bucket()
    group_id = str(uuid4())
    media_id = uuid4()
    reservation_id = uuid4()
    identity = AttachmentIdentity(group_id, str(reservation_id))
    key = f"integration-tests/{media_id}/archived-ciphertext.bin"
    plaintext = b"synthetic video data\x00" + token_bytes(32)
    sender = AttachmentEncryptor(AttachmentMetadata(
        identity, "development-video.mp4", "video/mp4", "video", AttachmentLayout(len(plaintext)),
    ))
    wire = sender.encrypt_chunk(plaintext)
    descriptor = sender.descriptor(str(media_id))
    assert plaintext not in wire and descriptor.key.encode() not in wire and b"development-video.mp4" not in wire
    engine = create_engine("sqlite://")
    try:
        upload_id = storage.initiate_multipart(key, str(media_id))
        etag = storage.upload_part(key, upload_id, 1, wire)
        storage.complete_multipart(key, upload_id, [(1, etag)])
        assert storage.metadata(key).size == len(wire)
        verified = sha256()
        with closing(storage.open_download(key)) as stream:
            while block := stream.read():
                verified.update(block)
        assert verified.hexdigest() == descriptor.ciphertext_sha256

        Base.metadata.create_all(engine)
        issuer, recipient = uuid4(), uuid4()
        now = datetime.now(UTC)
        with Session(engine) as db, db.begin():
            for name, account in (("live-sender", issuer), ("live-receiver", recipient)):
                signing_key = sha256(name.encode()).digest()
                db.add(BrowserAccount(account_id=account, username=name, password_salt=b"s", password_hash=b"h"))
                db.add(User(user_id=name, display_name=name, websocket_url="", signing_public_key=signing_key))
                db.flush()
                db.add(BrowserDevice(device_id=name, account_id=account, group_approved=True, signing_public_key=signing_key))
            db.flush()
            db.add(ChatGroup(group_id=group_id, group_name="Live test", founder_user_id="live-sender", policy="equal-member"))
            db.flush()
            db.add(GroupEpoch(group_id=group_id, epoch=0))
            db.add_all(GroupAccountMember(group_id=group_id, account_id=owner) for owner in (issuer, recipient))
            db.flush()
            db.add_all(EpochMember(group_id=group_id, epoch=0, user_id=name) for name in ("live-sender", "live-receiver"))
            db.add(MediaAttachment(
                attachment_id=media_id, reservation_id=reservation_id, group_id=group_id, account_id=issuer, device_id="live-sender",
                storage_key=key, plaintext_bytes=len(plaintext), ciphertext_bytes=len(wire), actual_bytes=len(wire),
                ciphertext_digest=verified.digest(), format_version=1, chunk_bytes=8 * 1024 * 1024,
                state="uploaded", created_at=now, expires_at=now + timedelta(hours=1), completed_at=now,
            ))
        with Session(engine) as db:
            message = EncryptedMessageUpload.model_validate({
                "epoch": 0, "ciphertext": "Y2lwaGVydGV4dA==", "encrypted_sender_data": "c2VuZGVy", "attachment_ids": [media_id],
            })
            receipt = archive.upload(db, group_id, uuid4(), "live-sender", message)
            assert receipt.transcript_index == 1
            with db.begin():
                item = attachments.readable(db, attachments.Owner(group_id, recipient, "live-receiver"), media_id)
                assert item.state == "committed" and item.storage_key == key
            with closing(storage.open_download(key, (0, len(wire) - 1))) as stream:
                assert decrypt_attachment_chunk(descriptor, identity, 0, stream.read()) == plaintext
                assert not stream.read()
    finally:
        engine.dispose()
        for pending_id in storage.multipart_ids(key):
            storage.abort_multipart(key, pending_id)
        if storage.exists(key) and storage.metadata(key).metadata.get("attachment-id") == str(media_id):
            storage.delete(key)
        assert not storage.exists(key)
