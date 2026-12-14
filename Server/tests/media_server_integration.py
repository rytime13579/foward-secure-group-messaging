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


@pytest.fixture(scope="module")
def settings() -> MediaStorageSettings:
    repo_env = Path(__file__).resolve().parents[2] / ".env"
    file_values = dotenv_values(repo_env, interpolate=False)
    media_env = {
        name: os.environ.get(name, file_values.get(name) or "")
        for name in MEDIA_STORAGE_VARIABLES.values()
    }
    try:
        config = get_media_storage_settings(media_env)
    except ValueError as error:
        pytest.fail(str(error), pytrace=False)
    if config is None:
        pytest.fail("Live media tests require all five MEDIA_STORAGE_* settings", pytrace=False)

    bucket_labels = set(re.split(r"[.-]", config.bucket))
    if (
        not bucket_labels.intersection({"dev", "development", "test", "testing"})
        or bucket_labels.intersection({"prod", "production"})
    ):
        pytest.fail("Live media tests require a dedicated bucket named with a dev, development, test, or testing label",
                    pytrace=False)
    return config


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
