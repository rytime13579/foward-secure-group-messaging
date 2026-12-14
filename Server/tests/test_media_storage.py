import logging
from collections.abc import Mapping
from io import BytesIO
from pathlib import Path
from traceback import format_exception
from unittest.mock import patch

import pytest
from botocore.awsrequest import AWSPreparedRequest
from botocore.exceptions import ConnectTimeoutError, EndpointConnectionError, ReadTimeoutError
from botocore.response import StreamingBody
from botocore.stub import Stubber
from botocore.httpsession import URLLib3Session

from Server.core.config import MEDIA_STORAGE_VARIABLES, MediaStorageSettings, get_media_storage_settings
from Server.services.media_storage import (
    MediaStorage,
    MediaStorageAccessError,
    MediaStorageConnectionError,
    MediaStorageError,
    MediaStorageObjectMissing,
)


MEDIA_ENV = {
    "MEDIA_STORAGE_ENDPOINT": "http://garage.invalid:3900",
    "MEDIA_STORAGE_REGION": "garage",
    "MEDIA_STORAGE_BUCKET": "media-testing",
    "MEDIA_STORAGE_ACCESS_KEY": "synthetic-access-key",
    "MEDIA_STORAGE_SECRET_KEY": "synthetic-secret-key",
}
BUCKET = {"Bucket": MEDIA_ENV["MEDIA_STORAGE_BUCKET"]}
OBJECT = dict(BUCKET, Key="example.bin")


@pytest.fixture(autouse=True)
def offline(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def refuse_network(_session: URLLib3Session, _request: AWSPreparedRequest) -> None:
        pytest.fail("An offline media storage test attempted a network request")

    monkeypatch.setattr(URLLib3Session, "send", refuse_network)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.delenv("AWS_DEFAULT_PROFILE", raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "aws-config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "aws-credentials"))
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "unrelated-aws-key")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "unrelated-aws-secret")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "unrelated-aws-token")
    for name in MEDIA_STORAGE_VARIABLES.values():
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def settings(monkeypatch: pytest.MonkeyPatch) -> MediaStorageSettings:
    for name, value in MEDIA_ENV.items():
        monkeypatch.setenv(name, value)
    result = get_media_storage_settings()
    assert result is not None
    return result


@pytest.fixture
def storage(settings: MediaStorageSettings) -> MediaStorage:
    return MediaStorage(settings)


def test_loads_media_settings(settings: MediaStorageSettings) -> None:
    assert settings.endpoint == MEDIA_ENV["MEDIA_STORAGE_ENDPOINT"]
    assert settings.region == MEDIA_ENV["MEDIA_STORAGE_REGION"]
    assert settings.bucket == MEDIA_ENV["MEDIA_STORAGE_BUCKET"]
    assert settings.access_key.get_secret_value() == MEDIA_ENV["MEDIA_STORAGE_ACCESS_KEY"]
    assert settings.secret_key.get_secret_value() == MEDIA_ENV["MEDIA_STORAGE_SECRET_KEY"]


def test_unconfigured_media_is_optional() -> None:
    assert get_media_storage_settings() is None
    assert get_media_storage_settings(dict.fromkeys(MEDIA_ENV, "")) is None


@pytest.mark.parametrize("field", list(MEDIA_ENV))
def test_partial_media_settings_are_invalid(field: str) -> None:
    values = MEDIA_ENV.copy()
    del values[field]
    with pytest.raises(ValueError, match=field):
        _ = get_media_storage_settings(values)


@pytest.mark.parametrize("endpoint", ["https://garage.invalid", "http://[fd00::1]:3900/", "https://garage.invalid/s3"])
def test_valid_endpoints(endpoint: str) -> None:
    result = get_media_storage_settings(dict(MEDIA_ENV, MEDIA_STORAGE_ENDPOINT=endpoint))
    assert result is not None
    assert result.endpoint == endpoint.rstrip("/")


@pytest.mark.parametrize("endpoint", [
    "ftp://garage.invalid", "garage.invalid", "https://", "http://garage.invalid:abc",
    "http://garage.invalid:65536", "http://garage.invalid:0", "http://garage.invalid:",
    "http://garage.invalid?token=x", "https://garage.invalid/path#", "http://gar age.invalid",
    "http://[::1]invalid", "http://user:pass@garage.invalid",
])
def test_invalid_endpoints(endpoint: str) -> None:
    with pytest.raises(ValueError, match="MEDIA_STORAGE_ENDPOINT"):
        _ = get_media_storage_settings(dict(MEDIA_ENV, MEDIA_STORAGE_ENDPOINT=endpoint))


@pytest.mark.parametrize(("name", "value"), [
    ("MEDIA_STORAGE_REGION", "Not a region"),
    ("MEDIA_STORAGE_BUCKET", "UPPERCASE"),
    ("MEDIA_STORAGE_BUCKET", "192.0.2.100"),
    ("MEDIA_STORAGE_BUCKET", "no..dots"),
    ("MEDIA_STORAGE_ACCESS_KEY", ""),
    ("MEDIA_STORAGE_ACCESS_KEY", "invalid access key"),
    ("MEDIA_STORAGE_SECRET_KEY", "secret with whitespace"),
])
def test_invalid_fields(name: str, value: str) -> None:
    with pytest.raises(ValueError, match=name) as exc:
        _ = get_media_storage_settings(dict(MEDIA_ENV, **{name: value}))
    if value:
        assert value not in str(exc.value)


def test_credentials_are_redacted(settings: MediaStorageSettings) -> None:
    key = settings.access_key.get_secret_value()
    secret = settings.secret_key.get_secret_value()
    for display in (repr(settings), settings.model_dump_json()):
        assert key not in display
        assert secret not in display

    with pytest.raises(ValueError) as exc:
        _ = get_media_storage_settings(dict(MEDIA_ENV, MEDIA_STORAGE_ENDPOINT=f"http://{key}:{secret}@garage.invalid"))
    traceback = "".join(format_exception(exc.value))
    assert key not in traceback
    assert secret not in traceback
    assert exc.value.__context__ is None


def test_s3_client_config_and_signed_path(storage: MediaStorage, monkeypatch: pytest.MonkeyPatch) -> None:
    client = storage._client  # pyright: ignore[reportPrivateUsage]
    config: Mapping[str, object] = vars(client.meta.config)
    assert client.meta.endpoint_url == MEDIA_ENV["MEDIA_STORAGE_ENDPOINT"]
    assert client.meta.region_name == MEDIA_ENV["MEDIA_STORAGE_REGION"]
    assert config["connect_timeout"] == 3
    assert config["read_timeout"] == 5
    assert config["s3"] == {"addressing_style": "path"}
    assert config["retries"] == {"mode": "standard", "total_max_attempts": 2}
    assert config["signature_version"] == "s3v4"

    def check_request(_session: URLLib3Session, request: AWSPreparedRequest) -> None:
        assert request.url == "http://garage.invalid:3900/media-testing"
        authorization = request.headers["Authorization"]
        assert isinstance(authorization, bytes)
        assert b"Credential=synthetic-access-key/" in authorization
        assert "X-Amz-Security-Token" not in request.headers
        raise EndpointConnectionError(endpoint_url=request.url)

    monkeypatch.setattr(URLLib3Session, "send", check_request)
    with pytest.raises(MediaStorageConnectionError):
        storage.check_bucket()


def test_binary_storage_operations(storage: MediaStorage) -> None:
    data = b"\x00\xffhello\r\n"
    stream = BytesIO(data)
    with Stubber(storage._client) as stub:  # pyright: ignore[reportPrivateUsage]
        stub.add_response("head_bucket", {}, BUCKET)
        stub.add_response("put_object", {}, dict(OBJECT, Body=data))
        stub.add_response("head_object", {}, OBJECT)
        stub.add_response("get_object", {"Body": StreamingBody(stream, len(data))}, OBJECT)
        stub.add_response("delete_object", {}, OBJECT)
        storage.check_bucket()
        storage.upload(OBJECT["Key"], data)
        assert storage.exists(OBJECT["Key"])
        assert storage.download(OBJECT["Key"]) == data
        assert stream.closed
        storage.delete(OBJECT["Key"])
        stub.assert_no_pending_responses()


@pytest.mark.parametrize(("code", "status"), [("InvalidAccessKeyId", 403), ("SignatureDoesNotMatch", 403),
                                              ("AccessDenied", 403), ("Unauthorized", 401)])
def test_denied_access_is_sanitized(storage: MediaStorage, code: str, status: int) -> None:
    secret = MEDIA_ENV["MEDIA_STORAGE_SECRET_KEY"]
    with Stubber(storage._client) as stub:  # pyright: ignore[reportPrivateUsage]
        stub.add_client_error("head_object", code, secret, status, expected_params=OBJECT)
        with pytest.raises(MediaStorageAccessError) as exc:
            _ = storage.exists(OBJECT["Key"])
    assert secret not in "".join(format_exception(exc.value))
    assert exc.value.__context__ is None


@pytest.mark.parametrize("error_type", [EndpointConnectionError, ConnectTimeoutError, ReadTimeoutError])
def test_connection_errors_are_sanitized(
    storage: MediaStorage, error_type: type[EndpointConnectionError | ConnectTimeoutError | ReadTimeoutError],
) -> None:
    error = error_type(endpoint_url=MEDIA_ENV["MEDIA_STORAGE_SECRET_KEY"])
    with patch.object(storage._client, "head_bucket", side_effect=error):  # pyright: ignore[reportPrivateUsage]
        with pytest.raises(MediaStorageConnectionError) as exc:
            storage.check_bucket()
    assert MEDIA_ENV["MEDIA_STORAGE_SECRET_KEY"] not in "".join(format_exception(exc.value))


def test_missing_objects(storage: MediaStorage) -> None:
    with Stubber(storage._client) as stub:  # pyright: ignore[reportPrivateUsage]
        stub.add_client_error("head_object", "404", http_status_code=404, expected_params=OBJECT)
        stub.add_client_error("get_object", "NoSuchKey", http_status_code=404, expected_params=OBJECT)
        assert not storage.exists(OBJECT["Key"])
        with pytest.raises(MediaStorageObjectMissing):
            _ = storage.download(OBJECT["Key"])
        stub.assert_no_pending_responses()


def test_missing_bucket_and_unexpected_s3_errors(storage: MediaStorage) -> None:
    with Stubber(storage._client) as stub:  # pyright: ignore[reportPrivateUsage]
        stub.add_client_error("head_bucket", "404", http_status_code=404, expected_params=BUCKET)
        stub.add_client_error("get_object", "NoSuchBucket", http_status_code=404, expected_params=OBJECT)
        stub.add_client_error("delete_object", "InternalError", http_status_code=500, expected_params=OBJECT)
        with pytest.raises(MediaStorageError, match="check the bucket"):
            storage.check_bucket()
        with pytest.raises(MediaStorageError, match="failed to download"):
            _ = storage.download(OBJECT["Key"])
        with pytest.raises(MediaStorageError, match="delete an object"):
            storage.delete(OBJECT["Key"])
        stub.assert_no_pending_responses()


def test_sdk_wire_logs_are_suppressed(storage: MediaStorage, caplog: pytest.LogCaptureFixture) -> None:
    logger = logging.getLogger("botocore.endpoint")
    caplog.set_level(logging.DEBUG, logger=logger.name)

    def log_request(**_kwargs: str) -> None:
        logger.debug("Authorization: %s", MEDIA_ENV["MEDIA_STORAGE_ACCESS_KEY"])

    with patch.object(storage._client, "head_bucket", side_effect=log_request):  # pyright: ignore[reportPrivateUsage]
        storage.check_bucket()
    logger.debug("unrelated SDK call")
    assert MEDIA_ENV["MEDIA_STORAGE_ACCESS_KEY"] not in caplog.text
    assert "unrelated SDK call" in caplog.text


def test_multipart_and_stream_operations(storage: MediaStorage) -> None:
    identifier = "synthetic-attachment"
    upload = dict(OBJECT, UploadId="upload")
    data = b"x" * 12
    raw = BytesIO(data)
    byte_range = "bytes=4-15"
    with Stubber(storage._client) as stub:  # pyright: ignore[reportPrivateUsage]
        stub.add_response("create_multipart_upload", {"UploadId": "upload"}, dict(
            OBJECT, ContentType="application/octet-stream", Metadata={"attachment-id": identifier},
        ))
        stub.add_response("list_multipart_uploads", {"Uploads": [
            {"Key": OBJECT["Key"], "UploadId": "upload"}, {"Key": OBJECT["Key"] + "-other", "UploadId": "other"},
        ]}, dict(BUCKET, Prefix=OBJECT["Key"]))
        stub.add_response("upload_part", {"ETag": '"part"'}, dict(upload, PartNumber=1, ContentLength=12, Body=data))
        stub.add_response("complete_multipart_upload", {}, dict(
            upload, MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": '"part"'}]},
        ))
        stub.add_response("head_object", {"ContentLength": 20, "Metadata": {"attachment-id": identifier}}, OBJECT)
        stub.add_response("get_object", {
            "Body": StreamingBody(raw, len(data)), "ContentRange": "bytes 4-15/20", "ContentLength": 12,
        }, dict(OBJECT, Range=byte_range))
        stub.add_client_error("abort_multipart_upload", "NoSuchUpload", http_status_code=404, expected_params=upload)
        key = OBJECT["Key"]
        upload_id = storage.initiate_multipart(key, identifier)
        assert storage.multipart_ids(key) == [upload_id]
        etag = storage.upload_part(key, upload_id, 1, data)
        storage.complete_multipart(key, upload_id, [(1, etag)])
        meta = storage.metadata(key)
        assert meta.size == 20 and meta.metadata["attachment-id"] == identifier
        stream = storage.open_download(key, (4, 15))
        try:
            assert stream.content_range == "bytes 4-15/20"
            assert stream.read() == data
            assert not stream.read()
        finally:
            stream.close()
        assert raw.closed
        storage.abort_multipart(key, upload_id)
        stub.assert_no_pending_responses()


def test_bounded_reads_and_invalid_storage_requests(storage: MediaStorage) -> None:
    key = OBJECT["Key"]
    with pytest.raises(ValueError):
        _ = storage.upload_part(key, "upload", 0, b"x")
    with pytest.raises(ValueError):
        _ = storage.open_download(key, (0, 50 * 1024 * 1024))
    raw = BytesIO(b"x" * (300 * 1024))
    with Stubber(storage._client) as stub:  # pyright: ignore[reportPrivateUsage]
        stub.add_response("get_object", {
            "Body": StreamingBody(raw, len(raw.getbuffer())), "ContentLength": len(raw.getbuffer()),
        }, OBJECT)
        stream = storage.open_download(key)
        try:
            assert raw.tell() == 0
            assert len(stream.read()) == 256 * 1024
            assert raw.tell() == 256 * 1024
            assert len(stream.read()) == 44 * 1024
        finally:
            stream.close()
        assert raw.closed
