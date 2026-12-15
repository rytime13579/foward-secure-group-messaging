"""Binary object storage backed by a configured S3-compatible bucket."""

import logging
from collections.abc import Callable, Sequence
from contextvars import ContextVar
from dataclasses import dataclass
from functools import lru_cache, wraps
from typing import TYPE_CHECKING, final

from boto3.session import Session
from botocore.config import Config
from botocore.response import StreamingBody
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    ConnectionError as S3ConnectionError,
    HTTPClientError,
)

from Server.core.config import MAX_ATTACHMENT_CHUNK, S3_MAX_PARTS, MediaStorageSettings, get_media_storage_settings
from Server.services.attachment_layout import MAX_PART_OVERHEAD

if TYPE_CHECKING:
    from mypy_boto3_s3.type_defs import CompletedPartTypeDef, GetObjectRequestTypeDef

STREAM_CHUNK_BYTES = 256 * 1024
MAX_PART_BYTES = MAX_ATTACHMENT_CHUNK + MAX_PART_OVERHEAD


class MediaStorageError(RuntimeError):
    """The object store could not complete a request."""


class MediaStorageAccessError(MediaStorageError):
    """The server rejected the credentials or denied the operation."""


class MediaStorageConnectionError(MediaStorageError):
    """The server or response stream could not be reached or read."""


class MediaStorageUploadMissing(MediaStorageError):
    """The multipart upload has already ended."""


class MediaStorageObjectMissing(MediaStorageError):
    """The requested key does not exist."""


_media_request = ContextVar("media_storage_request", default=False)


def _sdk_log_filter(_record: logging.LogRecord) -> bool:
    return not _media_request.get()


def _storage_errors[**P, R](
    operation: str, *, object_lookup: bool = False,
) -> Callable[[Callable[P, R]], Callable[P, R]]:
    def decorate(method: Callable[P, R]) -> Callable[P, R]:
        @wraps(method)
        def call(*args: P.args, **kwargs: P.kwargs) -> R:
            # SDK wire logs can contain signed Authorization headers and raw server responses.
            # Filter them only while this service is calling the SDK.
            for name, logger in logging.Logger.manager.loggerDict.copy().items():
                if name.split(".", 1)[0] in {"boto3", "botocore", "urllib3"} and isinstance(logger, logging.Logger):
                    logger.addFilter(_sdk_log_filter)
            token = _media_request.set(True)
            try:
                return method(*args, **kwargs)
            except ClientError as error:
                code = error.response.get("Error", {}).get("Code", "")
                status = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
                if status in {401, 403} or code in {"AccessDenied", "InvalidAccessKeyId", "SignatureDoesNotMatch"}:
                    failure = MediaStorageAccessError(f"Media storage denied {operation}")
                elif code == "NoSuchUpload":
                    failure = MediaStorageUploadMissing("Media storage upload was not found")
                elif object_lookup and code in {"NoSuchKey", "NotFound", "404"}:
                    failure = MediaStorageObjectMissing("Media storage object was not found")
                else:
                    failure = MediaStorageError(f"Media storage failed to {operation}")
            except (S3ConnectionError, HTTPClientError, OSError):
                failure = MediaStorageConnectionError(f"Media storage connection failed during {operation}")
            except (BotoCoreError, KeyError, ValueError):
                failure = MediaStorageError(f"Media storage failed to {operation}")
            finally:
                _media_request.reset(token)

            # SDK exceptions may include headers, URLs, request parameters, or server-provided text.
            raise failure from None

        return call

    return decorate


@dataclass(frozen=True)
class ObjectMetadata:
    size: int
    metadata: dict[str, str]


@dataclass(frozen=True)
class ObjectStream:
    body: StreamingBody
    size: int
    content_range: str | None

    @_storage_errors("read an object stream")
    def read(self) -> bytes:
        return self.body.read(STREAM_CHUNK_BYTES)

    @_storage_errors("close an object stream")
    def close(self) -> None:
        self.body.close()


@final
class MediaStorage:
    @_storage_errors("configure the S3 client")
    def __init__(self, settings: MediaStorageSettings) -> None:
        self._bucket = settings.bucket
        session = Session(
            aws_access_key_id=settings.access_key.get_secret_value(),
            aws_secret_access_key=settings.secret_key.get_secret_value(),
            region_name=settings.region,
        )
        # Only the S3 overload has service stubs installed.
        self._client = session.client(  # pyright: ignore[reportUnknownMemberType]
            "s3",
            endpoint_url=settings.endpoint,
            config=Config(
                signature_version="s3v4",
                s3={"addressing_style": "path"},
                connect_timeout=3,
                read_timeout=5,
                retries={"mode": "standard", "total_max_attempts": 2},
                proxies={},
                request_checksum_calculation="when_required",
                response_checksum_validation="when_required",
            ),
        )

    @_storage_errors("check the bucket")
    def check_bucket(self) -> None:
        """Verify that the server accepts the credentials and grants access to the bucket."""
        _ = self._client.head_bucket(Bucket=self._bucket)

    @_storage_errors("upload an object")
    def upload(self, key: str, data: bytes) -> None:
        _ = self._client.put_object(Bucket=self._bucket, Key=key, Body=data)

    @_storage_errors("download an object", object_lookup=True)
    def download(self, key: str) -> bytes:
        body = self._client.get_object(Bucket=self._bucket, Key=key)["Body"]
        try:
            return body.read()
        finally:
            body.close()

    @_storage_errors("check an object", object_lookup=True)
    def _check_object(self, key: str) -> None:
        _ = self._client.head_object(Bucket=self._bucket, Key=key)

    def exists(self, key: str) -> bool:
        try:
            self._check_object(key)
        except MediaStorageObjectMissing:
            return False
        return True

    @_storage_errors("delete an object")
    def delete(self, key: str) -> None:
        _ = self._client.delete_object(Bucket=self._bucket, Key=key)

    @_storage_errors("initiate a multipart upload")
    def initiate_multipart(self, key: str, attachment_id: str) -> str:
        result = self._client.create_multipart_upload(
            Bucket=self._bucket, Key=key, ContentType="application/octet-stream",
            Metadata={"attachment-id": attachment_id},
        )
        return result["UploadId"]

    @_storage_errors("find multipart uploads")
    def multipart_ids(self, key: str) -> list[str]:
        # An initiation whose reply was lost can be recovered by the exact application-owned key.
        result: list[str] = []
        pages = self._client.get_paginator("list_multipart_uploads")
        for page in pages.paginate(Bucket=self._bucket, Prefix=key):
            for upload in page.get("Uploads", []):
                upload_id = upload.get("UploadId")
                if upload.get("Key") == key:
                    if not upload_id:
                        raise MediaStorageError("Media storage returned an invalid multipart upload")
                    result.append(upload_id)
        return result

    def upload_part(self, key: str, upload_id: str, number: int, data: bytes) -> str:
        if not (1 <= number <= S3_MAX_PARTS and 0 < len(data) <= MAX_PART_BYTES):
            raise ValueError("Invalid multipart part")
        return self._upload_part(key, upload_id, number, data)

    @_storage_errors("upload a multipart part")
    def _upload_part(self, key: str, upload_id: str, number: int, data: bytes) -> str:
        result = self._client.upload_part(
            Bucket=self._bucket, Key=key, UploadId=upload_id, PartNumber=number,
            ContentLength=len(data), Body=data,
        )
        return result["ETag"]

    @_storage_errors("complete a multipart upload")
    def complete_multipart(self, key: str, upload_id: str, parts: Sequence[tuple[int, str]]) -> None:
        manifest: list[CompletedPartTypeDef] = [{"PartNumber": number, "ETag": etag} for number, etag in parts]
        _ = self._client.complete_multipart_upload(
            Bucket=self._bucket, Key=key, UploadId=upload_id, MultipartUpload={"Parts": manifest},
        )

    def abort_multipart(self, key: str, upload_id: str) -> None:
        try:
            self._abort_multipart(key, upload_id)
        except MediaStorageUploadMissing:
            pass

    @_storage_errors("abort a multipart upload")
    def _abort_multipart(self, key: str, upload_id: str) -> None:
        _ = self._client.abort_multipart_upload(Bucket=self._bucket, Key=key, UploadId=upload_id)

    @_storage_errors("read object metadata", object_lookup=True)
    def metadata(self, key: str) -> ObjectMetadata:
        result = self._client.head_object(Bucket=self._bucket, Key=key)
        return ObjectMetadata(result["ContentLength"], result.get("Metadata", {}))

    def open_download(self, key: str, byte_range: tuple[int, int] | None = None) -> ObjectStream:
        if byte_range is not None and not (0 <= byte_range[0] <= byte_range[1]
                                           < byte_range[0] + MAX_PART_BYTES):
            raise ValueError("Invalid ciphertext byte range")
        return self._open_download(key, byte_range)

    @_storage_errors("open an object stream", object_lookup=True)
    def _open_download(self, key: str, byte_range: tuple[int, int] | None) -> ObjectStream:
        params: GetObjectRequestTypeDef = {"Bucket": self._bucket, "Key": key}
        if byte_range is not None:
            params["Range"] = f"bytes={byte_range[0]}-{byte_range[1]}"
        result = self._client.get_object(**params)
        body = result["Body"]
        try:
            return ObjectStream(body, result["ContentLength"], result.get("ContentRange"))
        except BaseException:
            body.close()
            raise


@lru_cache(maxsize=1)
def get_media_storage() -> MediaStorage | None:
    settings = get_media_storage_settings()
    return MediaStorage(settings) if settings is not None else None
