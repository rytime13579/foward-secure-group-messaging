"""Binary object storage backed by a configured S3-compatible bucket."""

import logging
from collections.abc import Callable
from contextvars import ContextVar
from functools import wraps
from typing import final

from boto3.session import Session
from botocore.config import Config
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    ConnectionError as S3ConnectionError,
    HTTPClientError,
)

from Server.core.config import MediaStorageSettings


class MediaStorageError(RuntimeError):
    """The object store could not complete a request."""


class MediaStorageAccessError(MediaStorageError):
    """The server rejected the credentials or denied the operation."""


class MediaStorageConnectionError(MediaStorageError):
    """The server or response stream could not be reached or read."""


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
                elif object_lookup and code in {"NoSuchKey", "NotFound", "404"}:
                    failure = MediaStorageObjectMissing("Media storage object was not found")
                else:
                    failure = MediaStorageError(f"Media storage failed to {operation}")
            except (S3ConnectionError, HTTPClientError, OSError):
                failure = MediaStorageConnectionError(f"Media storage connection failed during {operation}")
            except (BotoCoreError, ValueError):
                failure = MediaStorageError(f"Media storage failed to {operation}")
            finally:
                _media_request.reset(token)

            # SDK exceptions may include headers, URLs, request parameters, or server-provided text.
            raise failure from None

        return call

    return decorate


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
