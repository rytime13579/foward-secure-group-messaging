import re
from collections.abc import AsyncIterator
from dataclasses import dataclass
from functools import lru_cache
from typing import Annotated, final, override
from uuid import UUID

from anyio import CancelScope, CapacityLimiter, WouldBlock, fail_after
from fastapi import APIRouter, Depends, Header, HTTPException, Path, Request, Response
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect
from starlette.responses import StreamingResponse
from starlette.types import Receive, Scope, Send

from Server.core.config import AttachmentSettings, S3_MAX_PARTS, get_attachment_settings
from Server.core.dependencies import browser_cookie
from Server.schemas.media_attachment import AttachmentLimits, AttachmentReservation, AttachmentStatus, UploadedPart
from Server.services import attachments, browser_auth
from Server.services.media_storage import (
    MediaStorage, MediaStorageError, MediaStorageObjectMissing, ObjectStream, get_media_storage,
)

from .groups import Database, GroupId

router = APIRouter(
    prefix="/{group_id}/attachments", tags=["Attachments"],
    responses={401: {"description": "Missing or invalid authentication"},
               403: {"description": "Approved browser and current group membership required"},
               429: {"description": "Attachment quota or request limit reached"},
               503: {"description": "Attachment service unavailable"}},
)
PartNumber = Annotated[int, Path(ge=1, le=S3_MAX_PARTS)]
OCTET_STREAM = "application/octet-stream"
NO_STORE = {"Cache-Control": "private, no-store"}
BINARY_CONTENT = {OCTET_STREAM: {"schema": {"type": "string", "format": "binary"}}}


@dataclass(frozen=True)
class Access:
    owner: attachments.Owner
    store: MediaStorage
    limits: AttachmentSettings


def access(
    group_id: GroupId, request: Request, db: Database, response: Response,
    token: Annotated[str | None, Depends(browser_cookie)],
) -> Access:
    response.headers.update(NO_STORE)
    with attachments.attachment_errors():
        with db.begin():
            session = browser_auth.require_session(db, token)
            if request.method not in {"GET", "HEAD", "OPTIONS"}:
                browser_auth.require_same_origin(request)
            assert session.device_id is not None
            owner = attachments.authorize(db, session.device_id, group_id)
            try:
                limits = get_attachment_settings()
            except ValueError:
                raise HTTPException(503, "Attachment limits are unavailable") from None
            attachments.rate_limit(db, owner.account_id, limits.account_requests_per_minute)
        try:
            store = get_media_storage()
        except ValueError:
            raise HTTPException(503, "Attachment storage is unavailable") from None
        if store is None:
            raise HTTPException(503, "Attachment storage is unavailable")
    return Access(owner, store, limits)


Authorized = Annotated[Access, Depends(access)]


@lru_cache(maxsize=1)
def transfer_limiter(capacity: int) -> CapacityLimiter:
    return CapacityLimiter(capacity)


def acquire_transfer(auth: Access) -> CapacityLimiter:
    limiter = transfer_limiter(auth.limits.transfers_per_process)
    try:
        limiter.acquire_nowait()
    except WouldBlock:
        raise HTTPException(429, "Attachment transfers are busy", headers={"Retry-After": "1"}) from None
    return limiter


async def bounded_body(request: Request, media_type: str, limit: int, timeout: int) -> bytes:
    if request.headers.get("content-type", "").partition(";")[0].strip().lower() != media_type:
        raise HTTPException(415, f"Expected {media_type}")
    if request.headers.get("content-encoding", "identity").lower() != "identity":
        raise HTTPException(415, "Expected an unencoded request body")
    body = bytearray()
    try:
        with fail_after(timeout):
            async for block in request.stream():
                if len(body) + len(block) > limit:
                    raise HTTPException(413, "Attachment request body exceeds its limit")
                body.extend(block)
    except TimeoutError:
        raise HTTPException(408, "Attachment request body timed out") from None
    except ClientDisconnect:
        raise HTTPException(400, "Attachment request body was interrupted") from None
    return bytes(body)


@router.get("", summary="Read attachment limits and the current upload layout")
def limits(auth: Authorized) -> AttachmentLimits:
    return AttachmentLimits(
        chunk_bytes=auth.limits.chunk_bytes, max_plaintext_bytes=auth.limits.max_plaintext_bytes,
        max_message_plaintext_bytes=auth.limits.max_message_plaintext_bytes, max_per_message=auth.limits.max_per_message,
        max_range_bytes=auth.limits.max_range_bytes,
    )


@router.post("", summary="Reserve an encrypted attachment upload", openapi_extra={
    "requestBody": {"required": True, "content": {"application/json": {
        "schema": AttachmentReservation.model_json_schema(),
    }}},
}, responses={409: {}, 413: {}, 415: {}, 422: {}})
async def reserve(request: Request, auth: Authorized, db: Database) -> AttachmentStatus:
    body = await bounded_body(request, "application/json", 4096, auth.limits.body_timeout_seconds)
    try:
        data = AttachmentReservation.model_validate_json(body)
    except ValidationError:
        raise HTTPException(422, "Invalid attachment reservation") from None
    with attachments.attachment_errors():
        return await run_in_threadpool(attachments.reserve, db, auth.owner, auth.limits, data)


@router.get("/{attachment_id}", summary="Get an owned upload and its accepted parts", responses={404: {}})
def status(attachment_id: UUID, auth: Authorized, db: Database) -> AttachmentStatus:
    with attachments.attachment_errors(), db.begin():
        attachments.check_owner_access(db, auth.owner)
        return attachments.status(db, attachments.owned(db, auth.owner, attachment_id))


@router.put("/{attachment_id}/parts/{number}", summary="Upload one encrypted part",
            openapi_extra={"requestBody": {"required": True, "content": BINARY_CONTENT}},
            responses={404: {}, 408: {}, 409: {}, 410: {}, 413: {}, 415: {}, 422: {}})
async def upload_part(
    attachment_id: UUID, number: PartNumber, request: Request, auth: Authorized, db: Database,
) -> UploadedPart:
    with attachments.attachment_errors():
        expected = await run_in_threadpool(attachments.expected_part, db, auth.owner, attachment_id, number)
        limiter = acquire_transfer(auth)
        try:
            body = await bounded_body(request, OCTET_STREAM, expected, auth.limits.body_timeout_seconds)
            if len(body) != expected:
                raise HTTPException(422, "Incorrect ciphertext part size")
            return await run_in_threadpool(attachments.upload_part, db, auth.store, auth.owner, attachment_id, number, body)
        finally:
            limiter.release()


@router.post("/{attachment_id}/complete", summary="Complete and verify an owned upload",
             responses={404: {}, 409: {}, 410: {}, 422: {}})
async def complete(attachment_id: UUID, auth: Authorized, db: Database) -> AttachmentStatus:
    limiter = acquire_transfer(auth)
    try:
        with attachments.attachment_errors():
            return await run_in_threadpool(attachments.complete, db, auth.store, auth.owner, attachment_id)
    finally:
        limiter.release()


@router.delete("/{attachment_id}", status_code=204, summary="Cancel an owned uncommitted upload",
               responses={404: {}, 409: {}})
def cancel(attachment_id: UUID, auth: Authorized, db: Database) -> Response:
    with attachments.attachment_errors():
        attachments.cancel(db, auth.owner, attachment_id)
    return Response(status_code=204, headers=NO_STORE)


def ciphertext_range(value: str | None, size: int, limit: int) -> tuple[int, int] | None:
    if value is None:
        return None
    match = re.fullmatch(r"bytes=([0-9]{0,19})-([0-9]{0,19})", value.strip(), re.IGNORECASE)
    if match:
        first, last = match.groups()
        if first or last:
            start = int(first) if first else max(0, size - int(last))
            end = min(int(last), size - 1) if first and last else size - 1
            if start <= end and end - start + 1 <= limit:
                return start, end
    raise HTTPException(416, "Invalid or oversized ciphertext byte range", headers={
        **NO_STORE, "Content-Range": f"bytes */{size}", "Accept-Ranges": "bytes",
    })


def open_download(
    db: Database, auth: Access, attachment_id: UUID, range_header: str | None,
) -> tuple[ObjectStream, dict[str, str], int]:
    with db.begin():
        item = attachments.readable(db, auth.owner, attachment_id)
        key, size = item.storage_key, item.ciphertext_bytes

    bounds = ciphertext_range(range_header, size, auth.limits.max_range_bytes)
    headers = {**NO_STORE, "Accept-Ranges": "bytes", "X-Content-Type-Options": "nosniff"}
    expected_size = size
    if bounds is not None:
        start, end = bounds
        expected_size = end - start + 1
        headers["Content-Range"] = f"bytes {start}-{end}/{size}"
    headers["Content-Length"] = str(expected_size)
    try:
        stream = auth.store.open_download(key, bounds)
    except MediaStorageObjectMissing:
        raise HTTPException(404, "Attachment ciphertext is unavailable", headers=NO_STORE) from None
    if stream.size != expected_size or stream.content_range != headers.get("Content-Range"):
        stream.close()
        raise MediaStorageError("Unexpected ciphertext response")
    return stream, headers, 206 if bounds is not None else 200


@final
class CiphertextResponse(StreamingResponse):
    def __init__(self, stream: ObjectStream, headers: dict[str, str], status_code: int, limiter: CapacityLimiter) -> None:
        self.stream = stream
        self.limiter = limiter
        super().__init__(self.chunks(), media_type=OCTET_STREAM, headers=headers, status_code=status_code)

    async def chunks(self) -> AsyncIterator[bytes]:
        remaining = self.stream.size
        while block := await run_in_threadpool(self.stream.read):
            remaining -= len(block)
            if remaining < 0:
                raise MediaStorageError("Ciphertext stream exceeded the expected size")
            yield block
        if remaining:
            raise MediaStorageError("Ciphertext stream ended before the expected size")

    @override
    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            with CancelScope(shield=True):
                try:
                    await run_in_threadpool(self.stream.close)
                finally:
                    self.limiter.release()


@router.get("/{attachment_id}/content", summary="Download committed ciphertext or one ciphertext byte range",
            response_class=StreamingResponse, responses={
                200: {"content": BINARY_CONTENT},
                206: {"content": BINARY_CONTENT}, 404: {}, 416: {},
            })
async def download(
    attachment_id: UUID, auth: Authorized, db: Database,
    range_header: Annotated[list[str] | None, Header(alias="Range")] = None,
) -> StreamingResponse:
    limiter = acquire_transfer(auth)
    try:
        with attachments.attachment_errors():
            requested_range = ",".join(range_header) if range_header else None
            stream, headers, status_code = await run_in_threadpool(
                open_download, db, auth, attachment_id, requested_range,
            )
        return CiphertextResponse(stream, headers, status_code, limiter)
    except BaseException:
        limiter.release()
        raise
