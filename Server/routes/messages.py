from collections.abc import Generator
from contextlib import contextmanager
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Body, HTTPException, Path, Query

from ..schemas.archive_batch import ArchiveBatch
from ..schemas.archive_receipt import ArchiveReceipt
from ..schemas.archive_status import ArchiveStatus
from ..schemas.archived_message_response import ArchivedMessageResponse
from ..schemas.encrypted_message_upload import EncryptedMessageUpload
from ..schemas.transcript_entry import TranscriptEntry
from ..services import archive
from .groups import Caller, Database, Epoch, GroupId, group_errors

router = APIRouter(tags=["Messages"], responses={401: {"description": "Missing or invalid bearer token"}})
Index = Annotated[int, Path(gt=0, le=2**63 - 1)]


UploadBody = Annotated[EncryptedMessageUpload, Body(examples=[{
    "epoch": 0, "encrypted_sender_data": "AQI=", "ciphertext": "AwQ="
}])]


@contextmanager
def archive_errors() -> Generator[None, None, None]:
    with group_errors():
        try:
            yield
        except archive.ArchiveFull:
            raise HTTPException(409, "The active epoch is full", headers={"X-Archive-Rejection": "epoch-full"}) from None
        except archive.ArchiveClosed:
            raise HTTPException(409, "The message epoch has closed", headers={"X-Archive-Rejection": "epoch-closed"}) from None
        except archive.AttachmentUnavailable as exc:
            raise HTTPException(409, str(exc), headers={"X-Archive-Rejection": "attachment-unavailable"}) from None
        except archive.ArchiveNotFound as exc:
            raise HTTPException(404, str(exc)) from exc
        except archive.ArchivePruned as exc:
            raise HTTPException(410, str(exc)) from exc


@router.get(
    "/{group_id}/epochs/{epoch}/messages", response_model_exclude_unset=True, summary="Read an enrolled device's epoch batch",
    responses={403: {"description": "Caller lacks membership in this epoch"},
               404: {"description": "Unknown group"}, 410: {"description": "Acknowledged batch was pruned"}},
)
def batch(group_id: GroupId, epoch: Epoch, caller: Caller, db: Database) -> ArchiveBatch:
    with archive_errors():
        return archive.batch(db, group_id, caller.user_id, epoch)


@router.put("/{group_id}/messages/{message_ref}", summary="Archive an encrypted message",
            responses={403: {"description": "Caller was outside the packet epoch"},
                        404: {"description": "Unknown group or epoch"},
                        409: {"description": "Message UUID already holds different content"}})

def upload(
    group_id: GroupId, 
    message_ref: UUID, 
    packet: UploadBody,
    caller: Caller, 
    db: Database
) -> ArchiveReceipt:
    """Supply a client UUID and standard Base64 for encrypted_sender_data and ciphertext.
    Optionally supply the ordered UUIDs of verified uploads owned by this browser.
    Identical ciphertext and attachment-list retries return the original transcript index.
    """
    if packet.attachment_ids and not caller.is_browser:
        raise HTTPException(403, "An approved browser session is required to publish attachments")
    with archive_errors():
        return archive.upload(db, group_id, message_ref, caller.user_id, packet)


@router.get("/{group_id}/messages", summary="List readable transcript entries",
            responses={403: {"description": "Current membership required"},
                        404: {"description": "Unknown group"}})

def transcript(group_id: GroupId, caller: Caller, db: Database) -> list[TranscriptEntry]:
    """List entries for a current member in epochs they participated in."""
    with archive_errors():
        return archive.transcript(db, group_id, caller.user_id)


@router.get("/{group_id}/messages/status", responses={403: {"description": "Epoch membership required"},
                                                     404: {"description": "Unknown group"}})
def status(
    group_id: GroupId, caller: Caller, db: Database,
    epoch: Annotated[int | None, Query(ge=0, le=2**63 - 1)] = None,
) -> ArchiveStatus:
    with archive_errors():
        return archive.status(db, group_id, caller.user_id, epoch)


@router.get("/{group_id}/messages/{message_ref}", response_model_exclude_unset=True, summary="Retrieve ciphertext by transcript index",
            responses={403: {"description": "Current membership required"},
                        404: {"description": "Unknown group or index outside readable history"}})

def retrieve(
    group_id: GroupId, 
    message_ref: Index, 
    caller: Caller,
    db: Database
) -> ArchivedMessageResponse:
    """Supply a positive transcript index. Reading requires current and message-epoch membership."""
    with archive_errors():
        return archive.retrieve(db, group_id, message_ref, caller.user_id)
