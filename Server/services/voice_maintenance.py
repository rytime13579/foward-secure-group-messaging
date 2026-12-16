"""One bounded, multi-worker-safe cleanup loop per API lifespan."""

import asyncio
from datetime import UTC, datetime, timedelta
import logging

from sqlalchemy import delete, select
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool

from ..core import dependencies
from ..core.config import get_voice_settings
from ..models import ChatGroup, VoiceCall, VoiceParticipant, VoiceRequestWindow
from .delivery_retention import lock_revocation
from .voice_access import participants
from .voice_cleanup import reconcile

logger = logging.getLogger(__name__)
_BATCH = 64


def sweep(at: datetime | None = None) -> None:
    """Claim a small batch, skipping groups currently mutating on another worker."""
    settings = get_voice_settings()
    at = at or datetime.now(UTC)
    with dependencies.get_session_factory().begin() as db:
        lock_revocation(db)
        valid = participants(None, at).with_only_columns(VoiceParticipant.device_id)
        stale = select(VoiceCall.group_id).outerjoin(VoiceParticipant).where(
            VoiceCall.ended_at.is_(None),
            VoiceParticipant.device_id.is_(None) | VoiceParticipant.device_id.not_in(valid),
        )
        groups = list(db.scalars(select(ChatGroup.group_id).where(ChatGroup.group_id.in_(stale))
                                 .order_by(ChatGroup.group_id).limit(_BATCH).with_for_update(skip_locked=True)))
        for group_id in groups:
            reconcile(db, group_id, at)
        history = select(VoiceCall.call_id).where(
            VoiceCall.ended_at <= at - timedelta(seconds=settings.history_seconds),
        ).order_by(VoiceCall.ended_at).limit(_BATCH * 8).with_for_update(skip_locked=True)
        _ = db.execute(delete(VoiceCall).where(VoiceCall.call_id.in_(history)))
        windows = select(VoiceRequestWindow.account_id).where(
            VoiceRequestWindow.minute < int(at.timestamp()) // 60 - 1,
        ).limit(_BATCH * 8).with_for_update(skip_locked=True)
        _ = db.execute(delete(VoiceRequestWindow).where(VoiceRequestWindow.account_id.in_(windows)))


async def maintain() -> None:
    while True:
        await asyncio.sleep(get_voice_settings().cleanup_seconds)
        try:
            await run_in_threadpool(sweep)
        except SQLAlchemyError:
            logger.warning("Voice lease cleanup will retry after a database failure")
