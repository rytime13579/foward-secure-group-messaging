from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from alembic import command
from sqlalchemy import Engine, delete, insert, select, update
from sqlalchemy.exc import IntegrityError

from Server.models import (
    BrowserAccount, BrowserDevice, BrowserLiveConnection, BrowserSession, ChatGroup, EpochMember, Friendship,
    GroupAccountMember, GroupEpoch,
    MediaAttachment, Message, MessageAttachment, User, VoiceCall, VoiceDismissal, VoiceParticipant,
)
from .test_registration_and_invitation_migration import MEDIA, config, migration_engine as migration_engine


def test_main_schema_upgrade_protects_existing_data_and_voice_constraints(migration_engine: Engine) -> None:
    at = datetime.now(UTC)
    first, second = sorted([uuid4(), uuid4()])
    session, attachment, message, call = uuid4(), uuid4(), uuid4(), uuid4()
    with migration_engine.begin() as conn:
        cfg = config(conn)
        command.upgrade(cfg, MEDIA)
        for account, username in ((first, "one"), (second, "two")):
            _ = conn.execute(insert(BrowserAccount).values(account_id=account, username=username,
                                                          password_salt=b"s", password_hash=b"h"))
        _ = conn.execute(insert(User).values(user_id="browser", display_name="one", websocket_url="",
                                             signing_public_key=b"k" * 32))
        _ = conn.execute(insert(BrowserDevice).values(device_id="browser", account_id=first, is_root=True,
                                                     group_approved=True, signing_public_key=b"k" * 32))
        _ = conn.execute(insert(BrowserSession).values(session_id=session, account_id=first, device_id="browser",
                                                      token_digest=b"d" * 32, expires_at=at + timedelta(hours=1)))
        _ = conn.execute(insert(BrowserLiveConnection).values(
            connection_id=uuid4(), session_id=session, device_id="browser", token_digest=b"d" * 32,
            connected_at=at, expires_at=at + timedelta(seconds=30),
        ))
        _ = conn.execute(insert(Friendship).values(account_low=first, account_high=second))
        _ = conn.execute(insert(ChatGroup).values(group_id="old", group_name="Old", policy="equal-member",
                                                 founder_user_id="browser"))
        _ = conn.execute(insert(GroupAccountMember).values(group_id="old", account_id=first))
        _ = conn.execute(insert(GroupEpoch).values(group_id="old", epoch=0))
        _ = conn.execute(insert(EpochMember).values(group_id="old", epoch=0, user_id="browser"))
        _ = conn.execute(insert(Message).values(group_id="old", epoch=0, message_id=message, transcript_index=1,
                                               encrypted_sender_data=b"sender", ciphertext=b"ciphertext"))
        _ = conn.execute(insert(MediaAttachment).values(
            attachment_id=attachment, reservation_id=uuid4(), group_id="old", account_id=first, device_id="browser",
            storage_key="original", plaintext_bytes=12, ciphertext_bytes=64, actual_bytes=64, ciphertext_digest=b"x" * 32,
            format_version=1, chunk_bytes=1024, state="committed", completed_at=at,
            created_at=at, expires_at=at + timedelta(hours=1),
        ))
        _ = conn.execute(insert(MessageAttachment).values(group_id="old", message_id=message, attachment_id=attachment,
                                                         position=0))
        command.upgrade(cfg, "head")
        assert conn.scalar(select(BrowserAccount.username).where(BrowserAccount.account_id == first)) == "one"
        assert conn.scalar(select(BrowserDevice.is_root)) is True
        assert conn.scalar(select(BrowserSession.session_id)) == session
        assert conn.scalar(select(BrowserLiveConnection.voice_enabled)) is False
        assert conn.scalar(select(Friendship.account_high)) == second
        assert conn.scalar(select(GroupAccountMember.account_id)) == first
        assert conn.scalar(select(EpochMember.user_id)) == "browser"
        assert conn.scalar(select(ChatGroup.group_name)) == "Old"
        assert conn.scalar(select(Message.ciphertext)) == b"ciphertext"
        assert conn.scalar(select(MessageAttachment.attachment_id)) == attachment
        assert conn.scalar(select(MediaAttachment.storage_key)) == "original"
        assert conn.scalar(select(VoiceCall.call_id)) is None
        create = insert(VoiceCall).values(call_id=call, group_id="old", slot=1, created_at=at)
        _ = conn.execute(create)
        with pytest.raises(IntegrityError), conn.begin_nested():
            _ = conn.execute(create.values(call_id=uuid4()))
        join = insert(VoiceParticipant).values(
            call_id=call, device_id="browser", account_id=first, session_id=session, generation=uuid4(), account_slot=1,
            joined_at=at, last_activity_at=at, expires_at=at + timedelta(seconds=30),
        )
        _ = conn.execute(join)
        with pytest.raises(IntegrityError), conn.begin_nested():
            _ = conn.execute(update(VoiceCall).values(ended_at=at))
        _ = conn.execute(delete(VoiceParticipant))
        _ = conn.execute(update(VoiceCall).values(ended_at=at))
        with pytest.raises(IntegrityError), conn.begin_nested():
            _ = conn.execute(join)
        _ = conn.execute(insert(ChatGroup).values(group_id="transient", group_name="Test", founder_user_id="browser"))
        new = uuid4()
        _ = conn.execute(create.values(call_id=new, group_id="transient"))
        _ = conn.execute(join.values(call_id=new))
        _ = conn.execute(insert(VoiceDismissal).values(call_id=new, device_id="browser"))
        _ = conn.execute(delete(ChatGroup).where(ChatGroup.group_id == "transient"))
        assert conn.scalar(select(VoiceParticipant.device_id)) is None
        assert conn.scalar(select(VoiceDismissal.call_id)) is None
        assert conn.scalar(select(VoiceCall.call_id).where(VoiceCall.call_id == new)) is None
        command.downgrade(cfg, MEDIA)
        assert conn.scalar(select(MediaAttachment.storage_key)) == "original"
