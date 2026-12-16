import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from uuid import UUID

import pytest
from sqlalchemy import UniqueConstraint
from sqlalchemy.dialects.postgresql import dialect
from sqlalchemy.schema import CreateTable

from Server import models
from Server.core.database import Base


COLUMNS = {
    "voice_calls": {"call_id": "UUID", "group_id": "TEXT", "slot": "INTEGER", "creator_account_id": "UUID",
                    "creator_device_id": "TEXT", "created_at": "TIMESTAMP WITH TIME ZONE",
                    "ended_at": "TIMESTAMP WITH TIME ZONE", "active": "BOOLEAN"},
    "voice_participants": {"device_id": "TEXT", "account_id": "UUID", "account_slot": "INTEGER", "call_id": "UUID",
                           "active": "BOOLEAN", "session_id": "UUID", "generation": "UUID", "socket_id": "UUID",
                           "last_sequence": "BIGINT", "joined_at": "TIMESTAMP WITH TIME ZONE",
                           "last_activity_at": "TIMESTAMP WITH TIME ZONE", "expires_at": "TIMESTAMP WITH TIME ZONE"},
    "voice_dismissals": {"call_id": "UUID", "device_id": "TEXT"},
    "voice_request_windows": {"account_id": "UUID", "minute": "BIGINT", "actions": "INTEGER",
                              "starts": "INTEGER", "credentials": "INTEGER", "signals": "INTEGER", "signal_bytes": "BIGINT"},
    "media_attachments": {
        "attachment_id": "UUID", "reservation_id": "UUID", "group_id": "TEXT", "account_id": "UUID",
        "device_id": "TEXT", "storage_key": "TEXT", "plaintext_bytes": "BIGINT", "ciphertext_bytes": "BIGINT",
        "actual_bytes": "BIGINT", "ciphertext_digest": "BYTEA", "format_version": "INTEGER", "chunk_bytes": "INTEGER",
        "state": "TEXT", "upload_id": "TEXT", "created_at": "TIMESTAMP WITH TIME ZONE",
        "expires_at": "TIMESTAMP WITH TIME ZONE", "completed_at": "TIMESTAMP WITH TIME ZONE",
        "storage_write_until": "TIMESTAMP WITH TIME ZONE", "cleanup_after": "TIMESTAMP WITH TIME ZONE", "cleanup_reason": "TEXT",
    },
    "attachment_parts": {"attachment_id": "UUID", "number": "INTEGER", "size_bytes": "INTEGER", "digest": "BYTEA",
                         "etag": "TEXT"},
    "message_attachments": {"group_id": "TEXT", "message_id": "UUID", "position": "INTEGER", "attachment_id": "UUID"},
    "attachment_recipients": {"attachment_id": "UUID", "account_id": "UUID"},
    "attachment_request_windows": {"account_id": "UUID", "minute": "BIGINT", "requests": "INTEGER"},
    "group_account_members": {"group_id": "TEXT", "account_id": "UUID"},
    "device_join_requests": {"request_id": "UUID", "group_id": "TEXT", "account_id": "UUID",
                             "device_id": "TEXT", "package_id": "TEXT", "status": "TEXT", "joined_epoch": "BIGINT"},
    "friend_requests": {"request_id": "UUID", "sender_id": "UUID", "recipient_id": "UUID",
                        "status": "TEXT", "created_at": "TIMESTAMP WITH TIME ZONE"},
    "friendships": {"account_low": "UUID", "account_high": "UUID"},
    "history_pairings": {"pairing_id": "UUID", "account_id": "UUID", "requester_id": "TEXT",
                         "requester_session": "UUID", "expires_at": "TIMESTAMP WITH TIME ZONE", "public_key": "BYTEA",
                         "approver_session": "UUID", "response_key": "BYTEA", "ciphertext": "BYTEA"},
    "history_backups": {"account_id": "UUID", "version": "BIGINT", "salt": "BYTEA", "ciphertext": "BYTEA"},
    "history_entries": {"account_id": "UUID", "message_id": "TEXT", "sequence": "BIGINT",
                        "key_version": "BIGINT", "ciphertext": "BYTEA"},
    "browser_accounts": {"account_id": "UUID", "username": "TEXT", "password_salt": "BYTEA", "password_hash": "BYTEA",
                         "group_bootstrap": "BOOLEAN"},
    "browser_devices": {"device_id": "TEXT", "account_id": "UUID", "signing_public_key": "BYTEA",
                        "revoked_at": "TIMESTAMP WITH TIME ZONE", "group_approved": "BOOLEAN", "is_root": "BOOLEAN", "browser_name": "TEXT", "os_name": "TEXT", "label": "TEXT"},
    "browser_sessions": {"session_id": "UUID", "token_digest": "BYTEA", "account_id": "UUID",
                         "device_id": "TEXT", "expires_at": "TIMESTAMP WITH TIME ZONE", "signup_bootstrap": "BOOLEAN"},
    "browser_login_requests": {"request_id": "UUID", "session_id": "UUID", "signing_public_key": "BYTEA",
                               "code_digest": "BYTEA", "state": "TEXT", "attempts": "INTEGER",
                               "created_at": "TIMESTAMP WITH TIME ZONE", "expires_at": "TIMESTAMP WITH TIME ZONE",
                               "browser_name": "TEXT", "os_name": "TEXT", "history_recipient_key": "BYTEA",
                               "history_sender_key": "BYTEA", "history_ciphertext": "BYTEA"},
    "browser_live_connections": {"connection_id": "UUID", "device_id": "TEXT", "session_id": "UUID",
                                 "voice_enabled": "BOOLEAN",
                                 "token_digest": "BYTEA", "connected_at": "TIMESTAMP WITH TIME ZONE",
                                 "expires_at": "TIMESTAMP WITH TIME ZONE"},
    "epoch_rotation_turns": {"group_id": "TEXT", "epoch": "BIGINT", "device_id": "TEXT",
                             "connected_at": "TIMESTAMP WITH TIME ZONE", "deadline": "TIMESTAMP WITH TIME ZONE",
                             "token": "UUID", "skipped_device_ids": "JSON"},
    "users": {
        "user_id": "TEXT",
        "display_name": "TEXT",
        "websocket_url": "TEXT",
        "signing_public_key": "BYTEA",
    },
    "key_packages": {
        "package_id": "TEXT",
        "owner_user_id": "TEXT",
        "credential": "BYTEA",
        "init_public_key": "BYTEA",
        "leaf_public_key": "BYTEA",
        "signing_public_key": "BYTEA",
        "signature": "BYTEA",
    },
    "package_claims": {
        "package_id": "TEXT",
        "inviter_user_id": "TEXT",
        "request_id": "UUID",
    },
    "chat_groups": {
        "group_id": "TEXT",
        "group_name": "TEXT",
        "founder_user_id": "TEXT",
        "policy": "TEXT",
        "next_transcript_index": "BIGINT",
    },
    "group_epochs": {
        "group_id": "TEXT",
        "epoch": "BIGINT",
        "delivery_pruned": "BOOLEAN",
        "transcript_hash": "BYTEA",
        "committer_user_id": "TEXT",
        "previous_message_count": "BIGINT",
    },
    "epoch_members": {
        "group_id": "TEXT",
        "epoch": "BIGINT",
        "user_id": "TEXT",
    },
    "messages": {
        "group_id": "TEXT",
        "message_id": "UUID",
        "epoch": "BIGINT",
        "transcript_index": "BIGINT",
        "encrypted_sender_data": "BYTEA",
        "ciphertext": "BYTEA",
        "payload_digest": "BYTEA",
    },
    "registration_challenges": {
        "challenge_id": "UUID", "user_id": "TEXT", "signing_public_key": "BYTEA",
        "nonce": "BYTEA", "created_at": "TIMESTAMP WITH TIME ZONE",
        "expires_at": "TIMESTAMP WITH TIME ZONE", "consumed_at": "TIMESTAMP WITH TIME ZONE",
    },
    "api_credentials": {
        "user_id": "TEXT", "token_digest": "BYTEA", "created_at": "TIMESTAMP WITH TIME ZONE",
    },
    "membership_deliveries": {
        "delivery_id": "UUID", "group_id": "TEXT", "epoch": "BIGINT", "recipient_user_id": "TEXT",
        "kind": "TEXT", "payload": "BYTEA", "leaf_user_ids": "JSON", "invitation_id": "UUID",
        "acknowledged": "BOOLEAN", "payload_digest": "BYTEA", "device_join_request_id": "UUID",
    },
    "group_invitations": {
        "invitation_id": "UUID", "group_id": "TEXT", "inviter_user_id": "TEXT",
        "inviter_account_id": "UUID", "invitee_account_id": "UUID",
        "invitee_user_id": "TEXT", "status": "TEXT", "package_id": "TEXT",
        "created_at": "TIMESTAMP WITH TIME ZONE", "expires_at": "TIMESTAMP WITH TIME ZONE",
        "claimed_at": "TIMESTAMP WITH TIME ZONE", "joined_epoch": "BIGINT",
    },
}

NULLABLE = {
    "voice_calls": {"creator_account_id", "creator_device_id", "ended_at"},
    "voice_participants": {"socket_id"},
    "media_attachments": {"actual_bytes", "upload_id", "completed_at", "storage_write_until", "cleanup_after", "cleanup_reason"},
    "attachment_parts": {"etag"},
    "device_join_requests": {"joined_epoch"},
    "group_epochs": {"transcript_hash", "committer_user_id", "previous_message_count"},
    "history_pairings": {"approver_session", "response_key", "ciphertext"},
    "browser_devices": {"revoked_at", "browser_name", "os_name", "label"},
    "browser_sessions": {"device_id"},
    "browser_login_requests": {"browser_name", "os_name", "history_recipient_key", "history_sender_key", "history_ciphertext"},
    "epoch_rotation_turns": {"connected_at"},
    "messages": {"payload_digest"},
    "membership_deliveries": {"invitation_id", "payload_digest", "device_join_request_id"},
    "registration_challenges": {"consumed_at"},
    "group_invitations": {
        "package_id", "claimed_at", "joined_epoch", "invitee_user_id", "inviter_account_id", "invitee_account_id",
    },
}

PRIMARY_KEYS = {
    "voice_calls": ("call_id",),
    "voice_participants": ("device_id",),
    "voice_dismissals": ("call_id", "device_id"),
    "voice_request_windows": ("account_id",),
    "media_attachments": ("attachment_id",),
    "attachment_parts": ("attachment_id", "number"),
    "message_attachments": ("group_id", "message_id", "position"),
    "attachment_recipients": ("attachment_id", "account_id"),
    "attachment_request_windows": ("account_id",),
    "group_account_members": ("group_id", "account_id"),
    "device_join_requests": ("request_id",),
    "friend_requests": ("request_id",),
    "friendships": ("account_low", "account_high"),
    "history_pairings": ("pairing_id",),
    "history_backups": ("account_id",),
    "history_entries": ("account_id", "message_id"),
    "browser_accounts": ("account_id",),
    "browser_devices": ("device_id",),
    "browser_sessions": ("session_id",),
    "browser_login_requests": ("request_id",),
    "browser_live_connections": ("connection_id",),
    "epoch_rotation_turns": ("group_id", "epoch"),
    "users": ("user_id",),
    "key_packages": ("package_id",),
    "package_claims": ("package_id",),
    "chat_groups": ("group_id",),
    "group_epochs": ("group_id", "epoch"),
    "epoch_members": ("group_id", "epoch", "user_id"),
    "messages": ("group_id", "message_id"),
    "registration_challenges": ("challenge_id",),
    "api_credentials": ("user_id",),
    "group_invitations": ("invitation_id",),
    "membership_deliveries": ("delivery_id",),
}

EPOCH_REFERENCE = (
    ("group_id", "group_epochs.group_id"),
    ("epoch", "group_epochs.epoch"),
)

FOREIGN_KEYS: dict[str, set[tuple[tuple[str, str], ...]]] = {
    "voice_calls": {
        (("group_id", "chat_groups.group_id"),),
        (("creator_account_id", "browser_devices.account_id"), ("creator_device_id", "browser_devices.device_id")),
    },
    "voice_participants": {
        (("call_id", "voice_calls.call_id"), ("active", "voice_calls.active")),
        (("account_id", "browser_devices.account_id"), ("device_id", "browser_devices.device_id")),
        (("session_id", "browser_sessions.session_id"),),
    },
    "voice_dismissals": {(("call_id", "voice_calls.call_id"),), (("device_id", "browser_devices.device_id"),)},
    "voice_request_windows": {(("account_id", "browser_accounts.account_id"),)},
    "media_attachments": {
        (("group_id", "chat_groups.group_id"),),
        (("account_id", "browser_devices.account_id"), ("device_id", "browser_devices.device_id")),
    },
    "attachment_parts": {(("attachment_id", "media_attachments.attachment_id"),)},
    "message_attachments": {
        (("group_id", "messages.group_id"), ("message_id", "messages.message_id")),
        (("group_id", "media_attachments.group_id"), ("attachment_id", "media_attachments.attachment_id")),
    },
    "attachment_recipients": {
        (("attachment_id", "media_attachments.attachment_id"),), (("account_id", "browser_accounts.account_id"),),
    },
    "attachment_request_windows": {(("account_id", "browser_accounts.account_id"),)},
    "group_account_members": {(("group_id", "chat_groups.group_id"),), (("account_id", "browser_accounts.account_id"),)},
    "device_join_requests": {
        (("group_id", "chat_groups.group_id"),), (("account_id", "browser_accounts.account_id"),),
        (("package_id", "key_packages.package_id"),),
        (("account_id", "browser_devices.account_id"), ("device_id", "browser_devices.device_id")),
        (("group_id", "group_epochs.group_id"), ("joined_epoch", "group_epochs.epoch")),
    },
    "friend_requests": {((column, "browser_accounts.account_id"),) for column in ("sender_id", "recipient_id")},
    "friendships": {((column, "browser_accounts.account_id"),) for column in ("account_low", "account_high")},
    "history_pairings": {(("account_id", "browser_accounts.account_id"),), (("requester_id", "browser_devices.device_id"),)},
    "history_backups": {(("account_id", "browser_accounts.account_id"),)},
    "history_entries": {(("account_id", "history_backups.account_id"),)},
    "browser_accounts": set(),
    "browser_devices": {
        (("device_id", "users.user_id"),), (("account_id", "browser_accounts.account_id"),),
    },
    "browser_sessions": {
        (("account_id", "browser_accounts.account_id"),),
        (("account_id", "browser_devices.account_id"), ("device_id", "browser_devices.device_id")),
    },
    "browser_login_requests": {(("session_id", "browser_sessions.session_id"),)},
    "browser_live_connections": {
        (("device_id", "browser_devices.device_id"),), (("session_id", "browser_sessions.session_id"),),
    },
    "epoch_rotation_turns": {EPOCH_REFERENCE, (("device_id", "browser_devices.device_id"),)},
    "users": set(),
    "key_packages": {
        (("owner_user_id", "users.user_id"),),
    },
    "package_claims": {
        (("package_id", "key_packages.package_id"),),
        (("inviter_user_id", "users.user_id"),),
    },
    "chat_groups": {
        (("founder_user_id", "users.user_id"),),
    },
    "group_epochs": {
        (("group_id", "chat_groups.group_id"),),
        (("committer_user_id", "users.user_id"),),
    },
    "epoch_members": {
        EPOCH_REFERENCE,
        (("user_id", "users.user_id"),),
    },
    "messages": {EPOCH_REFERENCE},
    "registration_challenges": set(),
    "api_credentials": {(("user_id", "users.user_id"),)},
    "membership_deliveries": {
        EPOCH_REFERENCE,
        (("recipient_user_id", "users.user_id"),),
        (("invitation_id", "group_invitations.invitation_id"),),
        (("device_join_request_id", "device_join_requests.request_id"), ("group_id", "device_join_requests.group_id"),
         ("epoch", "device_join_requests.joined_epoch"), ("recipient_user_id", "device_join_requests.device_id")),
    },
    "group_invitations": {
        (("group_id", "chat_groups.group_id"),),
        (("inviter_user_id", "users.user_id"),),
        (("invitee_user_id", "users.user_id"),),
        (("inviter_account_id", "browser_accounts.account_id"),),
        (("invitee_account_id", "browser_accounts.account_id"),),
        (("inviter_account_id", "browser_devices.account_id"), ("inviter_user_id", "browser_devices.device_id")),
        (("invitee_account_id", "browser_devices.account_id"), ("invitee_user_id", "browser_devices.device_id")),
        (("package_id", "key_packages.package_id"),),
        (("group_id", "group_epochs.group_id"), ("joined_epoch", "group_epochs.epoch")),
    },
}


def test_all_models_use_shared_metadata() -> None:
    assert set(Base.metadata.tables) == set(COLUMNS)

    classes = (
        models.VoiceCall,
        models.VoiceParticipant,
        models.VoiceDismissal,
        models.VoiceRequestWindow,
        models.MediaAttachment,
        models.AttachmentPart,
        models.MessageAttachment,
        models.AttachmentRecipient,
        models.AttachmentRequestWindow,
        models.GroupAccountMember,
        models.DeviceJoinRequest,
        models.FriendRequest,
        models.Friendship,
        models.BrowserAccount,
        models.BrowserDevice,
        models.BrowserLiveConnection,
        models.BrowserLoginRequest,
        models.BrowserSession,
        models.HistoryBackup,
        models.HistoryEntry,
        models.HistoryPairing,
        models.User,
        models.KeyPackage,
        models.PackageClaim,
        models.ChatGroup,
        models.GroupEpoch,
        models.EpochMember,
        models.EpochRotationTurn,
        models.Message,
        models.RegistrationChallenge,
        models.ApiCredential,
        models.GroupInvitation,
        models.MembershipDelivery,
    )
    for cls in classes:
        assert cls.__table__ is Base.metadata.tables[cls.__tablename__]


@pytest.mark.parametrize("name", COLUMNS)
def test_required_columns_and_postgresql_types(name: str) -> None:
    table = Base.metadata.tables[name]
    ddl = str(CreateTable(table).compile(dialect=dialect()))
    assert set(table.columns.keys()) == set(COLUMNS[name])

    python_types = {
        "TEXT": str, "BYTEA": bytes, "BIGINT": int, "INTEGER": int, "UUID": UUID,
        "TIMESTAMP WITH TIME ZONE": datetime, "BOOLEAN": bool,
    }
    for column_name, sql_type in COLUMNS[name].items():
        column = table.c[column_name]
        assert column.nullable == (column_name in NULLABLE.get(name, set()))
        if sql_type != "JSON":
            assert column.type.python_type is python_types[sql_type]
        assert column.type.compile(dialect=dialect()) == sql_type
        assert f"{column_name} {sql_type}" in ddl


@pytest.mark.parametrize("name", PRIMARY_KEYS)
def test_ordered_primary_keys(name: str) -> None:
    assert tuple(Base.metadata.tables[name].primary_key.columns.keys()) == PRIMARY_KEYS[name]


@pytest.mark.parametrize("name", FOREIGN_KEYS)
def test_foreign_keys_preserve_constraint_groups(name: str) -> None:
    constraints = Base.metadata.tables[name].foreign_key_constraints
    references = [
        tuple(
            (fk.parent.name, f"{fk.column.table.name}.{fk.column.name}")
            for fk in constraint.elements
        )
        for constraint in constraints
    ]

    assert len(references) == len(FOREIGN_KEYS[name])
    assert set(references) == FOREIGN_KEYS[name]


def test_retry_and_transcript_uniqueness() -> None:
    for name, expected in (
        ("package_claims", ("inviter_user_id", "request_id")),
        ("messages", ("group_id", "transcript_index")),
    ):
        assert [
            tuple(constraint.columns.keys())
            for constraint in Base.metadata.tables[name].constraints
            if isinstance(constraint, UniqueConstraint)
        ] == [expected]


def test_counter_checks_and_database_default() -> None:
    for name, condition in (
        ("chat_groups", "next_transcript_index > 0"),
        ("group_epochs", "epoch >= 0"),
        ("messages", "transcript_index > 0"),
    ):
        ddl = str(CreateTable(Base.metadata.tables[name]).compile(dialect=dialect()))
        assert f"CHECK ({condition})" in ddl

    ddl = str(CreateTable(Base.metadata.tables["chat_groups"]).compile(dialect=dialect()))
    assert "next_transcript_index BIGINT DEFAULT 1 NOT NULL" in ddl


def test_client_supplies_uuid_values() -> None:
    for name, column in (("messages", "message_id"), ("package_claims", "request_id")):
        assert Base.metadata.tables[name].c[column].default is None
        assert Base.metadata.tables[name].c[column].server_default is None


def test_models_import_and_compile_without_configuration() -> None:
    env = os.environ.copy()
    _ = env.pop("SERVER_DATABASE_URL", None)

    code = f"""
from unittest.mock import patch
from sqlalchemy.dialects.postgresql import dialect
from sqlalchemy.schema import CreateTable

with patch("psycopg.connect", side_effect=AssertionError("Unexpected DB connection")):
    import Server.models
    from Server.core.database import Base

    assert set(Base.metadata.tables) == {set(COLUMNS)!r}
    for table in Base.metadata.sorted_tables:
        assert "CREATE TABLE" in str(CreateTable(table).compile(dialect=dialect()))
"""
    _ = subprocess.run(
        [sys.executable, "-c", code],
        check=True,
        env=env,
        cwd=Path(__file__).resolve().parents[2],
    )
