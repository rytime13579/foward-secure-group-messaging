import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from hashlib import scrypt
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from pydantic import TypeAdapter
from psycopg import Error
from sqlalchemy import Connection, Engine, create_engine, insert, inspect, select, update
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from Server.core import dependencies
from Server.core.config import get_settings
from Server.core.database import Base
from Server.main import app
from Server.models import (
    ApiCredential, BrowserAccount, BrowserDevice, ChatGroup, EpochMember, GroupAccountMember, GroupEpoch, GroupInvitation, KeyPackage,
    HistoryBackup, MembershipDelivery, Message, User,
)
from Server.models.api_credential import digest_api_token
from Server.schemas.browser_identity import BrowserDeviceView
from Server.schemas.public_key_package import decode_binary, encode_binary
from Server.services.browser_auth import COOKIE

from .test_browser_auth import ACCOUNT, HEADERS, ORIGIN, approve_signin, auth, bind, proof, read_session

INITIAL = "0001_initial_schema"
SIGNUP = "0002_registration_invites"
DELIVERY = "0003_membership_deliveries"
BROWSER = "0004_browser_identity"
RETENTION = "0005_browser_delivery_retention"
HISTORY = "0006_personal_history"
PAIRING = "0007_history_pairing"
POLICY = "0008_equal_member_policy"
INVITATIONS = "0009_account_invitations"
PRESENCE = "0010_browser_presence"
ROTATION = "0011_epoch_rotation_turns"
PEOPLE = "0008_people_and_devices"
MERGED = "0012_merge_people_and_rotation"
GROUP_ACCESS = "0013_account_group_access"
ROOT_DEVICE = "0014_browser_root_device"
APPROVED_LOGIN_HISTORY = "0015_approved_login_history"
MEDIA = "0016_media_attachments"
HEAD = "0017_voice_calls"
NEW_TABLES = {
    "voice_calls", "voice_participants", "voice_dismissals", "voice_request_windows",
    "media_attachments", "attachment_parts", "message_attachments", "attachment_recipients", "attachment_request_windows",
    "registration_challenges", "api_credentials", "group_invitations", "membership_deliveries",
    "browser_accounts", "browser_devices", "browser_sessions", "browser_login_requests", "history_backups", "history_entries",
    "group_account_members", "device_join_requests", "history_pairings", "browser_live_connections", "epoch_rotation_turns", "friend_requests", "friendships",
}


def config(connection: Connection | None = None) -> Config:
    cfg = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    if connection is not None:
        cfg.attributes["connection"] = connection
    return cfg


@pytest.fixture
def migration_engine() -> Iterator[Engine]:
    if os.getenv("RUN_POSTGRES_TESTS") != "1":
        pytest.skip("Enable PostgreSQL to test schema upgrades")
    raw = os.getenv("SERVER_MIGRATION_TEST_URL")
    if not raw or make_url(raw).database != "chat_demo_migration_test":
        pytest.fail("Set SERVER_MIGRATION_TEST_URL to the disposable chat_demo_migration_test database")

    schema = "signup_" + uuid4().hex
    admin = create_engine(raw)
    engine = create_engine(raw, connect_args={"options": f"-c search_path={schema}"})
    try:
        with admin.begin() as conn:
            assert conn.exec_driver_sql("SELECT current_database()").scalar_one() == "chat_demo_migration_test"
            _ = conn.exec_driver_sql(f"CREATE SCHEMA {schema}")
        try:
            yield engine
        finally:
            engine.dispose()
            with admin.begin() as conn:
                _ = conn.exec_driver_sql(f"DROP SCHEMA {schema} CASCADE")
    finally:
        admin.dispose()


@pytest.fixture
def migrated(migration_engine: Engine) -> Engine:
    with migration_engine.begin() as conn:
        command.upgrade(config(conn), "head")
    return migration_engine


def user(user_id: str) -> User:
    return User(
        user_id=user_id, display_name=user_id, websocket_url="ws://example.test:8000",
        signing_public_key=b"k" * 32,
    )


def test_revision_and_metadata() -> None:
    scripts = ScriptDirectory.from_config(config())
    assert scripts.get_heads() == [HEAD]
    revision = scripts.get_revision(HEAD)
    assert revision is not None and revision.down_revision == MEDIA
    media = scripts.get_revision(MEDIA)
    assert media is not None and media.down_revision == APPROVED_LOGIN_HISTORY
    history_revision = scripts.get_revision(APPROVED_LOGIN_HISTORY)
    assert history_revision is not None and history_revision.down_revision == ROOT_DEVICE
    root_device = scripts.get_revision(ROOT_DEVICE)
    assert root_device is not None and root_device.down_revision == GROUP_ACCESS
    group_access = scripts.get_revision(GROUP_ACCESS)
    assert group_access is not None and group_access.down_revision == MERGED
    merged = scripts.get_revision(MERGED)
    assert merged is not None and merged.down_revision == (PEOPLE, ROTATION)
    people = scripts.get_revision(PEOPLE)
    assert people is not None and people.down_revision == PAIRING
    rotation = scripts.get_revision(ROTATION)
    assert rotation is not None and rotation.down_revision == PRESENCE
    presence = scripts.get_revision(PRESENCE)
    assert presence is not None and presence.down_revision == INVITATIONS
    invitations = scripts.get_revision(INVITATIONS)
    assert invitations is not None and invitations.down_revision == POLICY
    policy = scripts.get_revision(POLICY)
    assert policy is not None and policy.down_revision == PAIRING
    pairing = scripts.get_revision(PAIRING)
    assert pairing is not None and pairing.down_revision == HISTORY
    history = scripts.get_revision(HISTORY)
    assert history is not None and history.down_revision == RETENTION
    retention = scripts.get_revision(RETENTION)
    assert retention is not None and retention.down_revision == BROWSER
    browser = scripts.get_revision(BROWSER)
    assert browser is not None and browser.down_revision == DELIVERY
    delivery = scripts.get_revision(DELIVERY)
    assert delivery is not None and delivery.down_revision == SIGNUP
    signup = scripts.get_revision(SIGNUP)
    assert signup is not None and signup.down_revision == INITIAL
    assert NEW_TABLES | {"users", "key_packages", "package_claims", "chat_groups", "group_epochs", "epoch_members",
                         "messages"} == Base.metadata.tables.keys()


@pytest.mark.parametrize(
    "previous",
    [None, INITIAL, SIGNUP, DELIVERY, BROWSER, RETENTION, HISTORY, PAIRING,
     POLICY, INVITATIONS, PRESENCE, ROTATION, PEOPLE, (PEOPLE, ROTATION), MERGED, GROUP_ACCESS, ROOT_DEVICE, APPROVED_LOGIN_HISTORY, MEDIA],
    ids=["fresh", "initial", "signup", "delivery", "browser", "retention", "history", "pairing",
         "policy", "invitations", "presence", "rotation", "people", "both-heads", "merged", "group-access", "root-device", "approved-login-history", "media"],
)
def test_upgrade_paths(migration_engine: Engine, previous: str | tuple[str, ...] | None) -> None:
    message_id = uuid4()
    with migration_engine.begin() as conn:
        cfg = config(conn)
        if previous is not None:
            revisions = (previous,) if isinstance(previous, str) else previous
            for revision in revisions:
                command.upgrade(cfg, revision)
            assert set(MigrationContext.configure(conn).get_current_heads()) == set(revisions)
            _ = conn.execute(insert(User).values(
                user_id="alice", display_name="Alice", websocket_url="ws://example.test",
                signing_public_key=b"k" * 32,
            ))
            _ = conn.execute(insert(ChatGroup).values(
                group_id="chat", group_name="Original", founder_user_id="alice",
            ))

        if previous in (APPROVED_LOGIN_HISTORY, MEDIA):
            _ = conn.execute(insert(GroupEpoch).values(group_id="chat", epoch=0))
            _ = conn.execute(insert(Message).values(
                group_id="chat", message_id=message_id, epoch=0, transcript_index=1,
                encrypted_sender_data=b"existing-sender", ciphertext=b"existing-ciphertext",
            ))
        command.upgrade(cfg, "head")
        assert MigrationContext.configure(conn).get_current_revision() == HEAD
        if previous in (APPROVED_LOGIN_HISTORY, MEDIA):
            message = conn.execute(select(Message.ciphertext, Message.encrypted_sender_data).where(
                Message.message_id == message_id,
            )).one()
            assert tuple(message) == (b"existing-ciphertext", b"existing-sender")
        schema = inspect(conn)
        assert set(schema.get_table_names()) == set(Base.metadata.tables) | {"alembic_version"}
        for name, table in Base.metadata.tables.items():
            assert {column["name"]: (str(column["type"].compile(dialect=conn.dialect)), column["nullable"])
                    for column in schema.get_columns(name)} == {
                column.name: (str(column.type.compile(dialect=conn.dialect)), column.nullable)
                for column in table.columns
            }
        if previous is not None:
            assert conn.scalar(select(User.display_name)) == "Alice"
            assert conn.scalar(select(ChatGroup.group_name)) == "Original"
            assert conn.scalar(select(ChatGroup.policy)) == "legacy"
            command.downgrade(cfg, INITIAL)
            assert NEW_TABLES.isdisjoint(inspect(conn).get_table_names())
            assert conn.scalar(select(ChatGroup.group_name)) == "Original"


@pytest.mark.parametrize("previous", [(PAIRING,), (ROTATION,), (PEOPLE,), (PEOPLE, ROTATION)],
                         ids=["pairing", "rotation", "people", "both-heads"])
def test_people_upgrade_preserves_existing_records(migration_engine: Engine, previous: tuple[str, ...]) -> None:
    account_id = uuid4()
    with migration_engine.begin() as conn:
        cfg = config(conn)
        for revision in previous:
            command.upgrade(cfg, revision)
        assert set(MigrationContext.configure(conn).get_current_heads()) == set(previous)
        _ = conn.execute(insert(User).values(
            user_id="browser-legacy", display_name="legacy", signing_public_key=b"k" * 32, websocket_url="",
        ))
        _ = conn.execute(insert(BrowserAccount).values(
            account_id=account_id, username="legacy", password_salt=b"s" * 16, password_hash=b"h" * 64,
        ))
        _ = conn.execute(insert(BrowserDevice).values(
            device_id="browser-legacy", account_id=account_id, signing_public_key=b"k" * 32,
        ))
        _ = conn.execute(insert(ChatGroup).values(
            group_id="existing-group", group_name="Existing group", founder_user_id="browser-legacy",
        ))
        if PEOPLE in previous:
            _ = conn.execute(update(BrowserDevice).values(label="Existing label"))
        if ROTATION in previous:
            _ = conn.execute(insert(ChatGroup).values(
                group_id="equal-group", group_name="Equal group", founder_user_id="browser-legacy",
                policy="equal-member",
            ))
        command.upgrade(cfg, HEAD)
    with Session(migration_engine) as db:
        account = db.get_one(BrowserAccount, account_id)
        assert (account.username, account.password_salt, account.password_hash) == ("legacy", b"s" * 16, b"h" * 64)
        device = db.get_one(BrowserDevice, "browser-legacy")
        assert (device.account_id, device.signing_public_key, device.revoked_at) == (account_id, b"k" * 32, None)
        expected_label = "Existing label" if PEOPLE in previous else None
        assert (device.browser_name, device.os_name, device.label) == (None, None, expected_label)
        group = db.get_one(ChatGroup, "existing-group")
        assert (group.group_name, group.founder_user_id, group.policy) == ("Existing group", device.device_id, "legacy")
        if ROTATION in previous:
            group = db.get_one(ChatGroup, "equal-group")
            assert (group.group_name, group.founder_user_id, group.policy) == ("Equal group", device.device_id, "equal-member")


def test_invitation_constraints(migrated: Engine) -> None:
    with Session(migrated) as db, db.begin():
        db.add_all([user("alice"), user("bob")])
        db.flush()
        for group_id in ("first", "second"):
            db.add(ChatGroup(group_id=group_id, group_name=group_id, founder_user_id="alice"))
        db.flush()
        db.add_all([
            GroupEpoch(group_id="first", epoch=0),
            GroupEpoch(group_id="second", epoch=1),
            KeyPackage(
                package_id="package", owner_user_id="bob", credential=b"bob",
                init_public_key=b"init", leaf_public_key=b"leaf", signing_public_key=b"k" * 32,
                signature=b"signature",
            ),
        ])
        db.flush()

        now = datetime.now(UTC)
        first = uuid4()
        values = {
            "group_id": "first", "inviter_user_id": "alice", "invitee_user_id": "bob",
            "expires_at": now + timedelta(hours=1),
        }
        add = insert(GroupInvitation).values(**values)
        _ = db.execute(add.values(invitation_id=first))
        assert db.scalar(select(GroupInvitation.status)) == "pending"

        with pytest.raises(IntegrityError, match="uq_group_invitations_active"), db.begin_nested():
            _ = db.execute(add.values(invitation_id=uuid4()))

        _ = db.execute(update(GroupInvitation).where(GroupInvitation.invitation_id == first).values(
            status="expired", package_id="package",
        ))
        _ = db.execute(add.values(invitation_id=uuid4()))
        with pytest.raises(IntegrityError, match="uq_group_invitations_package"), db.begin_nested():
            _ = db.execute(add.values(
                invitation_id=uuid4(), group_id="second", status="accepted", package_id="package",
            ))

        _ = db.execute(update(GroupInvitation).where(GroupInvitation.invitation_id == first).values(
            package_id=None,
        ))
        with pytest.raises(IntegrityError) as error, db.begin_nested():
            _ = db.execute(add.values(
                invitation_id=uuid4(), status="completed", package_id="package",
                claimed_at=now, joined_epoch=1,
            ))
        assert isinstance(error.value.orig, Error)
        assert error.value.orig.sqlstate == "23503"


def test_duplicate_token_digest_is_rejected(migrated: Engine) -> None:
    with Session(migrated) as db, db.begin():
        db.add_all([user("alice"), user("bob")])
        db.flush()
        _ = db.execute(insert(ApiCredential).values(user_id="alice", token_digest=b"x" * 32))
        with pytest.raises(IntegrityError, match="uq_api_credentials_token_digest"), db.begin_nested():
            _ = db.execute(insert(ApiCredential).values(user_id="bob", token_digest=b"x" * 32))



def test_upgrade_delivery_schema_preserves_data_and_ordered_json(migration_engine: Engine) -> None:
    invitation_id, message_id, delivery_id = uuid4(), uuid4(), uuid4()
    now = datetime.now(UTC)
    with migration_engine.begin() as conn:
        command.upgrade(config(conn), SIGNUP)
        _ = conn.execute(insert(User), [
            {"user_id": name, "display_name": name.title(), "websocket_url": "ws://example.test",
             "signing_public_key": b"k" * 32}
            for name in ("alice", "bob", "charlie")
        ])
        _ = conn.execute(insert(ChatGroup).values(
            group_id="preserved", group_name="Preserved", founder_user_id="alice", next_transcript_index=2,
        ))
        _ = conn.execute(insert(GroupEpoch), [
            {"group_id": "preserved", "epoch": epoch} for epoch in (0, 1)
        ])
        _ = conn.execute(insert(GroupInvitation).values(
            invitation_id=invitation_id, group_id="preserved", inviter_user_id="alice", invitee_user_id="bob",
            created_at=now, expires_at=now + timedelta(hours=1), status="pending",
        ))
        _ = conn.execute(insert(Message).values(
            group_id="preserved", message_id=message_id, epoch=0, transcript_index=1,
            encrypted_sender_data=b"metadata", ciphertext=b"ciphertext",
        ))
    with migration_engine.begin() as conn:
        command.upgrade(config(conn), HEAD)
        assert MigrationContext.configure(conn).get_current_revision() == HEAD

    with Session(migration_engine) as db, db.begin():
        assert list(db.scalars(select(User.display_name).order_by(User.user_id))) == ["Alice", "Bob", "Charlie"]
        group = db.get_one(ChatGroup, "preserved")
        assert (group.group_name, group.founder_user_id, group.next_transcript_index) == ("Preserved", "alice", 2)
        invitation = db.get_one(GroupInvitation, invitation_id)
        assert (invitation.inviter_user_id, invitation.invitee_user_id, invitation.status) == ("alice", "bob", "pending")
        assert invitation.inviter_account_id is None and invitation.invitee_account_id is None
        assert invitation.expires_at == now + timedelta(hours=1)
        message = db.get_one(Message, ("preserved", message_id))
        assert not db.get_one(GroupEpoch, ("preserved", 0)).delivery_pruned
        assert message.payload_digest is None
        assert (message.epoch, message.transcript_index, message.encrypted_sender_data, message.ciphertext) == (
            0, 1, b"metadata", b"ciphertext",
        )
        db.add(MembershipDelivery(
            delivery_id=delivery_id, group_id="preserved", epoch=1, recipient_user_id="charlie",
            kind="commit", payload=b"opaque", leaf_user_ids=["alice", None, "charlie"],
        ))
    with Session(migration_engine) as fresh:
        assert fresh.get_one(MembershipDelivery, delivery_id).leaf_user_ids == ["alice", None, "charlie"]



def test_account_membership_backfill_uses_only_current_equal_member_rosters(migration_engine: Engine) -> None:
    active_account, revoked_account, former_account, legacy_account = (uuid4() for _ in range(4))
    devices = [
        ("first", active_account), ("second", active_account), ("revoked", revoked_account),
        ("former", former_account), ("legacy", legacy_account),
    ]
    with migration_engine.begin() as conn:
        cfg = config(conn)
        command.upgrade(cfg, MERGED)
        for device, account in devices:
            key = device.encode()
            _ = conn.execute(insert(User).values(
                user_id=device, display_name=device, signing_public_key=key, websocket_url="",
            ))
            _ = conn.exec_driver_sql(
                "INSERT INTO browser_accounts (account_id, username, password_salt, password_hash) "
                + "VALUES (%s, %s, %s, %s) ON CONFLICT (account_id) DO NOTHING",
                (account, device, b"salt", b"hash"),
            )
            _ = conn.exec_driver_sql(
                "INSERT INTO browser_devices (device_id, account_id, signing_public_key, revoked_at) "
                + "VALUES (%s, %s, %s, %s)",
                (device, account, key, datetime.now(UTC) if device == "revoked" else None),
            )
        _ = conn.execute(insert(ChatGroup), [
            {"group_id": "equal", "group_name": "Equal", "founder_user_id": "former", "policy": "equal-member"},
            {"group_id": "legacy", "group_name": "Legacy", "founder_user_id": "legacy", "policy": "legacy"},
        ])
        _ = conn.execute(insert(GroupEpoch), [
            {"group_id": "equal", "epoch": 0}, {"group_id": "equal", "epoch": 1}, {"group_id": "legacy", "epoch": 0},
        ])
        _ = conn.execute(insert(EpochMember), [
            {"group_id": group, "epoch": epoch, "user_id": device}
            for group, epoch, device in [
                ("equal", 0, "former"), ("equal", 1, "first"), ("equal", 1, "second"),
                ("equal", 1, "revoked"), ("legacy", 0, "legacy"),
            ]
        ])
        command.upgrade(cfg, "head")

    with Session(migration_engine) as db:
        assert {(row.group_id, row.account_id) for row in db.scalars(select(GroupAccountMember))} == {
            ("equal", active_account), ("equal", revoked_account),
        }
        assert {row.device_id for row in db.scalars(select(BrowserDevice).where(BrowserDevice.group_approved))} == {
            "first", "second", "former", "legacy",
        }
        assert not any(row.group_bootstrap for row in db.scalars(select(BrowserAccount)))


def test_root_upgrade_preserves_trusted_sessions_and_requires_explicit_setup(
    migration_engine: Engine, monkeypatch: pytest.MonkeyPatch,
) -> None:
    account_id, unfinished_id = uuid4(), uuid4()
    trusted_key = Ed25519PrivateKey.generate()
    device_id, token, stale_token = "trusted-browser", "migration-trusted-session", "migration-unbound-session"
    key = trusted_key.public_key().public_bytes_raw()
    salt = b"s" * 16
    password_hash = scrypt(ACCOUNT["password"].encode(), salt=salt, n=2**15, r=8, p=3, maxmem=64 * 1024 * 1024)
    with migration_engine.begin() as conn:
        cfg = config(conn)
        command.upgrade(cfg, GROUP_ACCESS)
        _ = conn.execute(insert(BrowserAccount), [
            {"account_id": account_id, "username": ACCOUNT["username"], "password_salt": salt,
             "password_hash": password_hash, "group_bootstrap": False},
            {"account_id": unfinished_id, "username": "unfinished", "password_salt": salt,
             "password_hash": password_hash, "group_bootstrap": True},
        ])
        _ = conn.execute(insert(User).values(user_id=device_id, display_name="Trusted browser",
                                             signing_public_key=key, websocket_url=""))
        _ = conn.exec_driver_sql(
            "INSERT INTO browser_devices (device_id, account_id, signing_public_key, group_approved, label) "
            + "VALUES (%s, %s, %s, true, 'Trusted computer')", (device_id, account_id, key),
        )
        for session_token, account, device in ((token, account_id, device_id), (stale_token, unfinished_id, None)):
            _ = conn.exec_driver_sql(
                "INSERT INTO browser_sessions (session_id, token_digest, account_id, device_id, expires_at) "
                + "VALUES (%s, %s, %s, %s, %s)",
                (uuid4(), digest_api_token(session_token), account, device, datetime.now(UTC) + timedelta(minutes=5)),
            )
        _ = conn.execute(insert(HistoryBackup).values(account_id=account_id, version=1, salt=salt, ciphertext=b"x" * 48))
        command.upgrade(cfg, "head")

    monkeypatch.setenv("SERVER_DATABASE_URL", "postgresql+psycopg://unused/test")
    monkeypatch.setenv("SERVER_BROWSER_ORIGIN", ORIGIN)
    factory = sessionmaker(migration_engine)
    monkeypatch.setattr(dependencies, "get_session_factory", lambda: factory)
    get_settings.cache_clear()
    try:
        with (
            TestClient(app, base_url=ORIGIN, cookies={COOKIE: token}) as trusted,
            TestClient(app, base_url=ORIGIN, cookies={COOKIE: stale_token}) as unfinished,
            TestClient(app, base_url=ORIGIN) as newcomer,
        ):
            assert read_session(trusted).device_id == device_id
            assert trusted.get("/api/groups").status_code == 200
            assert trusted.get(f"/api/browser/history/{ACCOUNT['username']}/backup").status_code == 200
            device, = TypeAdapter(list[BrowserDeviceView]).validate_json(trusted.get("/api/browser/devices").content)
            assert device.group_approved and not device.is_root
            candidate = auth(newcomer, "signin")
            fresh_key = Ed25519PrivateKey.generate()
            blocked = newcomer.post("/api/browser/device", headers=HEADERS, json=proof(fresh_key, candidate))
            assert blocked.status_code == 403 and "already approved browser" in blocked.text
            assert unfinished.post("/api/browser/device", headers=HEADERS,
                                   json=proof(fresh_key, read_session(unfinished))).status_code == 403
            assert newcomer.put("/api/browser/root-device", headers=HEADERS,
                                json={"proof_b64": encode_binary(bytes(64))}).status_code == 403
            assert bind(trusted, trusted_key, auth(trusted, "signin")) == device_id
            challenge = decode_binary(read_session(trusted).device_challenge)
            signature = trusted_key.sign(b"6200 browser root setup v1\x00" + challenge)
            setup = trusted.put("/api/browser/root-device", headers=HEADERS, json={"proof_b64": encode_binary(signature)})
            assert setup.status_code == 200 and setup.json()["is_root"] is True
            assert setup.json()["label"] == "Trusted computer"
            assert approve_signin(trusted, trusted_key, newcomer, fresh_key, candidate) != device_id
    finally:
        get_settings.cache_clear()
