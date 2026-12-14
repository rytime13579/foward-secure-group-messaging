from datetime import UTC, datetime
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from Server.main import app
from Server.models import BrowserDevice, BrowserSession, ChatGroup
from Server.schemas.group_roster import GroupRoster
from Server.services import browser_presence
from Server.services.groups import store_epoch

from .client_account import ClientAccount
from .test_browser_auth import ACCOUNT, ORIGIN, approve_signin, auth, bind, browser_settings as browser_settings
from .test_user_directory_and_key_packages import auth as bearer, engine as engine, register_test_account


ROSTER = "/api/groups/roster-test/roster"


@pytest.mark.parametrize("engine", ["sqlite", "postgres"], indirect=True)
def test_committed_roster_limits_metadata_and_presence_to_group_devices(engine: Engine) -> None:
    with (TestClient(app, base_url=ORIGIN) as owner, TestClient(app, base_url=ORIGIN) as member,
          TestClient(app, base_url=ORIGIN) as other_device, TestClient(app, base_url=ORIGIN) as legacy):
        root_key = Ed25519PrivateKey.generate()
        founder = bind(owner, root_key, auth(owner, "signup"))
        member_account = ACCOUNT | {"username": "roster-peer"}
        peer = bind(member, Ed25519PrivateKey.generate(), auth(member, "signup", member_account))
        sibling = approve_signin(owner, root_key, other_device, Ed25519PrivateKey.generate(), auth(other_device, "signin"))
        legacy_id = "legacy-peer"
        with Session(engine) as db:
            register_test_account(db, ClientAccount(legacy_id, "Legacy peer"))
        with Session(engine) as db, db.begin():
            db.get_one(BrowserDevice, founder).label = "Private device label"
            db.add(ChatGroup(group_id="roster-test", group_name="Roster", founder_user_id=founder))
            db.flush()
            store_epoch(db, "roster-test", 0, [founder, peer, legacy_id])
            at = datetime.now(UTC)
            for device_id in (peer, sibling):
                session = db.scalars(select(BrowserSession).where(BrowserSession.device_id == device_id)).one()
                assert browser_presence.connect(db, session, uuid4(), at)

        for client, headers in ((owner, {}), (member, {}), (legacy, bearer(legacy_id))):
            response = client.get(ROSTER, headers=headers)
            assert response.status_code == 200
            assert response.headers["Cache-Control"] == "no-store"
            assert response.json() == {"epoch": 0, "members": sorted([
                {"device_id": founder, "username": ACCOUNT["username"], "online": False},
                {"device_id": peer, "username": member_account["username"], "online": True},
                {"device_id": legacy_id, "username": None, "online": False},
            ], key=lambda row: str(row["device_id"]))}
        assert owner.get("/api/groups").json() == []
        assert other_device.get("/api/groups").json() == []
        assert other_device.get(ROSTER).status_code == 403

        with Session(engine) as db, db.begin():
            store_epoch(db, "roster-test", 1, [founder, legacy_id])
        assert member.get(ROSTER).status_code == 403
        updated = owner.get(ROSTER)
        assert updated.status_code == 200
        current = GroupRoster.model_validate_json(updated.content)
        assert current.epoch == 1
        assert {row.device_id for row in current.members} == {founder, legacy_id}

        with Session(engine) as db, db.begin():
            db.get_one(BrowserDevice, founder).revoked_at = datetime.now(UTC)
        assert owner.get(ROSTER).status_code == 401


def test_roster_requires_authentication_and_a_known_group() -> None:
    with TestClient(app, base_url=ORIGIN) as client:
        assert client.get(ROSTER).status_code == 401
        _ = bind(client, Ed25519PrivateKey.generate(), auth(client, "signup"))
        assert client.get(ROSTER).status_code == 404
