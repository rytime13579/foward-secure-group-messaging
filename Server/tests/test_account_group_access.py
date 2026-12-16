from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from pydantic import TypeAdapter
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from SecurityPY import TrustedIdentity
from SecurityPY.membership_wire import decode_commit, encode_commit
from Server.main import app
from Server.models import DeviceJoinRequest, GroupAccountMember, GroupEpoch, GroupInvitation, MembershipDelivery, VoiceParticipant
from Server.schemas.group_access import DeviceJoinView, DeviceJoinWork
from Server.schemas.group_roster import GroupRoster, GroupRosterAccount, GroupSenderIdentity
from Server.schemas.invitation_response import InvitationResponse
from Server.schemas.membership_delivery import MembershipInboxItem
from Server.schemas.voice import CallView
from Server.schemas.public_key_package import PublicKeyPackagePayload, encode_binary
from Server.services.browser_auth import now

from .client_account import ClientAccount
from .test_browser_auth import ACCOUNT, HEADERS, ORIGIN, approval_proof, approve_signin, auth, bind, bind_legacy_device, browser_settings as browser_settings
from .test_equal_member_publication import INBOX, publication
from .test_group_registration_and_epoch_roster import race
from .test_message_archive import packet
from .test_people import decide, inbox, send
from .test_user_directory_and_key_packages import engine as engine

GROUP = "/api/groups/access"
JOINS = GROUP + "/device-joins"


def browser(client: TestClient, operation: str, account: dict[str, str], *,
            root: tuple[TestClient, ClientAccount] | None = None, legacy: Engine | None = None) -> tuple[ClientAccount, UUID]:
    key = Ed25519PrivateKey.generate()
    session = auth(client, operation, account)
    if root is not None:
        device = approve_signin(root[0], root[1].signing_key, client, key, session)
    elif legacy is not None:
        device = bind_legacy_device(legacy, client, key, session)
    else:
        device = bind(client, key, session)
    return ClientAccount(device, "Browser", key), session.account_id


def public_package(package: object) -> dict[str, object]:
    return PublicKeyPackagePayload.model_validate(package, from_attributes=True).model_dump(mode="json")


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_device_join_race_revocation_and_account_removal(engine: Engine) -> None:
    member_account = ACCOUNT | {"username": "group-member"}
    with (
        TestClient(app, base_url=ORIGIN) as owner,
        TestClient(app, base_url=ORIGIN) as member,
        TestClient(app, base_url=ORIGIN) as second,
        TestClient(app, base_url=ORIGIN) as third,
        TestClient(app, base_url=ORIGIN) as fourth,
        TestClient(app, base_url=ORIGIN) as outsider_root,
    ):
        founder, owner_account = browser(owner, "signup", ACCOUNT)
        peer, peer_account = browser(member, "signup", member_account)
        extra, _ = browser(second, "signin", member_account, root=(member, peer))
        revoked, _ = browser(third, "signin", member_account, root=(member, peer))
        pending, _ = browser(fourth, "signin", member_account, root=(member, peer))
        committer = founder.security()
        recipient = peer.security()
        extra_security = extra.security()
        state = committer.create_group("access", "Account group")
        result = owner.put(GROUP, headers=HEADERS, json={
            "group_name": "Account group", "policy": "equal-member",
            "founder_leaf_public_key": encode_binary(state.ratchet_tree.get_leaf(0).public_key),
        })
        assert result.status_code == 200, result.text

        invite_path = GROUP + "/invitations"
        friend_path = f"{invite_path}/friends/{peer_account}"
        account_target = {"invitee_account_id": str(peer_account)}
        device_target = {"invitee_user_id": peer.user_id}
        for pending_friendship in (False, True):
            if pending_friendship:
                assert send(owner, peer_account).relationship == "sent"
            assert owner.post(friend_path, headers=HEADERS).status_code == 403
            for target in (account_target, device_target):
                assert owner.post(invite_path, headers=HEADERS, json=target).status_code == 403
        request, = inbox(member).incoming
        assert decide(member, request.request_id, "accept") == 204

        invite = owner.post(GROUP + "/invitations", headers=HEADERS, json={"invitee_account_id": str(peer_account)})
        assert invite.status_code == 201, invite.text
        invitation = InvitationResponse.model_validate_json(invite.content)
        assert owner.post(invite_path, headers=HEADERS, json=device_target).json() == invite.json()
        package, = recipient.generate_key_packages()
        path = f"/api/invitations/{invitation.invitation_id}"
        assert member.put(path + "/decision", headers=HEADERS, json={
            "decision": "accept", "key_package": public_package(package.public_package),
        }).status_code == 200
        assert owner.post(path + "/claim", headers=HEADERS).status_code == 200
        assert second.get("/api/groups").json() == []
        first = committer.add_member(state, package.public_package,
                                     TrustedIdentity(peer.user_id.encode(), recipient.signing_public_key))
        original = [founder.user_id, peer.user_id]
        initial = publication(first.commit, original[:1], original, invitation=invitation.invitation_id, welcome=first.welcome)
        assert owner.put(GROUP + "/epochs/1", headers=HEADERS, json=initial).status_code == 200
        _ = browser(outsider_root, "signup", ACCOUNT | {"username": "outside-root"})
        assert second.get("/api/groups").json() == [
            {"group_id": "access", "group_name": "Account group", "participation": "join_required"},
        ]
        assert owner.post(GROUP + "/invitations", headers=HEADERS,
                          json={"invitee_account_id": str(peer_account)}).status_code == 409
        with Session(engine) as db:
            assert db.get(GroupAccountMember, ("access", peer_account)) is not None

        join_packages = [device.security().generate_key_packages()[0] for device in (extra, revoked, pending)]
        retry_package, = extra_security.generate_key_packages()
        gate = Barrier(2)

        def submit(index: int) -> DeviceJoinView:
            _ = gate.wait(timeout=5)
            # Different packages for the same browser converge on the first durable request.
            package = join_packages[0] if index == 0 else retry_package
            return DeviceJoinView.model_validate_json(
                second.post(JOINS, headers=HEADERS, json=public_package(package.public_package)).content,
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            requests = list(pool.map(submit, range(2)))
        assert requests[0] == requests[1]
        second_join = requests[0]
        assert second.get(JOINS).status_code == 403
        assert member.get(JOINS).status_code == 200

        third_join, fourth_join = [
            DeviceJoinView.model_validate_json(candidate.post(
                JOINS, headers=HEADERS, json=public_package(candidate_package.public_package),
            ).content)
            for candidate, candidate_package in zip((third, fourth), join_packages[1:], strict=True)
        ]
        assert len(TypeAdapter(list[DeviceJoinWork]).validate_json(owner.get(JOINS).content)) == 3
        selected_package = next(key for key in (join_packages[0], retry_package)
                                if key.public_package.package_id == second_join.package_id)
        add_second = committer.add_member(
            first.state, selected_package.public_package,
            TrustedIdentity(extra.user_id.encode(), extra_security.signing_public_key),
        )
        add_third = committer.add_member(first.state, join_packages[1].public_package,
                                       TrustedIdentity(revoked.user_id.encode(), revoked.signing_key.public_key().public_bytes_raw()))

        second_roster = [*original, extra.user_id]
        third_roster = [*original, revoked.user_id]
        second_body = publication(add_second.commit, original, second_roster, welcome=add_second.welcome) | {
            "device_join_request_id": str(second_join.request_id),
        }
        third_body = publication(add_third.commit, original, third_roster, welcome=add_third.welcome) | {
            "device_join_request_id": str(third_join.request_id),
        }
        assert owner.put(GROUP + "/epochs/2", headers=HEADERS,
                         json=second_body | {"device_join_request_id": str(third_join.request_id)}).status_code == 409
        assert owner.put(GROUP + "/epochs/2", headers=HEADERS, json=publication(
            add_second.commit, original, second_roster, welcome=replace(add_second.welcome, package_id=third_join.package_id),
        ) | {"device_join_request_id": str(second_join.request_id)}).status_code == 422
        assert second.put(GROUP + "/epochs/2", headers=HEADERS, json=second_body).status_code == 403
        assert outsider_root.get(JOINS).status_code == 403
        assert outsider_root.put(GROUP + "/epochs/2", headers=HEADERS, json=second_body).status_code == 403
        assert owner.delete(f"{GROUP}/accounts/{peer_account}", headers=HEADERS).status_code == 409
        peer_state = recipient.join_group(first.welcome, package.private_package,
                                          TrustedIdentity(founder.user_id.encode(), committer.signing_public_key))
        competitor = recipient.add_member(peer_state, selected_package.public_package,
                                          TrustedIdentity(extra.user_id.encode(), extra_security.signing_public_key))
        competitor_body = publication(competitor.commit, original, second_roster, welcome=competitor.welcome) | {
            "device_join_request_id": str(second_join.request_id),
        }
        clients = (owner, member)
        publications = (second_body, competitor_body)
        stale = committer.remove_member(first.state, 1)
        stale_body = publication(stale.commit, original, [founder.user_id, None]) | {
            "removed_account_id": str(peer_account),
        }
        results = race(lambda i: clients[i].put(GROUP + "/epochs/2", headers=HEADERS, json=publications[i]))
        assert sorted(result.status_code for result in results) == [200, 409]
        winner = next(i for i, result in enumerate(results) if result.status_code == 200)
        assert clients[winner].put(GROUP + "/epochs/2", headers=HEADERS, json=publications[winner]).status_code == 200
        assert results[1 - winner].headers["X-Archive-Rejection"] == "epoch-changed"
        if winner == 0:
            epoch_two = add_second.state
        else:
            epoch_two = committer.merge_commit(first.state, committer.process_commit(first.state, competitor.commit))
        assert len(TypeAdapter(list[MembershipInboxItem]).validate_json(second.get(INBOX).content)) == 1
        conflict = owner.put(GROUP + "/epochs/2", headers=HEADERS, json=third_body)
        assert conflict.status_code == 409 and conflict.headers["X-Archive-Rejection"] == "epoch-changed"
        assert owner.put(GROUP + "/epochs/2", headers=HEADERS, json=stale_body).status_code == 409
        partial = committer.remove_member(epoch_two, 1)
        assert owner.put(GROUP + "/epochs/3", headers=HEADERS, json=publication(
            partial.commit, second_roster, [founder.user_id, None, extra.user_id],
        ) | {"removed_account_id": str(peer_account)}).status_code == 422
        rows = GroupRoster.model_validate_json(owner.get(GROUP + "/roster").content)
        assert [row for row in rows.accounts or [] if row.account_id == peer_account] == [
            GroupRosterAccount(account_id=peer_account, username=member_account["username"], online=False),
        ]
        assert {row.device_id for row in rows.members if row.account_id == peer_account} == {
            peer.user_id, extra.user_id,
        }
        assert owner.put(GROUP + "/epochs/3", headers=HEADERS, json=publication(
            partial.commit, second_roster, [None, peer.user_id, extra.user_id],
        ) | {"removed_account_id": str(owner_account)}).status_code == 422

        # Old device-addressed invitations may still exist alongside account membership.
        old_invite = uuid4()
        created = now()
        with Session(engine) as db, db.begin():
            db.add(GroupInvitation(
                invitation_id=old_invite, group_id="access", inviter_user_id=founder.user_id,
                invitee_user_id=pending.user_id, status="pending", created_at=created, expires_at=created + timedelta(hours=1),
            ))

        assert member.delete(f"/api/browser/devices/{revoked.user_id}", headers=HEADERS).status_code == 204
        assert third.get(INBOX).status_code == 401
        retry = committer.add_member(epoch_two, join_packages[1].public_package,
                                   TrustedIdentity(revoked.user_id.encode(), revoked.signing_key.public_key().public_bytes_raw()))
        assert owner.put(GROUP + "/epochs/3", headers=HEADERS, json=publication(
            retry.commit, second_roster, [*second_roster, revoked.user_id], welcome=retry.welcome,
        ) | {"device_join_request_id": str(third_join.request_id)}).status_code == 403

        call = CallView.model_validate_json(owner.post(GROUP + "/calls", headers=HEADERS).content)
        join_call = f"/api/calls/{call.call_id}/join"
        assert member.post(join_call, headers=HEADERS).status_code == 200
        assert second.post(join_call, headers=HEADERS).status_code == 409
        assert fourth.post(join_call, headers=HEADERS).status_code == 404
        removal = committer.remove_member(epoch_two, (1, 2))
        assert decode_commit(encode_commit(removal.commit)) == removal.commit
        removal_body = publication(
            removal.commit, second_roster, [founder.user_id, None, None],
        ) | {"removed_account_id": str(peer_account)}
        for _ in range(2):
            assert owner.put(GROUP + "/epochs/3", headers=HEADERS, json=removal_body).status_code == 200
        with Session(engine) as db:
            assert list(db.scalars(select(VoiceParticipant.device_id))) == [founder.user_id]
        assert member.post(join_call, headers=HEADERS).status_code == 404
        assert owner.get(JOINS).json() == []
        assert fourth.post(JOINS, headers=HEADERS, json=public_package(join_packages[2].public_package)).status_code == 403
        sender_view = TypeAdapter(list[GroupSenderIdentity])
        historical = sender_view.validate_json(owner.get(GROUP + "/sender-identities").content)
        assert {row.device_id for row in historical if row.username == member_account["username"]} == {
            peer.user_id, extra.user_id,
        }
        assert sender_view.validate_json(member.get(GROUP + "/sender-identities").content) == historical
        assert fourth.get(GROUP + "/sender-identities").status_code == 403
        for device_client in (member, second, fourth):
            assert device_client.get("/api/groups").json() == []
            assert device_client.get(GROUP + "/epochs/3/messages").status_code == 403
            assert device_client.put(GROUP + f"/messages/{uuid4()}", headers=HEADERS, json=packet(3)).status_code == 403
        after_removal = committer.add_member(removal.state, join_packages[2].public_package,
                                           TrustedIdentity(pending.user_id.encode(), pending.signing_key.public_key().public_bytes_raw()))
        assert owner.put(GROUP + "/epochs/4", headers=HEADERS, json=publication(
            after_removal.commit, [founder.user_id, None, None], [founder.user_id, None, None, pending.user_id],
            welcome=after_removal.welcome,
        ) | {"device_join_request_id": str(fourth_join.request_id)}).status_code == 409
        assert fourth.get(INBOX).json() == []
        assert second.get(INBOX).json() == []
        with Session(engine) as db:
            assert db.get(GroupAccountMember, ("access", peer_account)) is None
            assert db.get_one(DeviceJoinRequest, third_join.request_id).status == "cancelled"
            assert db.get_one(DeviceJoinRequest, fourth_join.request_id).status == "cancelled"
            assert db.get_one(GroupInvitation, old_invite).status == "expired"
            assert db.get(GroupEpoch, ("access", 4)) is None
            retired = list(db.scalars(select(MembershipDelivery).where(
                MembershipDelivery.group_id == "access", MembershipDelivery.recipient_user_id == extra.user_id,
            )))
            assert {item.kind for item in retired} == {"welcome", "removed"}
            assert all(item.acknowledged and item.payload == b"" and item.payload_digest for item in retired)


def test_legacy_group_approval_requires_an_active_approved_device(engine: Engine) -> None:
    with (
        TestClient(app, base_url=ORIGIN) as owner,
        TestClient(app, base_url=ORIGIN) as second,
        TestClient(app, base_url=ORIGIN) as stranger,
        TestClient(app, base_url=ORIGIN) as third,
    ):
        first, _ = browser(owner, "signup", ACCOUNT)
        other, _ = browser(second, "signin", ACCOUNT, legacy=engine)
        outsider, _ = browser(stranger, "signup", ACCOUNT | {"username": "outsider"})
        approval = f"/api/browser/devices/{other.user_id}/group-approval"
        assert second.put(approval, headers=HEADERS, json=approval_proof(second, other.signing_key, other.user_id)).status_code == 403
        assert stranger.put(approval, headers=HEADERS,
                            json=approval_proof(stranger, outsider.signing_key, other.user_id)).status_code == 404
        assert owner.put(f"/api/browser/devices/{outsider.user_id}/group-approval", headers=HEADERS,
                         json=approval_proof(owner, first.signing_key, outsider.user_id)).status_code == 404
        assert owner.delete(f"/api/browser/devices/{first.user_id}", headers=HEADERS).status_code == 204
        new_device, _ = browser(third, "signin", ACCOUNT, legacy=engine)
        assert second.put(f"/api/browser/devices/{new_device.user_id}/group-approval", headers=HEADERS,
                          json=approval_proof(second, other.signing_key, new_device.user_id)).status_code == 403
        assert third.put(approval, headers=HEADERS,
                         json=approval_proof(third, new_device.signing_key, other.user_id)).status_code == 403
