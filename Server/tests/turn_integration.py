"""Protocol-level checks against the pinned relay, explicitly run by run_all_tests.py."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from secrets import token_bytes
from time import sleep
from uuid import uuid4

import pytest

from Server.schemas.voice import IceServer
from Server.services.turn import issue

from .turn_protocol import connection
from .voice_stack import VoiceStack, isolated_stack


def credential(stack: VoiceStack) -> IceServer:
    return issue(stack.settings, uuid4(), datetime.now(UTC), relay_only=True).ice_servers[0]


@pytest.fixture(scope="module")
def relay() -> Iterator[VoiceStack]:
    with isolated_stack() as stack:
        _ = stack.compose("up", "-d", "--wait", "--wait-timeout", "40", "coturn", timeout=240)
        logs = stack.compose("logs", "--no-color", "coturn")
        assert "ERROR" not in logs and "WARNING" not in logs
        yield stack


def test_stun_allocate_refresh_and_relay_over_udp_and_tcp(relay: VoiceStack) -> None:
    with connection(relay.port) as first, connection(relay.port, tcp=True) as second:
        first.bind()
        second.bind()
        local = first.allocate(credential(relay))
        remote = second.allocate(credential(relay))
        assert local and remote and local != remote
        for ip, port in (local, remote):
            assert ip and relay.port + 2 <= port <= relay.port + 9
        first.permit(remote)
        second.permit(local)
        payload = token_bytes(100)
        first.send_data(remote, payload)
        assert second.receive_data(local) == payload
        second.send_data(local, payload[::-1])
        assert first.receive_data(remote) == payload[::-1]
        first.refresh(600)
        first.refresh(0)
        second.refresh(0)


def test_wrong_password_and_expired_credentials_fail_new_allocations(relay: VoiceStack) -> None:
    good = credential(relay)
    bad = IceServer(urls=good.urls, username=good.username, credential="incorrect")
    with connection(relay.port) as client:
        assert client.allocate(bad, expected_error=401) is None
    account = uuid4()
    near_expiry = issue(relay.settings, account, datetime.now(UTC) - timedelta(seconds=895), relay_only=True)
    expiring = near_expiry.ice_servers[0]
    with connection(relay.port) as original:
        assert original.allocate(expiring)
        sleep(6)
        with connection(relay.port) as client:
            assert client.allocate(expiring, expected_error=401) is None
        # Coturn caches the authentication key on an established allocation.
        # Expiry is not a reliable revocation mechanism for that allocation.
        original.refresh(600)
        renewed = issue(relay.settings, account, datetime.now(UTC), relay_only=True).ice_servers[0]
        with connection(relay.port) as replacement:
            assert replacement.allocate(renewed)
            replacement.refresh(0)
        original.refresh(0)
    logs = relay.compose("logs", "--no-color", "coturn")
    for used in (expiring, renewed):
        assert used.credential and used.credential not in logs


def test_deny_private_loopback_link_local_and_multicast_permissions(relay: VoiceStack) -> None:
    with connection(relay.port) as client:
        assert client.allocate(credential(relay))
        for address in ("127.0.0.1", "10.1.2.3", "192.168.10.1", "172.20.0.1", "169.254.1.2", "224.0.0.1"):
            client.permit((address, 9000), forbidden=True)
        client.refresh(0)


def test_quota_enforced_across_renewals(relay: VoiceStack) -> None:
    identity = uuid4()
    at = datetime.now(UTC)
    with (
        connection(relay.port) as first, connection(relay.port) as second, connection(relay.port) as third,
        connection(relay.port) as fourth,
    ):
        for index, client in enumerate((first, second, third, fourth)):
            renewed = issue(relay.settings, identity, at + timedelta(seconds=index), relay_only=True)
            result = client.allocate(renewed.ice_servers[0], expected_error=486 if index == 3 else 0)
            assert (result is None) == (index == 3)
        for client in (first, second, third):
            client.refresh(0)


def test_turn_over_verified_tls() -> None:
    with isolated_stack(tls=True) as stack:
        _ = stack.compose("up", "-d", "--wait", "--wait-timeout", "40", "coturn")
        with connection(stack.port + 1, certificate=stack.certificate) as client:
            assert client.allocate(credential(stack))
            client.refresh(0)
        logs = stack.compose("logs", "--no-color", "coturn")
        assert "ERROR" not in logs and "WARNING" not in logs


def test_public_address_mapping_and_global_quota() -> None:
    # The documentation address is only observed in the allocation response.
    # Keep the Docker ports on loopback and never send traffic to this address.
    with isolated_stack() as stack:
        stack.env.update(TURN_MODE="production", TURN_PUBLIC_IP="192.0.2.67", TURN_TOTAL_QUOTA="1")
        _ = stack.compose("up", "-d", "--wait", "--wait-timeout", "40", "coturn")
        with connection(stack.port) as first, connection(stack.port) as second:
            mapped = first.allocate(credential(stack))
            assert mapped and mapped[0] == "192.0.2.67" and stack.port + 2 <= mapped[1] <= stack.port + 9
            assert second.allocate(credential(stack), expected_error=486) is None
            first.refresh(0)


def test_configuration_refuses_missing_secrets_and_insecure_bindings() -> None:
    with isolated_stack() as stack:
        for key, value in (
            ("TURN_SHARED_SECRET", ""), ("TURN_REALM", "bad\nno-auth"), ("TURN_MODE", "production"),
            ("TURN_BIND_ADDRESS", "0.0.0.0"), ("TURN_TLS_ENABLED", "true"), ("TURN_USER_QUOTA", "0"),
        ):
            _ = stack.compose("run", "--rm", "--no-deps", "-e", f"{key}={value}", "coturn", failure=True)
