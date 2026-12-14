from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from pydantic import TypeAdapter

from Server.main import app
from Server.schemas.browser_identity import BrowserSessionView
from Server.schemas.personal_history import HistoryBackupView, HistoryEntryView
from Server.schemas.public_key_package import encode_binary

from .test_browser_auth import ACCOUNT, HEADERS, ORIGIN, approve_signin, auth, bind, browser_settings as browser_settings
from .test_user_directory_and_key_packages import engine as engine

pytestmark = pytest.mark.parametrize("engine", ["postgres"], indirect=True)
HISTORY = "/api/browser/history/" + ACCOUNT["username"]
BACKUP = HISTORY + "/backup"
ENTRIES = HISTORY + "/entries"
SALT = encode_binary(b"r" * 16)
PAYLOAD = encode_binary(b"p" * 64)
CHANGED = encode_binary(b"c" * 64)


def test_history_is_scoped_to_enrolled_accounts_and_deduplicates_blobs() -> None:
    with (
        TestClient(app, base_url=ORIGIN) as first,
        TestClient(app, base_url=ORIGIN) as second,
        TestClient(app, base_url=ORIGIN) as outsider,
    ):
        pending = auth(first, "signup")
        assert first.get(BACKUP).status_code == 403
        root_key = Ed25519PrivateKey.generate()
        _ = bind(first, root_key, pending)
        _ = approve_signin(first, root_key, second, Ed25519PrivateKey.generate(), auth(second, "signin"))
        other = outsider.post("/api/browser/signup", headers=HEADERS, json=ACCOUNT | {"username": "outside-history"})
        assert other.status_code == 201
        _ = bind(outsider, Ed25519PrivateKey.generate(), BrowserSessionView.model_validate_json(other.content))

        entry = {"key_version": 1, "ciphertext": PAYLOAD}
        message = ENTRIES + "/" + "0" * 64
        backup = {"expected_version": 0, "salt": SALT, "ciphertext": PAYLOAD}
        assert first.get(BACKUP).status_code == 404
        assert first.put(message, headers=HEADERS, json=entry).status_code == 409
        assert first.put(BACKUP, json=backup).status_code == 403
        assert first.put(BACKUP, headers=HEADERS, json=backup).status_code == 200
        assert outsider.get(BACKUP).status_code == 403
        assert outsider.get(ENTRIES).status_code == 403
        assert outsider.put(BACKUP, headers=HEADERS, json=backup).status_code == 403
        assert outsider.put(message, headers=HEADERS, json=entry).status_code == 403
        outside = "/api/browser/history/outside-history"
        assert outsider.get(outside + "/entries").json() == []
        assert outsider.put(outside + "/backup", headers=HEADERS, json=backup | {"ciphertext": CHANGED}).status_code == 200
        assert outsider.put(outside + "/entries/" + "0" * 64, headers=HEADERS,
                            json=entry | {"ciphertext": CHANGED}).status_code == 204
        assert first.put(message, headers=HEADERS, json=entry | {"key_version": 2}).status_code == 409
        assert first.put(message, headers=HEADERS, json=entry).status_code == 204
        assert second.put(message, headers=HEADERS, json=entry | {"ciphertext": CHANGED}).status_code == 204
        response = second.get(ENTRIES)
        assert response.status_code == 200
        assert response.headers["Cache-Control"] == "no-store"
        saved, = TypeAdapter(list[HistoryEntryView]).validate_json(response.content)
        assert (saved.message_id, saved.sequence, saved.key_version, saved.ciphertext) == ("0" * 64, 1, 1, b"p" * 64)
        outside_saved, = TypeAdapter(list[HistoryEntryView]).validate_json(outsider.get(outside + "/entries").content)
        assert outside_saved.sequence == 1 and outside_saved.ciphertext == b"c" * 64
        assert second.get(ENTRIES, params={"after": saved.sequence}).json() == []
        assert first.put(message, headers=HEADERS, json=entry | {"ciphertext": "unencoded"}).status_code == 422


def test_backup_compare_and_swap_serializes_concurrent_browsers() -> None:
    with TestClient(app, base_url=ORIGIN) as first, TestClient(app, base_url=ORIGIN) as second:
        root_key = Ed25519PrivateKey.generate()
        _ = bind(first, root_key, auth(first, "signup"))
        _ = approve_signin(first, root_key, second, Ed25519PrivateKey.generate(), auth(second, "signin"))
        first_backup = {"expected_version": 0, "salt": SALT, "ciphertext": PAYLOAD}
        with ThreadPoolExecutor(max_workers=2) as pool:
            initial = [pool.submit(client.put, BACKUP, headers=HEADERS, json=first_backup) for client in (first, second)]
            assert sorted(result.result().status_code for result in initial) == [200, 409]
        assert first.put(BACKUP, headers=HEADERS, json=first_backup | {
            "expected_version": 1, "salt": encode_binary(b"x" * 16),
        }).status_code == 422
        with ThreadPoolExecutor(max_workers=2) as pool:
            updates = [pool.submit(client.put, BACKUP, headers=HEADERS, json={
                "expected_version": 1, "salt": SALT, "ciphertext": ciphertext,
            }) for client, ciphertext in ((first, PAYLOAD), (second, CHANGED))]
            results = [result.result() for result in updates]
        assert sorted(result.status_code for result in results) == [200, 409]
        winner = next(result for result in results if result.status_code == 200)
        saved = HistoryBackupView.model_validate_json(first.get(BACKUP).content)
        assert saved == HistoryBackupView.model_validate_json(winner.content) and saved.version == 2
        for version in (1, 2):
            assert second.put(ENTRIES + "/" + str(version) * 64, headers=HEADERS,
                              json={"key_version": version, "ciphertext": CHANGED}).status_code == 204
        entries = TypeAdapter(list[HistoryEntryView]).validate_json(first.get(ENTRIES).content)
        assert [entry.key_version for entry in entries] == [1, 2]
