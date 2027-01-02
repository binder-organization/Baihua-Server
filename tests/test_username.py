import concurrent.futures
import json
import uuid

from conftest import accept_room_invitations

import pytest
import requests
import websocket

from chat_client import _register_and_login, _recv_until
import time
from database_support import database_connection


def authorization(token):
    return {"Authorization": f"Bearer {token}"}


class TestUsername:
    @pytest.mark.parametrize("username", ["-alice", "alice-", "alice--smith", "alice_smith", "alice.smith", "张三", " alice", "alice ", "a" * 40, "admin", "ME", "verify-email", "confirm-password-change"])
    def test_reject_invalid_or_reserved_names(self, session, base_url, username):
        response = session.post(
            f"{base_url}/api/v1/user/register",
            json={"username": username, "email": f"{uuid.uuid4().hex}@example.test", "password": "Baihua-test-password!"},
        )
        assert response.status_code == 400, response.text
        assert response.json()["code"] == "VALIDATION_ERROR"

    @pytest.mark.parametrize("length", [1, 39])
    def test_accept_length_boundaries(self, session, base_url, length):
        candidates = "abcdefghijklmnopqrstuvwxyz0123456789" if length == 1 else [uuid.uuid4().hex + "-abcdef"]
        for username in candidates:
            response = session.post(
                f"{base_url}/api/v1/user/register",
                json={"username": username, "email": f"{uuid.uuid4().hex}@example.test", "password": "Baihua-test-password!"},
            )
            if response.status_code == 201:
                assert len(response.json()["data"]["user"]["username"]) == length
                break
        else:
            pytest.fail("No boundary username was available.")

    def test_case_insensitive_identity_and_concurrent_registration(self, session, base_url):
        username = f"case-{uuid.uuid4().hex[:12]}"
        payload = {"username": username.upper(), "email": f"{username}@example.test", "password": "Baihua-test-password!"}
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
            responses = list(executor.map(lambda _: requests.post(f"{base_url}/api/v1/user/register", json=payload, timeout=15), range(2)))
        assert sorted(response.status_code for response in responses) == [201, 400]
        for response in responses:
            if response.status_code == 201:
                assert response.json()["data"]["user"]["username"] == username
                assert "id" not in response.json()["data"]["user"]
        duplicate = session.post(f"{base_url}/api/v1/user/register", json={**payload, "username": username})
        assert duplicate.status_code == 400

    def test_rename_preserves_relationships_and_retires_old_name(self, session, base_url):
        token, user = _register_and_login(session, base_url, prefix="rename")
        other_token, other = _register_and_login(session, base_url, prefix="partner")
        session.patch(f"{base_url}/api/v1/user/me", headers=authorization(token),
                      json={"nickname": "Hidden", "visibility": {"nickname": "private"}}).raise_for_status()
        entry = session.post(f"{base_url}/api/v1/user/me/languages", headers=authorization(token),
                             json={"language": "中文"})
        assert entry.status_code == 201, entry.text
        room = session.post(
            f"{base_url}/api/v1/chat/rooms",
            json={"name": "Rename continuity", "usernames": [other["username"].upper()]},
            headers=authorization(token),
        )
        assert room.status_code == 201, room.text
        room_identifier = room.json()["data"]["id"]
        accept_room_invitations(session, base_url, room.json()["data"]["invitations"])
        socket = websocket.create_connection(f"{base_url.replace('http', 'ws')}/websocket", header=authorization(token), suppress_origin=True, timeout=5)
        try:
            assert json.loads(socket.recv())["data"]["username"] == user["username"]
            socket.send(json.dumps({"type": "send_message", "data": {"room_id": room_identifier, "content": "Before rename"}}))
            _recv_until(socket, "message_sent", timeout=5)
            username = f"renamed-{uuid.uuid4().hex[:12]}"
            rejected = session.patch(f"{base_url}/api/v1/user/me/username", headers=authorization(token), json={"username": username, "password": "incorrect"})
            assert rejected.status_code == 401
            changed = session.patch(f"{base_url}/api/v1/user/me/username", headers=authorization(token), json={"username": username.upper(), "password": "Baihua-test-password!"})
            assert changed.status_code == 200, changed.text
            assert changed.json()["data"]["username"] == username
            deadline = time.monotonic() + 5
            while (remaining := deadline - time.monotonic()) > 0:
                socket.settimeout(remaining)
                if not socket.recv():
                    break
            else:
                pytest.fail("Renamed account connection did not close.")
        finally:
            socket.close()
        assert session.get(f"{base_url}/api/v1/user/{username}", headers=authorization(token)).status_code == 401
        assert session.post(f"{base_url}/api/v1/user/login", json={"username": user["username"], "password": "Baihua-test-password!"}).status_code == 401
        login = session.post(f"{base_url}/api/v1/user/login", json={"username": username.upper(), "password": "Baihua-test-password!"})
        assert login.status_code == 200, login.text
        new_token = login.json()["data"]["token"]
        profile = session.get(f"{base_url}/api/v1/user/me", headers=authorization(new_token)).json()["data"]["user"]
        assert profile["nickname"] == "Hidden"
        assert profile["languages"] == [entry.json()["data"]["entry"]]
        limited = session.patch(f"{base_url}/api/v1/user/me/username", headers=authorization(new_token), json={"username": f"third-{uuid.uuid4().hex[:12]}", "password": "Baihua-test-password!"})
        assert limited.status_code == 409
        old_profile = session.get(f"{base_url}/api/v1/user/{user['username']}", headers=authorization(other_token))
        assert old_profile.status_code == 404
        detail = session.get(f"{base_url}/api/v1/chat/rooms/{room_identifier}", headers=authorization(other_token))
        assert detail.status_code == 200, detail.text
        assert detail.json()["data"]["created_by"] == username
        members = detail.json()["data"]["members"]
        assert username in [member["username"] for member in members]
        assert "nickname" not in next(member for member in members if member["username"] == username)
        listing = session.get(f"{base_url}/api/v1/chat/rooms/{room_identifier}/members", headers=authorization(other_token))
        assert listing.json()["data"]["members"] == members
        history = session.get(f"{base_url}/api/v1/chat/rooms/{room_identifier}/messages", headers=authorization(other_token))
        assert history.status_code == 200, history.text
        assert history.json()["data"]["messages"][0]["sender_username"] == username
        with database_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute("UPDATE users SET username_changed_at = now() - interval '31 days' WHERE username = %s", (username,))
        reuse = session.patch(f"{base_url}/api/v1/user/me/username", headers=authorization(new_token), json={"username": user["username"], "password": "Baihua-test-password!"})
        assert reuse.status_code == 400, reuse.text
        deleted = session.delete(f"{base_url}/api/v1/user/me", headers=authorization(new_token), json={"password": "Baihua-test-password!"})
        assert deleted.status_code == 200
        for retired in (username, user["username"]):
            registration = session.post(f"{base_url}/api/v1/user/register", json={"username": retired, "email": f"{uuid.uuid4().hex}@example.test", "password": "Baihua-test-password!"})
            assert registration.status_code == 400, registration.text

    def test_competing_renames_reserve_one_identity(self, session, base_url):
        first_token, _ = _register_and_login(session, base_url, prefix="first-rename")
        second_token, _ = _register_and_login(session, base_url, prefix="second-rename")
        username = f"competing-{uuid.uuid4().hex[:12]}"

        def rename(token):
            return requests.patch(
                f"{base_url}/api/v1/user/me/username", timeout=15,
                headers=authorization(token),
                json={"username": username, "password": "Baihua-test-password!"},
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
            responses = list(executor.map(rename, (first_token, second_token)))
        assert sorted(response.status_code for response in responses) == [200, 400]
        with database_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT count(*) FROM users WHERE username = %s", (username,))
                assert cursor.fetchone()[0] == 1

    def test_internal_identifier_is_not_a_public_lookup_key(self, session, base_url):
        token, user = _register_and_login(session, base_url, prefix="internal")
        with database_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT id FROM users WHERE username = %s", (user["username"],))
                internal_identifier = cursor.fetchone()[0]
        response = session.get(
            f"{base_url}/api/v1/user/{internal_identifier}",
            headers=authorization(token),
        )
        assert response.status_code == 404
        response = session.get(
            f"{base_url}/api/v1/user/search",
            params={"user_id": internal_identifier},
            headers=authorization(token),
        )
        assert response.status_code == 400
