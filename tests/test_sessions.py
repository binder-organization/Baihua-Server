"""Exercise independently revocable account sessions across HTTP and WebSocket."""

import json
import uuid
from contextlib import closing
from urllib.parse import parse_qs, urlsplit

import pytest
import websocket

from conftest import open_verification_link
from chat_client import _recv_until, _ws_connect
from database_support import database_connection


PASSWORD = "Baihua-session-test-password!"


def register(session, base_url):
    username = f"session-{uuid.uuid4().hex[:12]}"
    response = session.post(f"{base_url}/api/v1/user/register", json={
        "username": username, "email": f"{username}@example.test", "password": PASSWORD,
    })
    assert response.status_code == 201, response.text
    return username


def login(session, base_url, username, device_name=None):
    request = {"username": username, "password": PASSWORD}
    if device_name is not None:
        request["device_name"] = device_name
    response = session.post(f"{base_url}/api/v1/user/login", json=request)
    assert response.status_code == 200, response.text
    return response.json()["data"]


def authorization(login_result):
    return {"Authorization": f"Bearer {login_result['token']}"}


def session_url(base_url, identifier=None):
    base = f"{base_url}/api/v1/user/me/sessions"
    return f"{base}/{identifier}" if identifier else base


def sessions(client, base_url, login_result):
    result = client.get(session_url(base_url), headers=authorization(login_result))
    assert result.status_code == 200, result.text
    return {item["id"]: item for item in result.json()["data"]["sessions"]}


class TestIndependentSessions:
    @pytest.mark.smoke
    def test_independent_session_and_websocket_revocation(self, session, base_url):
        username = register(session, base_url)
        laptop = login(session, base_url, username, "Laptop")
        phone = login(session, base_url, username, "Phone")
        assert laptop["token"] != phone["token"]
        laptop_identifier = laptop["session"]["id"]
        phone_identifier = phone["session"]["id"]
        assert uuid.UUID(laptop_identifier).version == 7
        assert uuid.UUID(phone_identifier).version == 7
        assert laptop_identifier != phone_identifier
        assert "token_version" not in laptop["user"]
        assert "id" not in laptop["user"]
        from_phone = sessions(session, base_url, phone)
        assert from_phone[laptop_identifier]["device_name"] == "Laptop"
        assert not from_phone[laptop_identifier]["current"]
        assert from_phone[phone_identifier]["current"]
        assert sessions(session, base_url, laptop)[laptop_identifier]["current"]

        with closing(_ws_connect(base_url.replace("http", "ws"), laptop["token"])) as laptop_socket, closing(_ws_connect(base_url.replace("http", "ws"), phone["token"])) as phone_socket:
            _recv_until(laptop_socket, "connected")
            _recv_until(phone_socket, "connected")
            response = session.delete(session_url(base_url, laptop_identifier), headers=authorization(phone))
            assert response.status_code == 200, response.text
            laptop_socket.settimeout(3)
            assert json.loads(laptop_socket.recv())["data"]["reason"] == "SESSION_REVOKED"
            assert laptop_socket.recv() == ""
            phone_socket.send(json.dumps({"type": "session_test_unknown_message"}))
            assert "Unknown WS message type" in _recv_until(phone_socket, "error")["data"]["message"]
            assert session.get(session_url(base_url), headers=authorization(laptop)).status_code == 401
            assert set(sessions(session, base_url, phone)) == {phone_identifier}
            try:
                reconnected = _ws_connect(base_url.replace("http", "ws"), laptop["token"])
            except websocket.WebSocketBadStatusException as error:
                assert error.status_code == 401
            else:
                reconnected.close()
                raise AssertionError("Revoked session was able to reconnect")

    def test_session_ownership_and_current_session_logout(self, session, base_url):
        first = login(session, base_url, register(session, base_url))
        second = login(session, base_url, register(session, base_url))
        foreign_identifier = second["session"]["id"]
        assert first["session"]["device_name"] is None
        response = session.delete(session_url(base_url, foreign_identifier), headers=authorization(first))
        assert response.status_code == 404, response.text
        response = session.delete(session_url(base_url, "invalid-identifier"), headers=authorization(first))
        assert response.status_code == 400, response.text
        assert foreign_identifier in sessions(session, base_url, second)
        response = session.delete(session_url(base_url, first["session"]["id"]), headers=authorization(first))
        assert response.status_code == 200, response.text
        assert session.get(session_url(base_url), headers=authorization(first)).status_code == 401
        assert foreign_identifier in sessions(session, base_url, second)

    def test_global_revocation_and_expiration(self, session, base_url):
        username = register(session, base_url)
        first = login(session, base_url, username, "First")
        second = login(session, base_url, username, "Second")
        third = login(session, base_url, username, "Third")
        with database_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute("UPDATE user_sessions SET created_at = now() - interval '2 hours', last_used_at = now() - interval '1 hour', idle_expires_at = now() - interval '1 second', expires_at = now() - interval '1 second' WHERE id = %s", (first["session"]["id"],))
        assert session.get(session_url(base_url), headers=authorization(first)).status_code == 401
        assert first["session"]["id"] not in sessions(session, base_url, second)
        response = session.post(f"{base_url}/api/v1/user/me/logout", headers=authorization(second))
        assert response.status_code == 200, response.text
        assert session.get(session_url(base_url), headers=authorization(second)).status_code == 401
        assert session.get(session_url(base_url), headers=authorization(third)).status_code == 401
        replacement = login(session, base_url, username)
        assert set(sessions(session, base_url, replacement)) == {replacement["session"]["id"]}

    def test_revocation_cancels_pending_password_change_from_that_session(self, session, base_url, mail_capture):
        username = register(session, base_url)
        first = login(session, base_url, username, "First")
        second = login(session, base_url, username, "Second")
        request = session.patch(f"{base_url}/api/v1/user/me/password", headers=authorization(first), json={"old_password": PASSWORD, "new_password": "Baihua-session-new-password!"})
        assert request.status_code == 202, request.text
        link = mail_capture.wait_for_link(f"{username}@example.test", endpoint="confirm-password-change")
        assert open_verification_link(session, base_url, link).status_code == 200
        assert session.delete(session_url(base_url, first["session"]["id"]), headers=authorization(second)).status_code == 200
        assert open_verification_link(session, base_url, link).status_code == 400
        token = parse_qs(urlsplit(link).query)["token"][0]
        confirmation = session.post(f"{base_url}/api/v1/user/confirm-password-change", json={"token": token})
        assert confirmation.status_code == 400, confirmation.text
        assert second["session"]["id"] in sessions(session, base_url, second)
        assert login(session, base_url, username)["session"]["current"]

    def test_invalid_device_name(self, session, base_url):
        username = register(session, base_url)
        for name in (" ", "x" * 101, "phone\nname"):
            response = session.post(f"{base_url}/api/v1/user/login", json={"username": username, "password": PASSWORD, "device_name": name})
            assert response.status_code == 400, response.text


class TestSessionRefresh:
    def test_rotation_recovery_and_socket_reauthentication(self, session, base_url):
        initial = login(session, base_url, register(session, base_url))
        refresh_url = f"{base_url}/api/v1/user/session/refresh"
        request = {"refresh_token": initial["refresh_token"], "request_identifier": str(uuid.uuid4())}
        with closing(_ws_connect(base_url.replace("http", "ws"), initial["access_token"])) as socket:
            _recv_until(socket, "connected")
            response = session.post(refresh_url, json=request)
            assert response.status_code == 200, response.text
            pair = response.json()["data"]
            assert pair["refresh_generation"] == 1
            assert pair["session_expires_at"] == initial["session_expires_at"]
            assert pair["access_token"] != initial["access_token"]
            assert session.get(session_url(base_url), headers=authorization(initial)).status_code == 200
            assert session.post(refresh_url, json=request).json()["data"] == pair
            assert session.post(refresh_url, json={**request, "refresh_token": pair["refresh_token"]}).json()["data"] == pair
            conflict = session.post(refresh_url, json={**request, "request_identifier": str(uuid.uuid4())})
            assert conflict.status_code == 409
            assert conflict.json()["reason"] == "REFRESH_IN_PROGRESS"
            socket.send(json.dumps({"type": "reauthenticate", "data": {"access_token": pair["access_token"]}}))
            assert _recv_until(socket, "reauthenticated")["data"]["refresh_generation"] == 1
            invalid = session.get(session_url(base_url), headers={"Authorization": f"Bearer {pair['refresh_token']}"})
            assert invalid.status_code == 401
            assert invalid.json()["reason"] == "ACCESS_TOKEN_INVALID"

    def test_replayed_refresh_revokes_only_its_session(self, session, base_url):
        username = register(session, base_url)
        initial = login(session, base_url, username)
        independent = login(session, base_url, username)
        refresh_url = f"{base_url}/api/v1/user/session/refresh"
        request = {"refresh_token": initial["refresh_token"], "request_identifier": str(uuid.uuid4())}
        response = session.post(refresh_url, json=request)
        assert response.status_code == 200, response.text
        pair = response.json()["data"]
        with database_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute("UPDATE session_refresh_tokens SET created_at = created_at - interval '2 minutes', consumed_at = consumed_at - interval '2 minutes' WHERE session_id = %s AND generation = 0", (initial["session"]["id"],))
        replay = session.post(refresh_url, json=request)
        assert replay.status_code == 401
        assert replay.json()["reason"] == "REFRESH_TOKEN_REUSED"
        assert session.get(session_url(base_url), headers=authorization(pair)).json()["reason"] == "SESSION_REVOKED"
        assert session.get(session_url(base_url), headers=authorization(independent)).status_code == 200

    def test_reuse_device_and_current_logout(self, session, base_url):
        username = register(session, base_url)
        initial = login(session, base_url, username, "Laptop")
        response = session.post(f"{base_url}/api/v1/user/login", json={
            "username": username, "password": PASSWORD, "device_id": initial["device"]["id"],
        })
        assert response.status_code == 200, response.text
        replacement = response.json()["data"]
        assert replacement["device"]["id"] == initial["device"]["id"]
        assert replacement["device"]["device_name"] == "Laptop"
        assert session.get(session_url(base_url), headers=authorization(initial)).json()["reason"] == "SESSION_REVOKED"
        response = session.post(f"{base_url}/api/v1/user/me/logout-current", headers=authorization(replacement))
        assert response.status_code == 200, response.text
        assert session.get(session_url(base_url), headers=authorization(replacement)).json()["reason"] == "SESSION_REVOKED"

    def test_wall_clock_rollback_keeps_session_updates_available(self, session, base_url):
        def move_session_forward(session_identifier):
            with database_connection() as connection:
                with connection.cursor() as cursor:
                    cursor.execute(
                        "UPDATE user_sessions SET created_at = clock_timestamp() + interval '2 seconds', "
                        "last_used_at = clock_timestamp() + interval '2 seconds' WHERE id = %s",
                        (session_identifier,),
                    )
                    cursor.execute(
                        "UPDATE session_access_tokens SET created_at = clock_timestamp() + interval '2 seconds' "
                        "WHERE session_id = %s",
                        (session_identifier,),
                    )
                    cursor.execute(
                        "UPDATE session_refresh_tokens SET created_at = clock_timestamp() + interval '2 seconds' "
                        "WHERE session_id = %s",
                        (session_identifier,),
                    )
                    cursor.execute(
                        "UPDATE login_devices SET created_at = clock_timestamp() + interval '2 seconds', "
                        "last_seen_at = clock_timestamp() + interval '2 seconds' WHERE id = "
                        "(SELECT device_id FROM user_sessions WHERE id = %s)",
                        (session_identifier,),
                    )

        username = register(session, base_url)
        credentials = login(session, base_url, username, "Clock")
        move_session_forward(credentials["session"]["id"])
        refresh_url = f"{base_url}/api/v1/user/session/refresh"
        response = session.post(refresh_url, json={
            "refresh_token": credentials["refresh_token"], "request_identifier": str(uuid.uuid4()),
        })
        assert response.status_code == 200, response.text
        assert response.json()["data"]["refresh_generation"] == 1
        response = session.post(f"{base_url}/api/v1/user/login", json={
            "username": username, "password": PASSWORD, "device_id": credentials["device"]["id"],
        })
        assert response.status_code == 200, response.text
        replacement = response.json()["data"]
        assert session.get(session_url(base_url), headers=authorization(credentials)).status_code == 401
        move_session_forward(replacement["session"]["id"])
        response = session.post(f"{base_url}/api/v1/user/me/logout", headers=authorization(replacement))
        assert response.status_code == 200, response.text
        assert session.get(session_url(base_url), headers=authorization(replacement)).json()["reason"] == "SESSION_REVOKED"
