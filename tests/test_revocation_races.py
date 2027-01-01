"""Revoke credentials and room access while requests and file streams are active."""

import concurrent.futures
import hashlib
import json
import os
import time
import uuid
from contextlib import closing

import requests
import websocket

from chat_client import _recv_until, _ws_connect
from database_support import database_connection, execute_statement, stored_reference_count
from test_files import upload_temporary_files
from test_sessions import authorization, login, register


def create_room(client, base_url, credentials):
    response = client.post(f"{base_url}/api/v1/chat/rooms", json={"name": "Revocation race"},
                           headers=authorization(credentials))
    assert response.status_code == 201, response.text
    return response.json()["data"]["id"]


def revoke(credentials, room, kind):
    identifier = credentials["session"]["id"]
    if kind == "device":
        statement = "UPDATE login_devices SET revoked_at = clock_timestamp() WHERE id = %s"
        parameters = (credentials["device"]["id"],)
    elif kind == "session":
        statement = "UPDATE user_sessions SET revoked_at = clock_timestamp(), revocation_reason = 'session_revoked' WHERE id = %s"
        parameters = (identifier,)
    elif kind == "expiration":
        statement = "UPDATE user_sessions SET created_at = now() - interval '2 hours', last_used_at = now() - interval '1 hour', expires_at = now() - interval '1 second', idle_expires_at = now() - interval '1 second' WHERE id = %s"
        parameters = (identifier,)
    elif kind == "account":
        statement = "UPDATE users SET is_enabled = false WHERE id = (SELECT user_id FROM user_sessions WHERE id = %s)"
        parameters = (identifier,)
    elif kind == "membership":
        statement = "DELETE FROM room_members WHERE room_id = %s AND user_id = (SELECT user_id FROM user_sessions WHERE id = %s)"
        parameters = (room, identifier)
    elif kind == "history":
        execute_statement("UPDATE rooms SET history_visibility = 'since_join' WHERE id = %s", (room,))
        statement = "UPDATE room_members SET joined_at = clock_timestamp() WHERE room_id = %s"
        parameters = (room,)
    else:
        raise AssertionError(kind)
    execute_statement(statement, parameters)


class TestRevocationRaces:
    def test_refresh_login_and_global_logout_with_expired_session(self, session, base_url):
        for _iteration in range(10):
            username = register(session, base_url)
            expired = login(session, base_url, username)
            active = login(session, base_url, username)
            revoke(expired, None, "expiration")
            jobs = (
                ("post", "/api/v1/user/me/logout", {"headers": authorization(active)}),
                ("post", "/api/v1/user/session/refresh", {"json": {
                    "refresh_token": active["refresh_token"], "request_identifier": str(uuid.uuid4())}}),
                ("post", "/api/v1/user/login", {"json": {"username": username,
                    "password": "Baihua-session-test-password!"}}),
                ("get", "/api/v1/user/me/sessions", {"headers": authorization(expired)}),
            )
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
                futures = [executor.submit(requests.request, method, base_url + path,
                                           timeout=10, **arguments)
                           for method, path, arguments in jobs]
                responses = [future.result() for future in futures]
            for response in responses:
                assert response.status_code in (200, 401, 409), (
                    response.status_code, response.headers.get("x-request-id"),
                    response.json().get("code"), response.json().get("response_id"))
            assert responses[0].status_code == 200
            assert responses[-1].status_code == 401
            assert session.get(f"{base_url}/api/v1/user/me", headers=authorization(active)).status_code == 401

    def test_revocation_without_notification_rejects_socket_activity(self, session, base_url):
        credentials = login(session, base_url, register(session, base_url))
        room = create_room(session, base_url, credentials)
        with closing(_ws_connect(base_url.replace("http", "ws"), credentials["token"])) as connection:
            _recv_until(connection, "connected")
            revoke(credentials, room, "session")
            connection.send(json.dumps({"type": "send_message", "data": {
                "room_id": room, "content": "Must not persist"}}))
            connection.settimeout(4)
            while True:
                try:
                    event = connection.recv()
                except websocket.WebSocketConnectionClosedException:
                    break
                if not event:
                    break
                assert json.loads(event)["type"] != "message_sent"
        with closing(database_connection()) as database:
            with database.cursor() as cursor:
                cursor.execute("SELECT count(*) FROM messages WHERE room_id = %s AND content = %s",
                               (room, "Must not persist"))
                assert cursor.fetchone()[0] == 0

    def test_upload_commit_rechecks_every_revocation_scope(self, session, base_url):
        for kind in ("device", "session", "expiration", "account", "membership"):
            credentials = login(session, base_url, register(session, base_url))
            room = create_room(session, base_url, credentials)
            endpoint = f"{base_url}/api/v1/chat/rooms/{room}/files"
            content = os.urandom(16384)
            digest = hashlib.sha256(content).hexdigest()
            prepared = requests.Request("POST", endpoint, data={"sha256": digest},
                                        files={"file": ("race.bin", content)}).prepare()

            def body():
                yield prepared.body[:-128]
                deadline = time.monotonic() + 2
                while not upload_temporary_files() and time.monotonic() < deadline:
                    time.sleep(0.01)
                assert upload_temporary_files()
                revoke(credentials, room, kind)
                yield prepared.body[-128:]

            response = session.post(endpoint, data=body(), headers={
                **authorization(credentials), "Content-Type": prepared.headers["Content-Type"]})
            assert response.status_code in (401, 403), (kind, response.text)
            assert stored_reference_count(digest) is None
            assert not upload_temporary_files()

    def test_download_revocation_interrupts_stream_and_releases_slot(self, session, base_url):
        for kind in ("device", "session", "expiration", "account", "membership", "history", "deleted"):
            credentials = login(session, base_url, register(session, base_url))
            room = create_room(session, base_url, credentials)
            content = os.urandom(2 * 1024 * 1024)
            uploaded = session.post(f"{base_url}/api/v1/chat/rooms/{room}/files",
                headers=authorization(credentials), data={"sha256": hashlib.sha256(content).hexdigest()},
                files={"file": ("race.bin", content)})
            assert uploaded.status_code == 201, uploaded.text
            message = uploaded.json()["data"]
            address = base_url + message["file"]["download_url"]
            with session.get(address, headers=authorization(credentials), stream=True) as response:
                assert response.status_code == 200
                chunks = response.iter_content(65536)
                received = len(next(chunks))
                if kind == "deleted":
                    execute_statement("UPDATE messages SET deleted_at = clock_timestamp() WHERE id = %s", (message["id"],))
                else:
                    revoke(credentials, room, kind)
                try:
                    received += sum(len(chunk) for chunk in chunks)
                except requests.RequestException:
                    pass
                assert received < len(content), (kind, received)
            denied = session.get(address, headers=authorization(credentials))
            assert denied.status_code in (401, 403, 404), (kind, denied.status_code)

    def test_range_resume_after_access_expiration_and_refresh(self, session, base_url):
        credentials = login(session, base_url, register(session, base_url))
        room = create_room(session, base_url, credentials)
        content = os.urandom(200000)
        uploaded = session.post(f"{base_url}/api/v1/chat/rooms/{room}/files",
            headers=authorization(credentials), data={"sha256": hashlib.sha256(content).hexdigest()},
            files={"file": ("resume.bin", content)})
        assert uploaded.status_code == 201
        address = base_url + uploaded.json()["data"]["file"]["download_url"]
        first = session.get(address, headers={**authorization(credentials), "Range": "bytes=0-65538"})
        assert first.status_code == 206
        execute_statement("UPDATE session_access_tokens SET created_at = now() - interval '20 minutes', expires_at = now() - interval '1 second' WHERE session_id = %s", (credentials["session"]["id"],))
        assert session.get(address, headers=authorization(credentials)).status_code == 401
        refreshed = session.post(f"{base_url}/api/v1/user/session/refresh", json={
            "refresh_token": credentials["refresh_token"], "request_identifier": str(uuid.uuid4())})
        assert refreshed.status_code == 200
        headers = authorization(refreshed.json()["data"])
        rest = session.get(address, headers={**headers, "Range": "bytes=65539-"})
        assert rest.status_code == 206
        assert hashlib.sha256(first.content + rest.content).digest() == hashlib.sha256(content).digest()
        assert session.get(address, headers={**headers, "Range": "bytes=-17"}).content == content[-17:]
        assert session.get(address, headers={**headers, "Range": "bytes=200000-"}).status_code == 416
