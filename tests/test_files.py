import concurrent.futures
import hashlib
import http.client
import json
import os
import threading
import time
import uuid
from pathlib import Path

import requests
from database_support import execute_statement, stored_reference_count
from chat_client import authorization

from conftest import accept_room_invitations
from chat_client import _register_and_login


def upload_temporary_files():
    upload_directory = Path(os.environ["BAIHUA_TEST_FILES_DIRECTORY"]) / "uploads"
    return list(upload_directory.glob("*.part"))


class TestFileChat:
    def test_upload_session_recheck(self, session, base_url):
        for revoke in (False, True):
            token, user = _register_and_login(session, base_url, prefix="uploadsession")
            headers = authorization(token)
            rooms = f"{base_url}/api/v1/chat/rooms"
            room = session.post(rooms, json={"name": "Upload session"}, headers=headers)
            assert room.status_code == 201, room.text
            endpoint = f"{rooms}/{room.json()['data']['id']}/files"
            content = os.urandom(16384)
            digest = hashlib.sha256(content).hexdigest()
            multipart = requests.Request(
                "POST", endpoint, data={"sha256": digest}, files={"file": ("test.bin", content)}
            ).prepare()

            def interrupted_body():
                yield multipart.body[:-128]
                deadline = time.monotonic() + 2
                while not upload_temporary_files() and time.monotonic() < deadline:
                    time.sleep(0.01)
                assert upload_temporary_files()
                if revoke:
                    logout = requests.post(f"{base_url}/api/v1/user/me/logout-current",
                                           headers=headers, timeout=3)
                    assert logout.status_code == 200, logout.text
                else:
                    execute_statement(
                        "UPDATE session_access_tokens AS tokens SET created_at = now() - interval '20 minutes', "
                        "expires_at = now() - interval '1 second' FROM user_sessions AS sessions "
                        "JOIN users ON users.id = sessions.user_id "
                        "WHERE tokens.session_id = sessions.id AND users.username = %s",
                        (user["username"],),
                    )
                yield multipart.body[-128:]

            upload = session.post(endpoint, data=interrupted_body(), headers={
                **headers, "Content-Type": multipart.headers["Content-Type"]
            })
            assert upload.status_code == (401 if revoke else 201), upload.text
            assert stored_reference_count(digest) == (None if revoke else 1)
            assert session.get(rooms, headers=headers).status_code == 401
            assert upload_temporary_files() == []

    def test_downloads_share_bandwidth_and_release_slots(
        self, session: requests.Session, base_url: str
    ):
        token, _ = _register_and_login(session, base_url, prefix="downloadbudgetfirst")
        _, second_user = _register_and_login(session, base_url, prefix="downloadbudgetsecond")
        room_response = session.post(
            f"{base_url}/api/v1/chat/rooms",
            json={"name": "Download budget", "usernames": [second_user["username"]]},
            headers=authorization(token),
        )
        assert room_response.status_code == 201, room_response.text
        room_id = room_response.json()["data"]["id"]
        file_bytes = os.urandom(1024 * 1024)
        upload = session.post(
            f"{base_url}/api/v1/chat/rooms/{room_id}/files",
            data={"sha256": hashlib.sha256(file_bytes).hexdigest()},
            files={"file": ("budget.bin", file_bytes, "application/octet-stream")},
            headers=authorization(token),
        )
        assert upload.status_code == 201, upload.text
        download_url = f"{base_url}{upload.json()['data']['file']['download_url']}"

        started_at = time.monotonic()
        first_download = session.get(download_url, headers=authorization(token), stream=True)
        second_download = session.get(download_url, headers=authorization(token), stream=True)
        try:
            assert first_download.status_code == 200
            assert second_download.status_code == 200
            third_download = session.get(download_url, headers=authorization(token))
            assert third_download.status_code == 429, third_download.text
            assert b"".join(first_download.iter_content(64 * 1024)) == file_bytes
            assert b"".join(second_download.iter_content(64 * 1024)) == file_bytes
            assert time.monotonic() - started_at >= 1.7
        finally:
            first_download.close()
            second_download.close()
        next_download = session.get(download_url, headers=authorization(token))
        assert next_download.status_code == 200, next_download.text
        assert next_download.content == file_bytes

    def test_upload_deadline_stops_continuous_small_chunks(
        self, session: requests.Session, base_url: str
    ):
        token, _ = _register_and_login(session, base_url, prefix="uploaddeadlinefirst")
        _, second_user = _register_and_login(session, base_url, prefix="uploaddeadlinesecond")
        room_response = session.post(
            f"{base_url}/api/v1/chat/rooms",
            json={"name": "Upload deadline", "usernames": [second_user["username"]]},
            headers=authorization(token),
        )
        assert room_response.status_code == 201, room_response.text
        room_id = room_response.json()["data"]["id"]
        boundary = f"baihua-{uuid.uuid4().hex}"
        partial_body = (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"slow.txt\"\r\n"
            "Content-Type: text/plain\r\n\r\nfirst"
        ).encode()
        connection = http.client.HTTPConnection(
            "127.0.0.1", int(base_url.rsplit(":", 1)[1]), timeout=12
        )
        try:
            connection.putrequest("POST", f"/api/v1/chat/rooms/{room_id}/files")
            connection.putheader("Authorization", f"Bearer {token}")
            connection.putheader("Content-Type", f"multipart/form-data; boundary={boundary}")
            connection.putheader("Content-Length", str(len(partial_body) + 100))
            connection.endheaders()
            connection.send(partial_body)
            for _ in range(5):
                time.sleep(1)
                connection.send(b"x")
            response = connection.getresponse()
            assert response.status == 408
            assert "maximum duration" in json.loads(response.read())["message"]
        finally:
            connection.close()
        assert upload_temporary_files() == []
        file_bytes = b"after deadline"
        next_upload = session.post(
            f"{base_url}/api/v1/chat/rooms/{room_id}/files",
            data={"sha256": hashlib.sha256(file_bytes).hexdigest()},
            files={"file": ("next.txt", file_bytes, "text/plain")},
            headers=authorization(token),
        )
        assert next_upload.status_code == 201, next_upload.text

    def test_server_wide_upload_limit_releases_slots_after_timeout(
        self, session: requests.Session, base_url: str
    ):
        first_token, _ = _register_and_login(session, base_url, prefix="serverlimitfirst")
        second_token, second_user = _register_and_login(session, base_url, prefix="serverlimitsecond")
        third_token, third_user = _register_and_login(session, base_url, prefix="serverlimitthird")
        room_response = session.post(
            f"{base_url}/api/v1/chat/rooms",
            json={"name": "Server upload limit", "usernames": [second_user["username"], third_user["username"]]},
            headers=authorization(first_token),
        )
        assert room_response.status_code == 201, room_response.text
        room_id = room_response.json()["data"]["id"]
        accept_room_invitations(session, base_url, room_response.json()["data"]["invitations"])
        connections = []
        try:
            for token in (first_token, second_token):
                boundary = f"baihua-{uuid.uuid4().hex}"
                partial_body = (
                    f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"held.txt\"\r\n"
                    "Content-Type: text/plain\r\n\r\nheld"
                ).encode()
                connection = http.client.HTTPConnection(
                    "127.0.0.1", int(base_url.rsplit(":", 1)[1]), timeout=10
                )
                connection.putrequest("POST", f"/api/v1/chat/rooms/{room_id}/files")
                connection.putheader("Authorization", f"Bearer {token}")
                connection.putheader("Content-Type", f"multipart/form-data; boundary={boundary}")
                connection.putheader("Content-Length", str(len(partial_body) + 100))
                connection.endheaders()
                connection.send(partial_body)
                connections.append(connection)
            deadline = time.monotonic() + 3
            while len(upload_temporary_files()) < 2 and time.monotonic() < deadline:
                time.sleep(0.05)
            assert len(upload_temporary_files()) == 2
            third_file = b"third upload"
            third_upload = session.post(
                f"{base_url}/api/v1/chat/rooms/{room_id}/files",
                data={"sha256": hashlib.sha256(third_file).hexdigest()},
                files={"file": ("third.txt", third_file, "text/plain")},
                headers=authorization(third_token),
            )
            assert third_upload.status_code == 429, third_upload.text
            assert "across the server" in third_upload.json()["message"]
            for connection in connections:
                response = connection.getresponse()
                assert response.status == 408
                response.read()
        finally:
            for connection in connections:
                connection.close()
        assert upload_temporary_files() == []

    def test_temporary_upload_budget_rejects_oversized_staging_file(
        self, session: requests.Session, base_url: str
    ):
        token, _ = _register_and_login(session, base_url, prefix="temporarybudgetfirst")
        _, second_user = _register_and_login(session, base_url, prefix="temporarybudgetsecond")
        room_response = session.post(
            f"{base_url}/api/v1/chat/rooms",
            json={"name": "Temporary budget", "usernames": [second_user["username"]]},
            headers=authorization(token),
        )
        assert room_response.status_code == 201, room_response.text
        file_bytes = os.urandom(13 * 1024 * 1024)
        upload = session.post(
            f"{base_url}/api/v1/chat/rooms/{room_response.json()['data']['id']}/files",
            data={"sha256": hashlib.sha256(file_bytes).hexdigest()},
            files={"file": ("large.bin", file_bytes, "application/octet-stream")},
            headers=authorization(token),
        )
        assert upload.status_code == 413, upload.text
        assert "Temporary file storage is at capacity" in upload.json()["message"]
        assert upload_temporary_files() == []

    def test_server_storage_budget_counts_distinct_content_once(
        self, session: requests.Session, base_url: str
    ):
        token, _ = _register_and_login(session, base_url, prefix="storagebudgetfirst")
        _, second_user = _register_and_login(session, base_url, prefix="storagebudgetsecond")
        room_response = session.post(
            f"{base_url}/api/v1/chat/rooms",
            json={"name": "Stored budget", "usernames": [second_user["username"]]},
            headers=authorization(token),
        )
        assert room_response.status_code == 201, room_response.text
        room_id = room_response.json()["data"]["id"]
        file_bytes = os.urandom(32)
        content_hash = hashlib.sha256(file_bytes).hexdigest()

        def upload_file(file_content):
            return session.post(
                f"{base_url}/api/v1/chat/rooms/{room_id}/files",
                data={"sha256": hashlib.sha256(file_content).hexdigest()},
                files={"file": ("budget.bin", file_content, "application/octet-stream")},
                headers=authorization(token),
            )

        assert upload_file(file_bytes).status_code == 201
        placeholder_hash = "e" * 64
        execute_statement(
            "INSERT INTO stored_files (content_hash, byte_size) VALUES (%s, %s)",
            (placeholder_hash, 100 * 1024 * 1024 * 1024),
        )
        try:
            repeated_upload = upload_file(file_bytes)
            assert repeated_upload.status_code == 201, repeated_upload.text
            rejected_upload = upload_file(os.urandom(32))
            assert rejected_upload.status_code == 413, rejected_upload.text
            assert "Server file storage is at capacity" in rejected_upload.json()["message"]
            assert upload_temporary_files() == []
        finally:
            execute_statement(
                "DELETE FROM stored_files WHERE content_hash = %s", (placeholder_hash,)
            )

    def test_failed_database_write_reclaims_newly_saved_file(
        self, session: requests.Session, base_url: str
    ):
        token, _ = _register_and_login(session, base_url, prefix="failedfilefirst")
        _, second_user = _register_and_login(session, base_url, prefix="failedfilesecond")
        room_response = session.post(
            f"{base_url}/api/v1/chat/rooms",
            json={"name": "Failed file", "usernames": [second_user["username"]]},
            headers=authorization(token),
        )
        assert room_response.status_code == 201, room_response.text
        room_id = room_response.json()["data"]["id"]
        data = os.urandom(32)
        content_hash = hashlib.sha256(data).hexdigest()
        file_path = Path(os.environ["BAIHUA_TEST_FILES_DIRECTORY"]) / content_hash
        execute_statement(
            "CREATE FUNCTION reject_selected_file_attachment() RETURNS trigger AS $$ "
            "BEGIN IF NEW.original_name = 'rejected.txt' THEN "
            "RAISE EXCEPTION 'Rejected for file cleanup test'; "
            "END IF; RETURN NEW; END; $$ LANGUAGE plpgsql",
            (),
        )
        execute_statement(
            "CREATE TRIGGER reject_selected_file_attachment_before_insert "
            "BEFORE INSERT ON file_attachments FOR EACH ROW "
            "EXECUTE FUNCTION reject_selected_file_attachment()",
            (),
        )
        try:
            upload = session.post(
                f"{base_url}/api/v1/chat/rooms/{room_id}/files",
                data={"sha256": content_hash},
                files={"file": ("rejected.txt", data, "text/plain")},
                headers=authorization(token),
            )
            assert upload.status_code == 500, upload.text
            assert not file_path.exists()
            assert stored_reference_count(content_hash) is None
            assert upload_temporary_files() == []
        finally:
            execute_statement("DROP TRIGGER reject_selected_file_attachment_before_insert ON file_attachments", ())
            execute_statement("DROP FUNCTION reject_selected_file_attachment()", ())

    def test_file_hash_deduplication_permissions_and_room_cleanup(
        self, session: requests.Session, base_url: str
    ):
        first_token, first_user = _register_and_login(session, base_url, prefix="filesfirst")
        second_token, second_user = _register_and_login(session, base_url, prefix="filessecond")
        outsider_token, _ = _register_and_login(session, base_url, prefix="filesoutsider")
        room_response = session.post(
            f"{base_url}/api/v1/chat/rooms",
            json={"name": "Shared files", "usernames": [second_user["username"]]},
            headers=authorization(first_token),
        )
        assert room_response.status_code == 201, room_response.text
        room_id = room_response.json()["data"]["id"]
        accept_room_invitations(session, base_url, room_response.json()["data"]["invitations"])
        data = os.urandom(48)
        content_hash = hashlib.sha256(data).hexdigest()
        file_path = Path(os.environ["BAIHUA_TEST_FILES_DIRECTORY"]) / content_hash

        second_room_response = session.post(
            f"{base_url}/api/v1/chat/rooms",
            json={"name": "Other files", "usernames": [second_user["username"]]},
            headers=authorization(first_token),
        )
        assert second_room_response.status_code == 201, second_room_response.text
        second_room_id = second_room_response.json()["data"]["id"]
        accept_room_invitations(session, base_url, second_room_response.json()["data"]["invitations"])

        def upload(token, supplied_hash, target_room=room_id):
            return session.post(
                f"{base_url}/api/v1/chat/rooms/{target_room}/files",
                data={"sha256": supplied_hash},
                files={"file": ("example report.txt", data, "text/plain")},
                headers=authorization(token),
            )

        assert upload(first_token, "0" * 64).status_code == 400
        assert not file_path.exists()
        assert upload_temporary_files() == []
        assert upload(outsider_token, content_hash).status_code == 403
        first_upload = upload(first_token, content_hash)
        assert first_upload.status_code == 201, first_upload.text
        assert stored_reference_count(content_hash) == 1
        second_upload = upload(second_token, content_hash)
        assert second_upload.status_code == 201, second_upload.text
        assert stored_reference_count(content_hash) == 2
        other_room_upload = upload(first_token, content_hash, second_room_id)
        assert other_room_upload.status_code == 201, other_room_upload.text
        assert stored_reference_count(content_hash) == 3
        assert file_path.read_bytes() == data
        first_message = first_upload.json()["data"]
        second_message = second_upload.json()["data"]
        assert first_message["id"] != second_message["id"]
        assert first_message["file"]["sha256"] == content_hash

        download_url = f"{base_url}{first_message['file']['download_url']}"
        assert session.get(download_url, headers=authorization(outsider_token)).status_code == 403
        download = session.get(download_url, headers=authorization(second_token))
        assert download.status_code == 200
        assert download.content == data
        assert download.headers["Content-Type"] == "text/plain"
        assert download.headers["Content-Length"] == str(len(data))
        assert download.headers["X-Content-Type-Options"] == "nosniff"
        assert (
            download.headers["Content-Disposition"]
            == "attachment; filename*=UTF-8''example%20report.txt"
        )

        history = session.get(
            f"{base_url}/api/v1/chat/rooms/{room_id}/messages",
            headers=authorization(first_token),
        )
        assert history.status_code == 200, history.text
        assert {message["file"]["sha256"] for message in history.json()["data"]["messages"]} == {content_hash}

        for token, user in ((first_token, first_user), (second_token, second_user)):
            leave = session.delete(
                f"{base_url}/api/v1/chat/rooms/{room_id}/members/{user['username']}",
                headers=authorization(token),
            )
            assert leave.status_code == 200, leave.text
        assert file_path.exists()
        assert stored_reference_count(content_hash) == 1
        for token, user in ((first_token, first_user), (second_token, second_user)):
            leave = session.delete(
                f"{base_url}/api/v1/chat/rooms/{second_room_id}/members/{user['username']}",
                headers=authorization(token),
            )
            assert leave.status_code == 200, leave.text
        assert not file_path.exists()
        assert stored_reference_count(content_hash) is None

    def test_managed_file_uses_ciphertext_and_survives_downgrade(self, session, base_url):
        import pytest
        if not os.environ.get("BAIHUA_TEST_VAULT_FAILURE"):
            pytest.skip("Requires local Transit fixture.")
        token, _ = _register_and_login(session, base_url, prefix="managedfile")
        created = session.post(f"{base_url}/api/v1/chat/rooms", headers=authorization(token),
            json={"name":"Managed attachments", "encryption_mode":"server_managed"})
        assert created.status_code == 201, created.text
        room_id = created.json()["data"]["id"]
        room_url = f"{base_url}/api/v1/chat/rooms/{room_id}"
        content = os.urandom(200000)
        content_hash = hashlib.sha256(content).hexdigest()
        uploaded = session.post(f"{room_url}/files", headers=authorization(token),
            data={"sha256":content_hash}, files={"file":("secret.txt",content,"text/plain")})
        assert uploaded.status_code == 201, uploaded.text
        attachment = uploaded.json()["data"]["file"]
        assert attachment["name"] == "secret.txt"
        assert session.get(f"{base_url}{attachment['download_url']}",headers=authorization(token)).content == content
        partial = session.get(f"{base_url}{attachment['download_url']}",
            headers={**authorization(token),"Range":"bytes=65480-131100"})
        assert partial.status_code == 206, partial.text
        assert partial.headers["Content-Range"] == "bytes 65480-131100/200000"
        assert partial.content == content[65480:131101]
        unsatisfiable = session.get(f"{base_url}{attachment['download_url']}",
            headers={**authorization(token),"Range":"bytes=200000-"})
        assert unsatisfiable.status_code == 416, unsatisfiable.text
        assert unsatisfiable.headers["Content-Range"] == "bytes */200000"

        ordinary_path = Path(os.environ["BAIHUA_TEST_FILES_DIRECTORY"]) / content_hash
        assert not ordinary_path.exists()
        proposed = session.post(f"{room_url}/encryption/downgrade",headers=authorization(token))
        assert proposed.status_code == 202, proposed.text
        transition = proposed.json()["data"]["transition_id"]
        result = session.post(f"{room_url}/encryption/downgrade/{transition}/confirm",headers=authorization(token))
        assert result.status_code == 202, result.text
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            data = session.get(f"{room_url}/encryption/transition",headers=authorization(token)).json()["data"]
            if data["status"] == "completed":
                break
            assert data["status"] != "failed", data
            time.sleep(0.2)
        assert data["status"] == "completed", data
        assert ordinary_path.read_bytes() == content
        assert session.get(f"{base_url}{attachment['download_url']}",headers=authorization(token)).content == content

    def test_single_request_file_upload_can_exceed_regular_body_limit(
        self, session: requests.Session, base_url: str
    ):
        first_token, _ = _register_and_login(session, base_url, prefix="bigfilesfirst")
        second_token, second_user = _register_and_login(session, base_url, prefix="bigfilessecond")
        room_response = session.post(
            f"{base_url}/api/v1/chat/rooms",
            json={"name": "Large files", "usernames": [second_user["username"]]},
            headers=authorization(first_token),
        )
        assert room_response.status_code == 201, room_response.text
        room_id = room_response.json()["data"]["id"]
        accept_room_invitations(session, base_url, room_response.json()["data"]["invitations"])
        data = b"a" * (10 * 1024 * 1024 + 1024)
        content_hash = hashlib.sha256(data).hexdigest()
        upload = session.post(
            f"{base_url}/api/v1/chat/rooms/{room_id}/files",
            data={"sha256": content_hash},
            files={"file": ("large.bin", data, "application/octet-stream")},
            headers=authorization(first_token),
        )
        assert upload.status_code == 201, upload.text
        download = session.get(
            f"{base_url}{upload.json()['data']['file']['download_url']}",
            headers=authorization(second_token),
        )
        assert download.status_code == 200
        assert download.content == data

    def test_auxiliary_fields_are_bounded_and_quota_is_enforced(
        self, session: requests.Session, base_url: str
    ):
        token, user = _register_and_login(session, base_url, prefix="filelimitsfirst")
        _, second_user = _register_and_login(session, base_url, prefix="filelimitssecond")
        room_response = session.post(
            f"{base_url}/api/v1/chat/rooms",
            json={"name": "File limits", "usernames": [second_user["username"]]},
            headers=authorization(token),
        )
        assert room_response.status_code == 201, room_response.text
        room_id = room_response.json()["data"]["id"]
        data = b"bounded upload"
        content_hash = hashlib.sha256(data).hexdigest()

        oversized_hash = session.post(
            f"{base_url}/api/v1/chat/rooms/{room_id}/files",
            data={"sha256": "a" * 65},
            files={"file": ("bounded.txt", data, "text/plain")},
            headers=authorization(token),
        )
        assert oversized_hash.status_code == 400, oversized_hash.text

        oversized_metadata = session.post(
            f"{base_url}/api/v1/chat/rooms/{room_id}/files",
            data={"sha256": content_hash, "encrypted_metadata": "a" * 8193},
            files={"file": ("bounded.txt", data, "text/plain")},
            headers=authorization(token),
        )
        assert oversized_metadata.status_code == 400, oversized_metadata.text
        assert upload_temporary_files() == []

        quota_hash = "f" * 64
        quota_message_id = str(uuid.uuid4())
        try:
            execute_statement(
                "INSERT INTO stored_files (content_hash, byte_size) VALUES (%s, %s)",
                (quota_hash, 50 * 1024 * 1024 * 1024),
            )
            execute_statement(
                "INSERT INTO messages (id, room_id, sender_id, content) VALUES (%s, %s, (SELECT id FROM users WHERE username = %s), NULL)",
                (quota_message_id, room_id, user["username"]),
            )
            execute_statement(
                "INSERT INTO file_attachments (message_id, content_hash, original_name, media_type, byte_size, encrypted, encrypted_metadata) VALUES (%s, %s, %s, %s, %s, FALSE, NULL)",
                (quota_message_id, quota_hash, "quota.bin", "application/octet-stream", 50 * 1024 * 1024 * 1024),
            )
            quota_response = session.post(
                f"{base_url}/api/v1/chat/rooms/{room_id}/files",
                data={"sha256": content_hash},
                files={"file": ("bounded.txt", data, "text/plain")},
                headers=authorization(token),
            )
            assert quota_response.status_code == 413, quota_response.text
            assert "File storage quota exceeded" in quota_response.json()["message"]
            assert upload_temporary_files() == []
        finally:
            execute_statement("DELETE FROM messages WHERE id = %s", (quota_message_id,))
            execute_statement("DELETE FROM stored_files WHERE content_hash = %s", (quota_hash,))

    def test_file_upload_is_exempt_from_regular_request_timeout(
        self, session: requests.Session, base_url: str
    ):
        token, _ = _register_and_login(session, base_url, prefix="slowfilefirst")
        _, second_user = _register_and_login(session, base_url, prefix="slowfilesecond")
        room_response = session.post(
            f"{base_url}/api/v1/chat/rooms",
            json={"name": "Slow file", "usernames": [second_user["username"]]},
            headers=authorization(token),
        )
        assert room_response.status_code == 201, room_response.text
        room_id = room_response.json()["data"]["id"]
        data = b"slow upload body"
        content_hash = hashlib.sha256(data).hexdigest()
        boundary = f"baihua-{uuid.uuid4().hex}"
        prefix = (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"sha256\"\r\n\r\n"
            f"{content_hash}\r\n--{boundary}\r\n"
            "Content-Disposition: form-data; name=\"file\"; filename=\"slow.txt\"\r\n"
            "Content-Type: text/plain\r\n\r\n"
        ).encode()
        suffix = f"\r\n--{boundary}--\r\n".encode()

        def delayed_body():
            yield prefix
            yield data[:5]
            time.sleep(2.5)
            yield data[5:]
            yield suffix

        upload = session.post(
            f"{base_url}/api/v1/chat/rooms/{room_id}/files",
            data=delayed_body(),
            headers={
                **authorization(token),
                "Content-Type": f"multipart/form-data; boundary={boundary}",
            },
        )
        assert upload.status_code == 201, upload.text

    def test_stalled_file_upload_times_out_and_removes_temporary_file(
        self, session: requests.Session, base_url: str
    ):
        token, _ = _register_and_login(session, base_url, prefix="stalledfilefirst")
        _, second_user = _register_and_login(session, base_url, prefix="stalledfilesecond")
        room_response = session.post(
            f"{base_url}/api/v1/chat/rooms",
            json={"name": "Stalled file", "usernames": [second_user["username"]]},
            headers=authorization(token),
        )
        assert room_response.status_code == 201, room_response.text
        room_id = room_response.json()["data"]["id"]
        boundary = f"baihua-{uuid.uuid4().hex}"
        partial_body = (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"stalled.txt\"\r\n"
            "Content-Type: text/plain\r\n\r\npartial file"
        ).encode()
        remaining_body = f"\r\n--{boundary}--\r\n".encode()
        connection = http.client.HTTPConnection("127.0.0.1", int(base_url.rsplit(":", 1)[1]), timeout=10)
        try:
            connection.putrequest("POST", f"/api/v1/chat/rooms/{room_id}/files")
            connection.putheader("Authorization", f"Bearer {token}")
            connection.putheader("Content-Type", f"multipart/form-data; boundary={boundary}")
            connection.putheader("Content-Length", str(len(partial_body) + len(remaining_body)))
            connection.endheaders()
            connection.send(partial_body)
            response = connection.getresponse()
            assert response.status == 408
            assert json.loads(response.read())["code"] == "REQUEST_TIMEOUT_ERROR"
        finally:
            connection.close()
        assert upload_temporary_files() == []

    def test_concurrent_upload_limit_is_enforced(
        self, session: requests.Session, base_url: str
    ):
        token, _ = _register_and_login(session, base_url, prefix="concurrentfilefirst")
        _, second_user = _register_and_login(session, base_url, prefix="concurrentfilesecond")
        room_response = session.post(
            f"{base_url}/api/v1/chat/rooms",
            json={"name": "Concurrent file", "usernames": [second_user["username"]]},
            headers=authorization(token),
        )
        assert room_response.status_code == 201, room_response.text
        room_id = room_response.json()["data"]["id"]
        first_data = b"first concurrent upload"
        first_hash = hashlib.sha256(first_data).hexdigest()
        boundary = f"baihua-{uuid.uuid4().hex}"
        prefix = (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"sha256\"\r\n\r\n"
            f"{first_hash}\r\n--{boundary}\r\n"
            "Content-Disposition: form-data; name=\"file\"; filename=\"first.txt\"\r\n"
            "Content-Type: text/plain\r\n\r\n"
        ).encode()
        suffix = f"\r\n--{boundary}--\r\n".encode()
        first_body_started = threading.Event()
        release_first_body = threading.Event()

        def delayed_body():
            yield prefix
            yield first_data[:5]
            first_body_started.set()
            release_first_body.wait(timeout=10)
            yield first_data[5:]
            yield suffix

        def send_first_upload():
            return requests.post(
                f"{base_url}/api/v1/chat/rooms/{room_id}/files",
                data=delayed_body(),
                headers={
                    **authorization(token),
                    "Content-Type": f"multipart/form-data; boundary={boundary}",
                },
                timeout=15,
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            first_upload = executor.submit(send_first_upload)
            assert first_body_started.wait(timeout=5)
            time.sleep(0.2)
            second_data = b"second concurrent upload"
            second_upload = session.post(
                f"{base_url}/api/v1/chat/rooms/{room_id}/files",
                data={"sha256": hashlib.sha256(second_data).hexdigest()},
                files={"file": ("second.txt", second_data, "text/plain")},
                headers=authorization(token),
            )
            assert second_upload.status_code == 429, second_upload.text
            release_first_body.set()
            first_response = first_upload.result(timeout=10)
        assert first_response.status_code == 201, first_response.text
