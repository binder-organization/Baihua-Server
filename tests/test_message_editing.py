import hashlib
import os
import time
from contextlib import closing

import pytest

from chat_client import (
    _recv_until,
    _register_and_login,
    _ws_connect,
    authorization,
    get_messages,
    send_message,
)
from conftest import accept_room_invitations
from database_support import database_connection, stored_reference_count


class TestMessageEditingChatTest:
    @staticmethod
    def _auth(token):
        return authorization(token)

    @staticmethod
    def _edits(session, room_url, message_id, token, **parameters):
        response = session.get(
            f"{room_url}/messages/{message_id}/edits",
            params=parameters,
            headers=authorization(token),
        )
        return response

    def test_edit_history_admin_delete_and_deleted_by_visibility(self, session, base_url):
        token_a, user_a = _register_and_login(session, base_url, prefix="editowner")
        token_b, user_b = _register_and_login(session, base_url, prefix="editadmin")
        token_c, user_c = _register_and_login(session, base_url, prefix="editmember")
        token_outsider, _ = _register_and_login(session, base_url, prefix="editout")
        rooms = f"{base_url}/api/v1/chat/rooms"
        created = session.post(
            rooms,
            json={
                "name": "Editable messages",
                "usernames": [user_b["username"], user_c["username"]],
            },
            headers=self._auth(token_a),
        )
        assert created.status_code == 201, created.text
        created_data = created.json()["data"]
        room_id = created_data["id"]
        room_url = f"{rooms}/{room_id}"
        accept_room_invitations(session, base_url, created_data["invitations"])
        details = session.get(room_url, headers=self._auth(token_a)).json()["data"]
        roles = {member["username"]: member["role"] for member in details["members"]}
        admin_username = next(
            username
            for username, role in roles.items()
            if role == "admin" and username != user_a["username"]
        )
        member_username = next(
            username
            for username, role in roles.items()
            if role == "member"
        )
        admin_token = token_b if admin_username == user_b["username"] else token_c
        member_token = token_c if admin_username == user_b["username"] else token_b
        assert member_username in {user_b["username"], user_c["username"]}

        websocket_base = base_url.replace("http", "ws")
        with closing(_ws_connect(websocket_base, token_a)) as author_connection, closing(
            _ws_connect(websocket_base, admin_token)
        ) as admin_connection:
            _recv_until(author_connection, "connected")
            _recv_until(admin_connection, "connected")
            original = send_message(author_connection, room_id, content="Version one")
            message_id = original["id"]
            assert original["revision"] == 0
            assert original["edited_at"] is None
            assert original["deleted_at"] is None
            assert original["deleted_by_username"] is None
            assert original["change_sequence"] == original["room_sequence"]

            edited = session.patch(
                f"{room_url}/messages/{message_id}",
                json={"content": "Version two", "expected_revision": 0},
                headers=self._auth(token_a),
            )
            assert edited.status_code == 200, edited.text
            edited_data = edited.json()["data"]
            assert edited_data["content"] == "Version two"
            assert edited_data["revision"] == 1
            assert edited_data["edited_at"] is not None
            assert edited_data["room_sequence"] == original["room_sequence"]
            assert edited_data["created_at"] == original["created_at"]
            assert edited_data["change_sequence"] > original["change_sequence"]
            event = _recv_until(admin_connection, "message_edited")
            assert event["data"]["id"] == message_id
            assert event["data"]["content"] == "Version two"
            assert "reactions" not in event["data"]

            replay = session.get(
                f"{room_url}/messages",
                params={"after_sequence": original["change_sequence"]},
                headers=self._auth(token_a),
            )
            assert replay.status_code == 200, replay.text
            replayed = [
                message
                for message in replay.json()["data"]["messages"]
                if message["id"] == message_id
            ]
            assert len(replayed) == 1
            assert replayed[0]["content"] == "Version two"
            assert replayed[0]["change_sequence"] == edited_data["change_sequence"]

            stale = session.patch(
                f"{room_url}/messages/{message_id}",
                json={"content": "Stale", "expected_revision": 0},
                headers=self._auth(token_a),
            )
            assert stale.status_code == 409, stale.text
            assert stale.json()["code"] == "CONFLICT_ERROR"

            admin_edit = session.patch(
                f"{room_url}/messages/{message_id}",
                json={"content": "Not allowed"},
                headers=self._auth(admin_token),
            )
            assert admin_edit.status_code == 403, admin_edit.text

            history = self._edits(session, room_url, message_id, member_token)
            assert history.status_code == 200, history.text
            revisions = history.json()["data"]["revisions"]
            assert [(entry["revision"], entry["content"]) for entry in revisions] == [
                (1, "Version two"),
                (0, "Version one"),
            ]
            assert revisions[0]["editor_username"] == user_a["username"]
            assert revisions[1]["editor_username"] == user_a["username"]
            assert revisions[0]["created_at"] != revisions[1]["created_at"]

            second_edit = session.patch(
                f"{room_url}/messages/{message_id}",
                json={"content": "Version three", "expected_revision": 1},
                headers=self._auth(token_a),
            )
            assert second_edit.status_code == 200, second_edit.text
            assert second_edit.json()["data"]["revision"] == 2
            revisions = self._edits(session, room_url, message_id, member_token).json()["data"][
                "revisions"
            ]
            assert [entry["revision"] for entry in revisions] == [2, 1, 0]
            assert revisions[0]["content"] == "Version three"

            deleted = session.delete(
                f"{room_url}/messages/{message_id}",
                headers=self._auth(admin_token),
            )
            assert deleted.status_code == 200, deleted.text
            deleted_data = deleted.json()["data"]
            assert deleted_data["deleted_by_username"] == admin_username
            assert deleted_data["deleted_at"] is not None
            assert deleted_data["content"] is None
            assert deleted_data["reactions"] == []
            assert deleted_data["change_sequence"] > second_edit.json()["data"]["change_sequence"]
            deleted_event = _recv_until(admin_connection, "message_deleted")
            assert deleted_event["data"]["id"] == message_id
            assert deleted_event["data"]["deleted_by_username"] == admin_username

            visible, = get_messages(session, room_url, member_token, message_id=message_id)
            assert visible["deleted_at"] == deleted_data["deleted_at"]
            assert visible["deleted_by_username"] == admin_username
            assert visible["content"] is None
            assert self._edits(session, room_url, message_id, member_token).status_code == 404
            edit_after_delete = session.patch(
                f"{room_url}/messages/{message_id}",
                json={"content": "Too late"},
                headers=self._auth(token_a),
            )
            assert edit_after_delete.status_code == 409, edit_after_delete.text
            member_delete = session.delete(
                f"{room_url}/messages/{message_id}",
                headers=self._auth(member_token),
            )
            assert member_delete.status_code == 403, member_delete.text
            repeated_delete = session.delete(
                f"{room_url}/messages/{message_id}",
                headers=self._auth(admin_token),
            )
            assert repeated_delete.status_code == 200, repeated_delete.text
            assert repeated_delete.json()["data"]["deleted_by_username"] == admin_username
            outsider = session.get(f"{room_url}/messages", headers=self._auth(token_outsider))
            assert outsider.status_code == 403

    def test_file_sticker_reactions_and_system_messages_can_be_deleted(self, session, base_url):
        token, user = _register_and_login(session, base_url, prefix="editkinds")
        rooms = f"{base_url}/api/v1/chat/rooms"
        created = session.post(
            rooms, json={"name": "Delete kinds"}, headers=self._auth(token)
        )
        assert created.status_code == 201, created.text
        room_id = created.json()["data"]["id"]
        room_url = f"{rooms}/{room_id}"
        renamed = session.patch(
            room_url, json={"name": "Delete kinds renamed"}, headers=self._auth(token)
        )
        assert renamed.status_code == 200, renamed.text
        system_message = next(
            message
            for message in get_messages(session, room_url, token)
            if message["system_event"] is not None
        )

        with closing(
            _ws_connect(base_url.replace("http", "ws"), token)
        ) as connection:
            _recv_until(connection, "connected")
            text_message = send_message(connection, room_id, content="Delete me")
        text_id = text_message["id"]
        reaction = session.put(
            f"{room_url}/messages/{text_id}/reactions",
            json={"emoji": "😀"},
            headers=self._auth(token),
        )
        assert reaction.status_code == 200, reaction.text

        content = b"editable attachment"
        upload = session.post(
            f"{room_url}/files",
            data={"sha256": hashlib.sha256(content).hexdigest()},
            files={"file": ("note.txt", content, "text/plain")},
            headers=self._auth(token),
        )
        assert upload.status_code == 201, upload.text
        file_message = upload.json()["data"]
        file_id = file_message["id"]
        file_hash = file_message["file"]["sha256"]

        sticker = session.post(
            f"{room_url}/stickers",
            json={
                "kind": "sticker",
                "emoji": "❤️",
                "target_message_id": text_id,
                "position": {"x": 0.5, "y": 0.5, "scale": 1, "rotation": 0},
            },
            headers=self._auth(token),
        )
        assert sticker.status_code == 201, sticker.text
        sticker_id = sticker.json()["data"]["id"]

        deleted_text = session.delete(
            f"{room_url}/messages/{text_id}", headers=self._auth(token)
        )
        assert deleted_text.status_code == 200, deleted_text.text
        text_tombstone = deleted_text.json()["data"]
        assert text_tombstone["deleted_by_username"] == user["username"]
        assert text_tombstone["content"] is None
        assert text_tombstone["reactions"] == []
        assert session.put(
            f"{room_url}/messages/{text_id}/reactions",
            json={"emoji": "😀"},
            headers=self._auth(token),
        ).status_code == 404

        sticker_view, = get_messages(session, room_url, token, message_id=sticker_id)
        assert sticker_view["deleted_at"] is None
        assert sticker_view["sticker"]["kind"] == "sticker"
        assert sticker_view["sticker"]["target_message_id"] == text_id
        blocked_sticker = session.post(
            f"{room_url}/stickers",
            json={
                "kind": "sticker",
                "emoji": "😀",
                "target_message_id": text_id,
                "position": {"x": 0.5, "y": 0.5, "scale": 1, "rotation": 0},
            },
            headers=self._auth(token),
        )
        assert blocked_sticker.status_code == 404, blocked_sticker.text

        deleted_file = session.delete(
            f"{room_url}/messages/{file_id}", headers=self._auth(token)
        )
        assert deleted_file.status_code == 200, deleted_file.text
        assert deleted_file.json()["data"]["file"] is None
        assert session.get(
            f"{base_url}{file_message['file']['download_url']}",
            headers=self._auth(token),
        ).status_code == 404
        assert stored_reference_count(file_hash) in (None, 0)

        deleted_sticker = session.delete(
            f"{room_url}/messages/{sticker_id}", headers=self._auth(token)
        )
        assert deleted_sticker.status_code == 200, deleted_sticker.text
        assert deleted_sticker.json()["data"]["sticker"] is None

        deleted_system = session.delete(
            f"{room_url}/messages/{system_message['id']}", headers=self._auth(token)
        )
        assert deleted_system.status_code == 200, deleted_system.text
        assert deleted_system.json()["data"]["system_event"] is None
        assert deleted_system.json()["data"]["deleted_by_username"] == user["username"]

    def test_edit_invalidates_previously_quoted_range(self, session, base_url):
        token_a, user_a = _register_and_login(session, base_url, prefix="editquotea")
        token_b, user_b = _register_and_login(session, base_url, prefix="editquoteb")
        rooms = f"{base_url}/api/v1/chat/rooms"
        created = session.post(
            rooms,
            json={"name": "Quoted edits", "usernames": [user_b["username"]]},
            headers=self._auth(token_a),
        )
        assert created.status_code == 201, created.text
        room_id = created.json()["data"]["id"]
        room_url = f"{rooms}/{room_id}"
        accept_room_invitations(
            session, base_url, created.json()["data"]["invitations"]
        )
        websocket_base = base_url.replace("http", "ws")
        with closing(_ws_connect(websocket_base, token_a)) as author_connection, closing(
            _ws_connect(websocket_base, token_b)
        ) as reader_connection:
            _recv_until(author_connection, "connected")
            _recv_until(reader_connection, "connected")
            source = send_message(author_connection, room_id, content="A🙂汉字")
            quote = {"message_id": source["id"], "range": {"start": 1, "end": 3}}
            reply = send_message(reader_connection, room_id, quote)
            message, = get_messages(session, room_url, token_a, message_id=reply["id"])
            assert message["quote"] == {**quote, "available": True}

            edited = session.patch(
                f"{room_url}/messages/{source['id']}",
                json={"content": "x", "expected_revision": 0},
                headers=self._auth(token_a),
            )
            assert edited.status_code == 200, edited.text
            message, = get_messages(session, room_url, token_b, message_id=reply["id"])
            assert message["quote"] == {"message_id": source["id"], "available": True}

            deleted = session.delete(
                f"{room_url}/messages/{source['id']}", headers=self._auth(token_a)
            )
            assert deleted.status_code == 200, deleted.text
            message, = get_messages(session, room_url, token_b, message_id=reply["id"])
            assert message["quote"] == {"message_id": source["id"], "available": False}

    def test_managed_edit_history_survives_upgrade_and_downgrade(self, session, base_url):
        if not os.environ.get("BAIHUA_TEST_VAULT_FAILURE"):
            pytest.skip("Requires local Transit fixture.")
        token, _ = _register_and_login(session, base_url, prefix="editmanaged")
        rooms = f"{base_url}/api/v1/chat/rooms"
        created = session.post(
            rooms, json={"name": "Managed edits"}, headers=self._auth(token)
        )
        assert created.status_code == 201, created.text
        room_id = created.json()["data"]["id"]
        room_url = f"{rooms}/{room_id}"
        endpoint = f"{room_url}/encryption"
        with closing(
            _ws_connect(base_url.replace("http", "ws"), token)
        ) as connection:
            _recv_until(connection, "connected")
            original = send_message(connection, room_id, content="Before upgrade")
        message_id = original["id"]
        first_edit = session.patch(
            f"{room_url}/messages/{message_id}",
            json={"content": "Edited ordinary", "expected_revision": 0},
            headers=self._auth(token),
        )
        assert first_edit.status_code == 200, first_edit.text

        started = session.post(f"{endpoint}/upgrade", headers=self._auth(token))
        assert started.status_code == 202, started.text

        def wait_for_mode(mode):
            deadline = time.monotonic() + 15
            data = None
            while time.monotonic() < deadline:
                data = session.get(
                    f"{endpoint}/transition", headers=self._auth(token)
                ).json()["data"]
                if data["status"] == "completed" and data["encryption_mode"] == mode:
                    return
                assert data["status"] != "failed", data
                time.sleep(0.15)
            pytest.fail(f"Encryption mode did not reach {mode}: {data}")

        wait_for_mode("server_managed")
        stored, = get_messages(session, room_url, token, message_id=message_id)
        assert stored["content"] == "Edited ordinary"
        revisions = self._edits(session, room_url, message_id, token).json()["data"][
            "revisions"
        ]
        assert [entry["content"] for entry in revisions] == [
            "Edited ordinary",
            "Before upgrade",
        ]

        second_edit = session.patch(
            f"{room_url}/messages/{message_id}",
            json={"content": "Edited managed", "expected_revision": 1},
            headers=self._auth(token),
        )
        assert second_edit.status_code == 200, second_edit.text
        revisions = self._edits(session, room_url, message_id, token).json()["data"][
            "revisions"
        ]
        assert [entry["content"] for entry in revisions] == [
            "Edited managed",
            "Edited ordinary",
            "Before upgrade",
        ]
        with database_connection() as connection, connection.cursor() as cursor:
            cursor.execute(
                "SELECT content IS NULL, managed_payload IS NOT NULL "
                "FROM message_revisions WHERE message_id = %s",
                (message_id,),
            )
            assert cursor.fetchall() == [(True, True), (True, True)]

        downgrade = session.post(f"{endpoint}/downgrade", headers=self._auth(token))
        assert downgrade.status_code == 202, downgrade.text
        transition_id = downgrade.json()["data"]["transition_id"]
        confirmation = session.post(
            f"{endpoint}/downgrade/{transition_id}/confirm",
            headers=self._auth(token),
        )
        assert confirmation.status_code == 202, confirmation.text
        wait_for_mode("ordinary")
        revisions = self._edits(session, room_url, message_id, token).json()["data"][
            "revisions"
        ]
        assert [entry["content"] for entry in revisions] == [
            "Edited managed",
            "Edited ordinary",
            "Before upgrade",
        ]
        third_edit = session.patch(
            f"{room_url}/messages/{message_id}",
            json={"content": "Edited again", "expected_revision": 2},
            headers=self._auth(token),
        )
        assert third_edit.status_code == 200, third_edit.text
        revisions = self._edits(session, room_url, message_id, token).json()["data"][
            "revisions"
        ]
        assert [entry["content"] for entry in revisions] == [
            "Edited again",
            "Edited managed",
            "Edited ordinary",
            "Before upgrade",
        ]
        deleted = session.delete(
            f"{room_url}/messages/{message_id}", headers=self._auth(token)
        )
        assert deleted.status_code == 200, deleted.text
        assert self._edits(session, room_url, message_id, token).status_code == 404
        with database_connection() as connection, connection.cursor() as cursor:
            cursor.execute(
                "SELECT count(*) FROM message_revisions WHERE message_id = %s",
                (message_id,),
            )
            assert cursor.fetchone()[0] == 0
