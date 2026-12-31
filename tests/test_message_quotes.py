import hashlib
import json
from contextlib import closing

from conftest import accept_room_invitations
from chat_client import _recv, _recv_until, _register_and_login, _ws_connect
from chat_client import authorization
from database_support import execute_statement
from chat_client import get_messages, send_message


class TestMessageQuotes:
    def test_live_history_visibility(self, session, base_url):
        self._check_live_history(session, base_url, "ordinary")

    def _check_live_history(self, session, base_url, mode):
        author, _ = _register_and_login(session, base_url, prefix="historyauthor")
        reader, user = _register_and_login(session, base_url, prefix="historyreader")
        headers = authorization(author)
        rooms = f"{base_url}/api/v1/chat/rooms"
        created = session.post(rooms, headers=headers, json={
            "name": "Live history", "history_visibility": "since_join", "encryption_mode": mode
        })
        assert created.status_code == 201, created.text
        room_id = created.json()["data"]["id"]
        room = f"{rooms}/{room_id}"
        websocket_base = base_url.replace("http", "ws")

        def join():
            invited = session.post(f"{room}/invitations", headers=headers,
                                   json={"usernames": [user["username"]]})
            assert invited.status_code == 201, invited.text
            invitation, = invited.json()["data"]["invitations"]
            accepted = session.post(f"{rooms}/invitations/{invitation['id']}/accept",
                                    headers=authorization(reader))
            assert accepted.status_code == 200, accepted.text

        def edit(message, content):
            response = session.patch(f"{room}/messages/{message['id']}", headers=headers,
                                     json={"content": content})
            assert response.status_code == 200, response.text

        def next_event(connection, expected):
            while True:
                event = _recv(connection)
                if event["type"] not in ("user_online", "user_offline", "room_membership_changed"):
                    assert event["type"] == expected, event
                    return event["data"]

        def change_visibility(receiver, visibility):
            changed = session.patch(room, headers=headers, json={"history_visibility": visibility})
            assert changed.status_code == 200, changed.text
            notice = next_event(receiver, "new_message")
            assert notice["system_event"]["type"] == "room_settings_changed"
            stored, = get_messages(session, room, reader, message_id=notice["id"])
            assert notice["created_at"] == stored["created_at"]

        with closing(_ws_connect(websocket_base, author)) as sender:
            _recv_until(sender, "connected")
            original = send_message(sender, room_id, content="Before joining")
            join()
            with closing(_ws_connect(websocket_base, reader)) as receiver:
                _recv_until(receiver, "connected")
                edit(original, "Private edit")
                reaction = session.put(f"{room}/messages/{original['id']}/reactions",
                                       headers=headers, json={"emoji": "😀"})
                assert reaction.status_code == 200, reaction.text
                sticker = session.post(f"{room}/stickers", headers=headers, json={
                    "kind": "sticker", "emoji": "❤️", "target_message_id": original["id"],
                    "position": {"x": 0.5, "y": 0.5, "scale": 1, "rotation": 0},
                })
                assert sticker.status_code == 201, sticker.text
                quote = {"message_id": original["id"], "range": {"start": 0, "end": 2}}
                hidden = {"message_id": original["id"], "available": False}
                reply = send_message(sender, room_id, quote)
                assert next_event(receiver, "new_message") == {**reply, "quote": hidden}
                content = b"file reply"
                uploaded = session.post(
                    f"{room}/files", headers=headers, files={"file": ("reply.txt", content)},
                    data={"sha256": hashlib.sha256(content).hexdigest(), "quote": json.dumps(quote)},
                )
                assert uploaded.status_code == 201, uploaded.text
                attachment = next_event(receiver, "new_file")
                assert attachment["quote"] == hidden
                stored, = get_messages(session, room, reader, message_id=attachment["id"])
                assert stored["created_at"] == attachment["created_at"] == uploaded.json()["data"]["created_at"]
                reaction = session.put(f"{room}/messages/{reply['id']}/reactions",
                                       headers=headers, json={"emoji": "😀"})
                assert reaction.status_code == 200, reaction.text
                assert next_event(receiver, "message_reactions_changed") == {"room_id": room_id}
                edit(reply, "Visible edit")
                assert next_event(receiver, "message_edited")["quote"] == hidden
                change_visibility(receiver, "all")
                placed, = get_messages(session, room, reader, message_id=sticker.json()["data"]["id"])
                assert placed["created_at"] == sticker.json()["data"]["created_at"]
                edit(original, "Shared edit")
                assert next_event(receiver, "message_edited")["content"] == "Shared edit"
                change_visibility(receiver, "since_join")
                deleted = session.delete(f"{room}/messages/{original['id']}", headers=headers)
                assert deleted.status_code == 200, deleted.text
                marker = send_message(sender, room_id, content="After deletion")
                assert next_event(receiver, "new_message") == marker
            removed = session.delete(f"{room}/members/{user['username']}", headers=authorization(reader))
            assert removed.status_code == 200, removed.text
            join()
            with closing(_ws_connect(websocket_base, reader)) as receiver:
                _recv_until(receiver, "connected")
                edit(marker, "Before rejoining")
                latest = send_message(sender, room_id, content="After rejoining")
                assert next_event(receiver, "new_message") == latest
                history = get_messages(session, room, reader, after_sequence=original["room_sequence"])
                assert [message["id"] for message in history] == [latest["id"]]

    def test_quote_targets_follow_room_history_and_survive_source_deletion(self, session, base_url):
        author_token, _ = _register_and_login(session, base_url, prefix="quoteauthor")
        reader_token, reader = _register_and_login(session, base_url, prefix="quotereader")
        rooms_url = f"{base_url}/api/v1/chat/rooms"
        author_headers = authorization(author_token)
        room = session.post(
            rooms_url,
            json={"name": "Quotes", "history_visibility": "since_join"},
            headers=author_headers,
        )
        assert room.status_code == 201, room.text
        room_id = room.json()["data"]["id"]
        room_url = f"{rooms_url}/{room_id}"

        with closing(_ws_connect(base_url.replace("http", "ws"), author_token)) as author_connection:
            _recv_until(author_connection, "connected")
            source = send_message(author_connection, room_id, content="A🙂汉字")
            invitations = session.post(
                f"{room_url}/invitations",
                json={"usernames": [reader["username"]]},
                headers=author_headers,
            )
            assert invitations.status_code == 201, invitations.text
            accept_room_invitations(session, base_url, invitations.json()["data"]["invitations"])

            with closing(_ws_connect(base_url.replace("http", "ws"), reader_token)) as reader_connection:
                _recv_until(reader_connection, "connected")
                quote = {"message_id": source["id"], "range": {"start": 1, "end": 3}}
                reply = send_message(author_connection, room_id, quote)
                assert reply["quote"] == quote
                assert _recv_until(reader_connection, "new_message")["data"] == {
                    **reply, "quote": {"message_id": source["id"], "available": False}
                }
                author_view, = get_messages(session, room_url, author_token, message_id=reply["id"])
                reader_view, = get_messages(session, room_url, reader_token, message_id=reply["id"])
                assert author_view["quote"] == {**quote, "available": True}
                assert reader_view["quote"] == {"message_id": source["id"], "available": False}
                assert get_messages(session, room_url, reader_token, message_id=source["id"]) == []
                original, = get_messages(session, room_url, author_token, message_id=source["id"])
                assert original["content"][1:3] == "🙂汉"
                error = send_message(reader_connection, room_id, quote, expected="error")
                assert "Quoted message is unavailable" in error["message"]
                invalid = {**quote, "range": {"start": 1, "end": 5}}
                error = send_message(author_connection, room_id, invalid, expected="error")
                assert "Quoted text range is invalid" in error["message"]

                other_room = session.post(
                    rooms_url, json={"name": "Other room"}, headers=author_headers
                )
                assert other_room.status_code == 201, other_room.text
                other_room_id = other_room.json()["data"]["id"]
                error = send_message(
                    author_connection, other_room_id, quote, expected="error"
                )
                assert "Quoted message is unavailable" in error["message"]

                execute_statement("DELETE FROM messages WHERE id = %s", (source["id"],))
                remaining, = get_messages(session, room_url, author_token, message_id=reply["id"])
                assert remaining["content"] == reply["content"]
                assert remaining["quote"] == {"message_id": source["id"], "available": False}
                assert get_messages(session, room_url, author_token, message_id=source["id"]) == []

    def test_file_and_system_message_quotes(self, session, base_url):
        token, _ = _register_and_login(session, base_url, prefix="quotefile")
        room = session.post(
            f"{base_url}/api/v1/chat/rooms",
            json={"name": "File quotes"},
            headers=authorization(token),
        )
        assert room.status_code == 201, room.text
        room_id = room.json()["data"]["id"]
        room_url = f"{base_url}/api/v1/chat/rooms/{room_id}"
        rename = session.patch(
            room_url, json={"name": "File replies"}, headers=authorization(token)
        )
        assert rename.status_code == 200, rename.text
        system_message, = get_messages(session, room_url, token)
        assert system_message["system_event"]
        quote = {"message_id": system_message["id"]}
        content = b"attachment"
        upload = session.post(
            f"{room_url}/files",
            data={"sha256": hashlib.sha256(content).hexdigest(), "quote": json.dumps(quote)},
            files={"file": ("example.txt", content)},
            headers=authorization(token),
        )
        assert upload.status_code == 201, upload.text
        attachment = upload.json()["data"]
        assert attachment["quote"] == quote
        file_quote = {"message_id": attachment["id"]}
        with closing(_ws_connect(base_url.replace("http", "ws"), token)) as connection:
            _recv_until(connection, "connected")
            reply = send_message(connection, room_id, file_quote)
            invalid = {**file_quote, "range": {"start": 0, "end": 1}}
            error = send_message(connection, room_id, invalid, expected="error")
            assert "Quoted text range is invalid" in error["message"]
        stored_reply, = get_messages(session, room_url, token, message_id=reply["id"])
        assert stored_reply["quote"] == {**file_quote, "available": True}

    def test_managed_text_quote(self, session, base_url):
        import os
        import pytest
        if not os.environ.get("BAIHUA_TEST_VAULT_FAILURE"):
            pytest.skip("Requires local Transit fixture.")
        self._check_live_history(session, base_url, "server_managed")
        token, _ = _register_and_login(session, base_url, prefix="quotemanaged")
        created = session.post(f"{base_url}/api/v1/chat/rooms",headers=authorization(token),
            json={"name":"Managed quotes", "encryption_mode":"server_managed"})
        assert created.status_code == 201, created.text
        room_id = created.json()["data"]["id"]
        with closing(_ws_connect(base_url.replace("http", "ws"),token)) as connection:
            _recv_until(connection,"connected")
            original = send_message(connection,room_id,content="A🙂汉字")
            quote = {"message_id":original["id"],"range":{"start":0,"end":2}}
            reply = send_message(connection,room_id,quote)
            stored, = get_messages(session,f"{base_url}/api/v1/chat/rooms/{room_id}",token,message_id=reply["id"])
            assert stored["quote"] == {**quote,"available":True}

            second = send_message(connection, room_id, quote)
            address = f"{base_url}/api/v1/chat/rooms/{room_id}"
            page = get_messages(session, address, token, limit=10)
            replies = [item for item in page if item["id"] in (reply["id"], second["id"])]
            assert len(replies) == 2
            assert all(item["quote"] == {**quote, "available": True} for item in replies)
            edited = session.patch(f"{address}/messages/{original['id']}",
                                   headers=authorization(token), json={"content": "A"})
            assert edited.status_code == 200
            page = get_messages(session, address, token, limit=10)
            replies = [item for item in page if item["id"] in (reply["id"], second["id"])]
            assert all("range" not in item["quote"] for item in replies)
            deleted = session.delete(f"{address}/messages/{original['id']}", headers=authorization(token))
            assert deleted.status_code == 200
            page = get_messages(session, address, token, limit=10)
            replies = [item for item in page if item["id"] in (reply["id"], second["id"])]
            assert all(item["quote"] == {"message_id": original["id"], "available": False} for item in replies)
