import hashlib
import json
from contextlib import closing

from conftest import accept_room_invitations
from test_chat import _recv_until, _register_and_login, _ws_connect
from test_encrypted_chat import _active_encrypted_session
from test_files import authorization, execute_statement


def send_message(connection, room_id, quote=None, *, content="Reply", expected="message_sent"):
    data = {"room_id": room_id, "content": content}
    if quote is not None:
        data["quote"] = quote
    connection.send(json.dumps({"type": "send_message", "data": data}))
    return _recv_until(connection, expected)["data"]


def get_messages(session, room_url, token, **parameters):
    response = session.get(
        f"{room_url}/messages", params=parameters, headers=authorization(token)
    )
    assert response.status_code == 200, response.text
    return response.json()["data"]["messages"]


class TestMessageQuotes:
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
                assert _recv_until(reader_connection, "new_message")["data"] == reply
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

    def test_encrypted_text_quote(self, session, base_url):
        with _active_encrypted_session(session, base_url, "quoteencrypted") as (
            room_id, token, _, author_connection, reader_connection
        ):
            data = {"room_id": room_id, "ciphertext": "gANpcHl0aG9uIG9iamVjdC4AAAAAAAAA"}
            author_connection.send(json.dumps({"type": "encrypt_message", "data": data}))
            original = _recv_until(author_connection, "encrypted_message_sent")["data"]
            _recv_until(reader_connection, "new_encrypted_message")
            quote = {"message_id": original["id"], "range": {"start": 0, "end": 2}}
            author_connection.send(json.dumps({
                "type": "encrypt_message",
                "data": {**data, "quote": quote},
            }))
            reply = _recv_until(author_connection, "encrypted_message_sent")["data"]
            assert reply["quote"] == quote
            assert _recv_until(reader_connection, "new_encrypted_message")["data"]["quote"] == quote
            room_url = f"{base_url}/api/v1/chat/rooms/{room_id}"
            stored_reply, = get_messages(session, room_url, token, message_id=reply["id"])
            assert stored_reply["quote"] == {**quote, "available": True}
            assert stored_reply["ciphertext"] == data["ciphertext"]
