"""Exercise offline maintenance against disposable data only."""

import hashlib
import os
from contextlib import closing

from chat_client import (
    _recv_until, _register_and_login, _ws_connect,
    authorization, get_messages, send_message,
)
from conftest import BoundedSession, MailCapture, VerifyingSession


OBJECTS = (
    ("rooms", "id", "managed_name"),
    ("rooms", "id", "managed_reaction_key"),
    ("messages", "id", "managed_payload"),
    ("message_revisions", "message_id, revision", "managed_payload"),
    ("room_requests", "id", "managed_message"),
    ("room_invitations", "id", "managed_message"),
    ("message_reactions", "message_id, user_id, emoji", "managed_emoji"),
    ("file_attachments", "message_id", "managed_metadata"),
    ("saved_stickers", "id", "managed_metadata"),
    ("sticker_library_keys", "user_id", "wrapped_key"),
)


def snapshot(connection, version):
    objects = {}
    with connection.cursor() as cursor:
        for table, identity, field in OBJECTS:
            direct = field in {"managed_reaction_key", "wrapped_key"}
            value = field if direct else f"convert_from({field}, 'UTF8')::jsonb"
            cursor.execute(f"SELECT {identity}, {value} FROM {table} WHERE {field} IS NOT NULL")
            rows = cursor.fetchall()
            if not rows:
                raise RuntimeError(f"Missing managed sample for {table}.{field}")
            for *identifier, envelope in rows:
                wrapped = envelope if direct else envelope["wrapped_data_key"]
                if wrapped.get("version") != version or not wrapped.get("ciphertext", "").startswith(f"vault:v{version}:"):
                    raise RuntimeError(f"Invalid managed version for {table}.{field}")
                objects[(table, field, *identifier)] = envelope
    return objects


def prepare_samples(base_url, directory):
    with VerifyingSession(base_url, MailCapture(directory)) as client:
        token, _ = _register_and_login(client, base_url, prefix="maintenance")
        recipient_token, recipient = _register_and_login(client, base_url, prefix="recipient")
        headers = authorization(token)
        rooms = f"{base_url}/api/v1/chat/rooms"
        room = client.post(rooms, headers=headers, json={
            "name": "Maintenance", "encryption_mode": "server_managed",
        })
        assert room.status_code == 201
        identifier = room.json()["data"]["id"]
        endpoint = f"{rooms}/{identifier}"
        invitation = client.post(f"{endpoint}/invitations", headers=headers, json={
            "usernames": [recipient["username"]], "message": "Invitation",
        })
        assert invitation.status_code == 201
        request = client.post(f"{rooms}/requests", headers=headers, json={
            "receiver_username": recipient["username"], "message": "Request",
            "encryption_mode": "server_managed",
        })
        assert request.status_code == 201
        with closing(_ws_connect(base_url.replace("http", "ws"), token)) as connection:
            _recv_until(connection, "connected")
            message = send_message(connection, identifier, content="Before maintenance")
        edited = client.patch(
            f"{endpoint}/messages/{message['id']}",
            headers=headers,
            json={"content": "Before maintenance edited"},
        )
        assert edited.status_code == 200, edited.text
        reactions = f"{endpoint}/messages/{message['id']}/reactions"
        assert client.put(reactions, headers=headers, json={"emoji": "😀"}).status_code == 200
        sticker = client.post(f"{endpoint}/stickers", headers=headers, json={
            "kind": "sticker", "emoji": "❤", "target_message_id": message["id"],
            "position": {"x": 0.2, "y": 0.4, "scale": 1, "rotation": 0},
        })
        assert sticker.status_code == 201
        save = f"{endpoint}/messages/{sticker.json()['data']['id']}/save-sticker"
        saved = client.post(save, headers=headers)
        assert saved.status_code == 200
        content = os.urandom(1024)
        upload = client.post(f"{endpoint}/files", headers=headers,
                             files={"file": ("sample.txt", content, "text/plain")},
                             data={"sha256": hashlib.sha256(content).hexdigest()})
        assert upload.status_code == 201

    def verify_after_restart(server_url=base_url):
        rooms = f"{server_url}/api/v1/chat/rooms"
        endpoint = f"{rooms}/{identifier}"
        download = server_url + upload.json()["data"]["file"]["download_url"]
        with BoundedSession() as reader:
            stored, = get_messages(reader, endpoint, token, message_id=message["id"])
            assert stored["content"] == "Before maintenance edited"
            history = reader.get(
                f"{endpoint}/messages/{message['id']}/edits", headers=headers
            )
            assert history.status_code == 200, history.text
            assert [
                entry["content"] for entry in history.json()["data"]["revisions"]
            ] == ["Before maintenance edited", "Before maintenance"]
            assert stored["reactions"] == [{"emoji": "😀", "count": 1, "reacted_by_me": True}]
            assert reader.get(download, headers=headers).content == content
            assert reader.get(download).status_code == 401
            recipient_headers = authorization(recipient_token)
            assert reader.get(download, headers=recipient_headers).status_code == 403
            invitations = reader.get(f"{rooms}/invitations", headers=recipient_headers)
            received, = invitations.json()["data"]["invitations"]
            assert received["room_id"] == identifier
            assert received["room_name"] == "Maintenance"
            assert received["message"] == "Invitation"
            pending = reader.get(f"{rooms}/requests/pending", headers=recipient_headers)
            received_request, = pending.json()["data"]["requests"]
            assert received_request["message"] == "Request"
            assert received_request["encryption_mode"] == "server_managed"
            library = reader.get(f"{server_url}/api/v1/chat/stickers", headers=headers).json()["data"]
            assert any(item["id"] == saved.json()["data"]["id"] and item["emoji"] == "❤️"
                       for item in library["stickers"])

    return verify_after_restart
