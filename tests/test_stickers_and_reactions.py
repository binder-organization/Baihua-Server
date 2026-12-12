import base64
from contextlib import closing

from conftest import accept_room_invitations
from test_chat import _recv_until, _register_and_login, _ws_connect
from test_files import authorization, stored_reference_count
from test_message_quotes import get_messages, send_message


IMAGE = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DQAAAEgQGALFXOsAAAAABJRU5ErkJggg=="
)


class TestStickersAndReactions:
    def test_sticker_reuse_placement_and_reaction_visibility(self, session, base_url):
        chat = f"{base_url}/api/v1/chat"
        author_token, _ = _register_and_login(session, base_url, prefix="stickerfirst")
        reader_token, reader = _register_and_login(session, base_url, prefix="stickersecond")
        author_headers = authorization(author_token)
        reader_headers = authorization(reader_token)
        room = session.post(
            f"{chat}/rooms", json={"name": "Stickers", "history_visibility": "since_join"},
            headers=author_headers,
        )
        assert room.status_code == 201, room.text
        room_id = room.json()["data"]["id"]
        room_url = f"{chat}/rooms/{room_id}"
        with closing(_ws_connect(base_url.replace("http", "ws"), author_token)) as connection:
            _recv_until(connection, "connected")
            hidden = send_message(connection, room_id)["id"]
            invitations = session.post(
                f"{room_url}/invitations", json={"usernames": [reader["username"]]},
                headers=author_headers,
            )
            assert invitations.status_code == 201, invitations.text
            accept_room_invitations(session, base_url, invitations.json()["data"]["invitations"])
            visible = send_message(connection, room_id)["id"]

            invalid = session.post(f"{chat}/stickers", data=b"<svg/>", headers=author_headers)
            assert invalid.status_code == 400, invalid.text
            large = session.post(f"{chat}/stickers", data=b"x" * (2 * 1024 * 1024 + 1), headers=author_headers)
            assert large.status_code == 413, large.text
            upload = session.post(f"{chat}/stickers", data=IMAGE, headers=author_headers)
            assert upload.status_code == 200, upload.text
            asset = upload.json()["data"]
            pack = session.post(f"{chat}/sticker-packs", json={"name": "Favourite images"}, headers=author_headers)
            assert pack.status_code == 201, pack.text
            pack_id = pack.json()["data"]["id"]
            assignment = session.patch(
                f"{chat}/stickers/{asset['id']}", json={"pack_id": pack_id}, headers=author_headers,
            )
            assert assignment.status_code == 200, assignment.text
            library = session.get(f"{chat}/stickers", headers=author_headers).json()["data"]
            assert library["stickers"][0]["pack_id"] == pack_id
            assert session.delete(f"{chat}/sticker-packs/{pack_id}", headers=author_headers).status_code == 200
            library = session.get(f"{chat}/stickers", headers=author_headers).json()["data"]
            assert library["stickers"][0]["pack_id"] is None
            repeated = session.post(f"{chat}/stickers", data=IMAGE, headers=author_headers)
            assert repeated.status_code == 200, repeated.text
            assert repeated.json()["data"]["id"] == asset["id"]
            forbidden = session.get(f"{base_url}{asset['download_url']}", headers=reader_headers)
            assert forbidden.status_code == 404

            emoticon = session.post(
                f"{room_url}/stickers", json={"sticker_id": asset["id"], "kind": "emoticon"},
                headers=author_headers,
            )
            assert emoticon.status_code == 201, emoticon.text
            _recv_until(connection, "room_stickers_changed")
            message_id = emoticon.json()["data"]["id"]
            message, = get_messages(session, room_url, reader_token, message_id=message_id)
            assert message["sticker"]["kind"] == "emoticon"
            assert stored_reference_count(message["file"]["sha256"]) == 2
            saved = session.post(f"{room_url}/messages/{message_id}/save-sticker", headers=reader_headers)
            assert saved.status_code == 200, saved.text
            assert stored_reference_count(message["file"]["sha256"]) == 3

            placement = session.post(
                f"{room_url}/stickers",
                json={"sticker_id": asset["id"], "kind": "sticker", "target_message_id": hidden,
                      "position": {"x": 0.2, "y": 0.4, "scale": 1, "rotation": 0}},
                headers=author_headers,
            )
            assert placement.status_code == 201, placement.text
            placement_id = placement.json()["data"]["id"]
            assert get_messages(session, room_url, reader_token, message_id=placement_id) == []
            forbidden = session.get(f"{room_url}/files/{placement_id}", headers=reader_headers)
            assert forbidden.status_code == 404

            hidden_reaction = session.put(
                f"{room_url}/messages/{hidden}/reactions", json={"emoji": "❤️"}, headers=reader_headers,
            )
            assert hidden_reaction.status_code == 404
            reactions = f"{room_url}/messages/{visible}/reactions"
            for emoji in ("❤", "❤️"):
                result = session.put(reactions, json={"emoji": emoji}, headers=reader_headers)
                assert result.status_code == 200, result.text
                assert result.json()["data"]["count"] == 1
            _recv_until(connection, "message_reactions_changed")
            result = session.put(reactions, json={"emoji": "🧑🏽‍🚀"}, headers=author_headers)
            assert result.status_code == 200, result.text
            message, = get_messages(session, room_url, reader_token, message_id=visible)
            assert {"emoji": "❤️", "count": 1, "reacted_by_me": True} in message["reactions"]
            assert {"emoji": "🧑🏽‍🚀", "count": 1, "reacted_by_me": False} in message["reactions"]
            assert session.put(reactions, json={"emoji": "abc"}, headers=reader_headers).status_code == 400
            assert session.delete(reactions, json={"emoji": "❤️"}, headers=reader_headers).json()["data"]["count"] == 0

            assert session.delete(f"{chat}/stickers/{asset['id']}", headers=author_headers).status_code == 200
            image = session.get(f"{room_url}/files/{message_id}", headers=reader_headers)
            assert image.status_code == 200, image.text
            assert image.headers["Content-Type"] == "image/webp"

            emoji_sticker = session.post(
                f"{room_url}/stickers",
                json={"kind": "sticker", "emoji": "❤", "target_message_id": visible,
                      "position": {"x": 0.2, "y": 0.4, "scale": 1, "rotation": 0}},
                headers=author_headers,
            )
            assert emoji_sticker.status_code == 201, emoji_sticker.text
            emoji_message_id = emoji_sticker.json()["data"]["id"]
            emoji_message, = get_messages(session, room_url, reader_token, message_id=emoji_message_id)
            assert emoji_message["sticker"]["emoji"] == "❤️"
            assert emoji_message["sticker"]["target_message_id"] == visible
            assert emoji_message["file"] is None
            save_emoji_url = f"{room_url}/messages/{emoji_message_id}/save-sticker"
            saved_emoji = session.post(save_emoji_url, headers=reader_headers)
            assert saved_emoji.status_code == 200, saved_emoji.text
            assert saved_emoji.json()["data"]["emoji"] == "❤️"
            saved_emoji_id = saved_emoji.json()["data"]["id"]
            assert session.post(save_emoji_url, headers=reader_headers).json()["data"]["id"] == saved_emoji_id
            library = session.get(f"{chat}/stickers", headers=reader_headers).json()["data"]
            assert any(item.get("emoji") == "❤️" for item in library["stickers"])
            resend = session.post(
                f"{room_url}/stickers", json={"kind": "sticker", "sticker_id": saved_emoji_id},
                headers=reader_headers,
            )
            assert resend.status_code == 201, resend.text
            resent, = get_messages(session, room_url, author_token, message_id=resend.json()["data"]["id"])
            assert resent["sticker"]["emoji"] == "❤️"
            invalid = session.post(
                f"{room_url}/stickers", json={"kind": "sticker", "emoji": "ab"}, headers=reader_headers,
            )
            assert invalid.status_code == 400, invalid.text
            assert session.delete(f"{chat}/stickers/{saved_emoji_id}", headers=reader_headers).status_code == 200
