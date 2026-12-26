import hashlib
import json

import pytest
import websocket

from conftest import accept_room_invitations
from chat_client import _register_and_login, _recv, _recv_until, _ws_connect
from database_support import execute_statement


def authorization(token):
    return {"Authorization": f"Bearer {token}"}


def create_room(session, base_url, token, name, usernames=()):
    response = session.post(
        f"{base_url}/api/v1/chat/rooms",
        headers=authorization(token),
        json={"name": name, "usernames": list(usernames)},
    )
    assert response.status_code == 201, response.text
    return response.json()["data"]


def upload_file(session, base_url, token, room_id):
    content = b"personal file"
    response = session.post(
        f"{base_url}/api/v1/chat/rooms/{room_id}/files",
        headers=authorization(token),
        data={"sha256": hashlib.sha256(content).hexdigest()},
        files={"file": ("note.txt", content, "text/plain")},
    )
    assert response.status_code == 201, response.text
    return response.json()["data"]


class TestRooms:
    @pytest.mark.smoke
    def test_personal_room_file_and_history_visibility(self, session, base_url):
        creator_token, creator = _register_and_login(session, base_url, prefix="roomfileowner")
        member_token, member = _register_and_login(session, base_url, prefix="roomfilereader")
        room = create_room(session, base_url, creator_token, "Personal files")
        room_url = f"{base_url}/api/v1/chat/rooms/{room['id']}"
        assert room["members"] == [creator["username"]]
        assert room["history_visibility"] == "all"
        assert "is_group" not in room
        message = upload_file(session, base_url, creator_token, room["id"])
        download_url = f"{base_url}{message['file']['download_url']}"
        assert session.get(download_url, headers=authorization(creator_token)).content == b"personal file"
        assert session.get(download_url, headers=authorization(member_token)).status_code == 403

        changed = session.patch(room_url, headers=authorization(creator_token),
                                json={"history_visibility": "since_join"})
        assert changed.status_code == 200, changed.text
        invited = session.post(f"{room_url}/invitations", headers=authorization(creator_token),
                               json={"usernames": [member["username"]]})
        assert invited.status_code == 201, invited.text
        accept_room_invitations(session, base_url, invited.json()["data"]["invitations"])
        assert session.get(download_url, headers=authorization(member_token)).status_code == 404
        history = session.get(f"{room_url}/messages", headers=authorization(member_token))
        assert history.json()["data"]["messages"] == []
        listing = session.get(f"{base_url}/api/v1/chat/rooms", headers=authorization(member_token))
        assert listing.json()["data"]["rooms"][0]["last_message"] is None
        assert session.patch(room_url, headers=authorization(member_token),
                             json={"history_visibility": "all"}).status_code == 200

        assert session.patch(room_url, headers=authorization(creator_token),
                             json={"history_visibility": "all"}).status_code == 200
        assert session.get(download_url, headers=authorization(member_token)).content == b"personal file"
        second = create_room(session, base_url, creator_token, "Personal files", [member["username"]])
        accept_room_invitations(session, base_url, second["invitations"])
        assert second["id"] != room["id"]

    def test_online_member_subscribes_and_unsubscribes(self, session, base_url):
        creator_token, _ = _register_and_login(session, base_url, prefix="roomliveowner")
        member_token, member = _register_and_login(session, base_url, prefix="roomlivemember")
        socket_url = base_url.replace("http", "ws")
        creator_socket = _ws_connect(socket_url, creator_token)
        member_socket = _ws_connect(socket_url, member_token)
        try:
            assert _recv(creator_socket)["type"] == "connected"
            assert _recv(member_socket)["type"] == "connected"
            room = create_room(session, base_url, creator_token, "Live room", [member["username"]])
            assert _recv_until(creator_socket, "room_membership_changed")["data"]["joined"]
            invitation = room["invitations"][0]
            invitation_url = f"{base_url}/api/v1/chat/rooms/invitations/{invitation['id']}/accept"
            accepted = session.post(invitation_url, headers=authorization(member_token))
            assert accepted.status_code == 200, accepted.text
            assert session.post(invitation_url, headers=authorization(member_token)).status_code == 200
            change = _recv_until(member_socket, "room_membership_changed")
            assert change["data"] == {"room_id": room["id"], "joined": True}
            members = session.get(
                f"{base_url}/api/v1/chat/rooms/{room['id']}/members",
                headers=authorization(creator_token),
            ).json()["data"]["members"]
            assert {
                item["username"]: item["role"] for item in members
            }[member["username"]] == "admin"

            def send_message(content):
                creator_socket.send(json.dumps({
                    "type": "send_message",
                    "data": {"room_id": room["id"], "content": content},
                }))
                assert _recv_until(creator_socket, "message_sent")["data"]["content"] == content

            send_message("first message")
            first_message = _recv_until(member_socket, "new_message")["data"]
            assert first_message["content"] == "first message"
            send_message("second message")
            assert _recv_until(member_socket, "new_message")["data"]["content"] == "second message"
            missed = session.get(f"{base_url}/api/v1/chat/rooms/{room['id']}/messages",
                                 headers=authorization(member_token), params={"after": first_message["id"]})
            assert missed.status_code == 200, missed.text
            assert [item["content"] for item in missed.json()["data"]["messages"]] == ["second message"]
            removed = session.delete(
                f"{base_url}/api/v1/chat/rooms/{room['id']}/members/{member['username']}",
                headers=authorization(creator_token),
            )
            assert removed.status_code == 200, removed.text
            assert not _recv_until(member_socket, "room_membership_changed")["data"]["joined"]
            send_message("after removal")
            member_socket.settimeout(0.3)
            with pytest.raises(websocket.WebSocketTimeoutException):
                member_socket.recv()
        finally:
            creator_socket.close()
            member_socket.close()

    def test_account_deletion_requires_successor_and_keeps_changes_atomic(self, session, base_url):
        creator_token, _ = _register_and_login(session, base_url, prefix="roomdeleteowner")
        second_token, second = _register_and_login(session, base_url, prefix="roomdeletesecond")
        third_token, third = _register_and_login(session, base_url, prefix="roomdeletethird")
        personal = create_room(session, base_url, creator_token, "Personal")
        pair = create_room(session, base_url, creator_token, "Two members", [second["username"]])
        shared = create_room(session, base_url, creator_token, "Three members", [second["username"], third["username"]])
        for room in (pair, shared):
            accept_room_invitations(session, base_url, room["invitations"])

        demoted = session.patch(
            f"{base_url}/api/v1/chat/rooms/{shared['id']}/members/{second['username']}",
            headers=authorization(creator_token),
            json={"role": "member"},
        )
        assert demoted.status_code == 200, demoted.text

        account_url = f"{base_url}/api/v1/user/me"
        refused = session.delete(account_url, headers=authorization(creator_token),
                                 json={"password": "Baihua-test-password!"})
        assert refused.status_code == 409, refused.text
        assert session.get(f"{base_url}/api/v1/chat/rooms/{personal['id']}",
                           headers=authorization(creator_token)).status_code == 200
        deleted = session.delete(account_url, headers=authorization(creator_token),
                                 json={"password": "Baihua-test-password!", "room_successors": {shared["id"]: third["username"]}})
        assert deleted.status_code == 200, deleted.text
        for room, token, username in [(pair, second_token, second["username"]), (shared, third_token, third["username"])]:
            details = session.get(f"{base_url}/api/v1/chat/rooms/{room['id']}", headers=authorization(token))
            assert details.status_code == 200, details.text
            assert [member["username"] for member in details.json()["data"]["members"]
                    if member["role"] == "admin"] == [username]
        assert session.get(f"{base_url}/api/v1/chat/rooms/{personal['id']}",
                           headers=authorization(second_token)).status_code == 404

    def test_invitations_expire_and_failed_batches_roll_back(self, session, base_url):
        creator_token, _ = _register_and_login(session, base_url, prefix="roominviteowner")
        member_token, member = _register_and_login(session, base_url, prefix="roominviteguest")
        room = create_room(session, base_url, creator_token, "Invitations")
        room_url = f"{base_url}/api/v1/chat/rooms/{room['id']}"
        failed = session.post(f"{room_url}/invitations", headers=authorization(creator_token),
                              json={"usernames": [member["username"], "missing-room-invite-user"]})
        assert failed.status_code == 404, failed.text
        inbox_url = f"{base_url}/api/v1/chat/rooms/invitations"
        assert session.get(inbox_url, headers=authorization(member_token)).json()["data"]["invitations"] == []
        invited = session.post(f"{room_url}/invitations", headers=authorization(creator_token),
                               json={"usernames": [member["username"]]})
        invitation_id = invited.json()["data"]["invitations"][0]["id"]
        execute_statement("UPDATE room_invitations SET expires_at = now() - interval '1 minute' WHERE id = %s",
                          (invitation_id,))
        expired_invitation = session.get(inbox_url, headers=authorization(member_token)).json()["data"]["invitations"][0]
        assert expired_invitation["status"] == "expired"
        assert expired_invitation["room_name"] is None
        expired = session.post(f"{inbox_url}/{invitation_id}/accept", headers=authorization(member_token))
        assert expired.status_code == 409, expired.text
        resend = session.post(f"{room_url}/invitations", headers=authorization(creator_token),
                              json={"usernames": [member["username"]]})
        assert resend.status_code == 201, resend.text


    def test_room_administrators_have_equal_permissions(self, session, base_url):
        creator_token, creator = _register_and_login(session, base_url, prefix="roomrolecreator")
        member_token, member = _register_and_login(session, base_url, prefix="roomroleappointed")
        room = create_room(session, base_url, creator_token, "Shared administration", [member["username"]])
        accept_room_invitations(session, base_url, room["invitations"])
        room_url = f"{base_url}/api/v1/chat/rooms/{room['id']}"
        roles = {
            row["username"]: row["role"]
            for row in session.get(f"{room_url}/members", headers=authorization(creator_token)).json()["data"]["members"]
        }
        assert roles == {creator["username"]: "admin", member["username"]: "admin"}

        appointment = session.patch(f"{room_url}/members/{member['username']}",
                                    headers=authorization(creator_token))
        assert appointment.status_code == 200, appointment.text
        renamed = session.patch(room_url, headers=authorization(member_token), json={"name": "Renamed"})
        assert renamed.status_code == 200, renamed.text

        demoted = session.patch(
            f"{room_url}/members/{creator['username']}",
            headers=authorization(member_token),
            json={"role": "member"},
        )
        assert demoted.status_code == 200, demoted.text
        assert demoted.json()["data"]["role"] == "member"
        denied_rename = session.patch(
            room_url,
            headers=authorization(creator_token),
            json={"name": "Denied"},
        )
        assert denied_rename.status_code == 403, denied_rename.text

        last_admin = session.patch(
            f"{room_url}/members/{member['username']}",
            headers=authorization(member_token),
            json={"role": "member"},
        )
        assert last_admin.status_code == 409, last_admin.text
        transfer = session.patch(
            f"{room_url}/members/{member['username']}",
            headers=authorization(member_token),
            json={"role": "member", "successor_username": creator["username"]},
        )
        assert transfer.status_code == 200, transfer.text
        assert transfer.json()["data"]["successor_username"] == creator["username"]
        roles = {
            row["username"]: row["role"]
            for row in session.get(f"{room_url}/members", headers=authorization(member_token)).json()["data"]["members"]
        }
        assert roles == {creator["username"]: "admin", member["username"]: "member"}

        denied = session.delete(f"{room_url}/members/{creator['username']}",
                                headers=authorization(member_token))
        assert denied.status_code == 403, denied.text

    def test_administrator_roles_do_not_change_by_headcount(self, session, base_url):
        creator_token, creator = _register_and_login(session, base_url, prefix="roomrolecounta")
        second_token, second = _register_and_login(session, base_url, prefix="roomrolecountb")
        _third_token, third = _register_and_login(session, base_url, prefix="roomrolecountc")
        room = create_room(
            session,
            base_url,
            creator_token,
            "Role persistence",
            [second["username"], third["username"]],
        )
        accept_room_invitations(session, base_url, room["invitations"])
        room_url = f"{base_url}/api/v1/chat/rooms/{room['id']}"

        def roles(token):
            response = session.get(
                f"{room_url}/members",
                headers=authorization(token),
            )
            assert response.status_code == 200, response.text
            return {
                member["username"]: member["role"]
                for member in response.json()["data"]["members"]
            }

        assert roles(creator_token) == {
            creator["username"]: "admin",
            second["username"]: "admin",
            third["username"]: "member",
        }
        demoted = session.patch(
            f"{room_url}/members/{second['username']}",
            headers=authorization(creator_token),
            json={"role": "member"},
        )
        assert demoted.status_code == 200, demoted.text
        left = session.delete(
            f"{room_url}/members/{creator['username']}",
            headers=authorization(creator_token),
            params={"successor_username": third["username"]},
        )
        assert left.status_code == 200, left.text
        assert roles(second_token) == {
            second["username"]: "member",
            third["username"]: "admin",
        }

    def test_room_name_unicode_boundary_and_failed_creation(self, session, base_url):
        token, _ = _register_and_login(session, base_url, prefix="roomboundary")
        endpoint = f"{base_url}/api/v1/chat/rooms"
        headers = authorization(token)
        created = create_room(session, base_url, token, "界" * 120)
        for invalid in ("界" * 121, "  ", "left\nright"):
            rejected = session.post(endpoint, headers=headers, json={"name": invalid})
            assert rejected.status_code == 400
            assert rejected.json()["data"] is None
        listed = session.get(endpoint, headers=headers)
        assert listed.status_code == 200
        rooms = listed.json()["data"]["rooms"]
        assert [(room["id"], room["name"]) for room in rooms] == [(created["id"], "界" * 120)]
