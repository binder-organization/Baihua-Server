"""Validate message boundaries through a live WebSocket connection."""

import json

import pytest
import requests
import websocket

from chat_client import _recv, _recv_until, _register_and_login, _ws_connect, authorization


class TestMessageValidation:
    """WS message content validation — replaces Rust #[cfg(test)] unit tests."""

    @staticmethod
    def _send_and_expect(
        ws: websocket.WebSocket,
        room_id: str,
        content: str,
        expect_success: bool,
    ) -> dict | None:
        """Send a send_message WS frame and return the response."""
        ws.send(
            json.dumps({
                "type": "send_message",
                "data": {"room_id": room_id, "content": content},
            })
        )
        if expect_success:
            return _recv_until(ws, "message_sent", timeout=10)
        msg = _recv_until(ws, "error", timeout=10)
        return msg

    @pytest.fixture(autouse=True)
    def _setup_room(self, session: requests.Session, base_url: str) -> None:
        """Set up a room between two users for the duration of each test."""
        token_a, user_a = _register_and_login(session, base_url, prefix="valfa")
        token_b, user_b = _register_and_login(session, base_url, prefix="valfb")

        resp = session.post(
            f"{base_url}/api/v1/chat/rooms/requests",
            json={
                "receiver_username": user_b["username"],
                "message": "hi",
                "is_encrypted": False,
            },
            headers=authorization(token_a),
        )
        assert resp.status_code == 201, resp.text
        request_id = resp.json()["data"]["request_id"]

        resp = session.post(
            f"{base_url}/api/v1/chat/rooms/requests/{request_id}/accept",
            headers=authorization(token_b),
        )
        assert resp.status_code == 200, resp.text
        room_id = resp.json()["data"]["room"]["id"]

        ws_base = base_url.replace("http", "ws")
        ws = _ws_connect(ws_base, token_a)
        try:
            _recv(ws)  # consume "connected"
            yield (ws, token_a, user_a, room_id)
        finally:
            ws.close()

    # ── cases ────────────────────────────────────────────────────────

    @pytest.mark.smoke
    def test_valid_content_short(self, _setup_room) -> None:
        """Short valid message → message_sent ack."""
        ws, _token, _user, room_id = _setup_room
        ack = self._send_and_expect(ws, room_id, "hello", expect_success=True)
        assert ack["data"]["content"] == "hello"
        assert ack["data"]["room_id"] == room_id

    def test_valid_content_100(self, _setup_room) -> None:
        """100-character message → message_sent ack."""
        ws, _token, _user, room_id = _setup_room
        content = "a" * 100
        ack = self._send_and_expect(ws, room_id, content, expect_success=True)
        assert ack["data"]["content"] == content

    def test_valid_content_boundary_5000(self, _setup_room) -> None:
        """5000-byte message (boundary) → message_sent ack."""
        ws, _token, _user, room_id = _setup_room
        content = "a" * 5000
        ack = self._send_and_expect(ws, room_id, content, expect_success=True)
        assert len(ack["data"]["content"]) == 5000

    def test_send_and_edit_preserve_markdown_whitespace(
        self, _setup_room, session: requests.Session, base_url: str
    ) -> None:
        connection, token, _, room_id = _setup_room
        content = "    first\n\tsecond  \n"
        sent = self._send_and_expect(connection, room_id, content, expect_success=True)
        assert sent["data"]["content"] == content

        message_id = sent["data"]["id"]
        edited_content = "\n" + content + "  "
        response = session.patch(
            f"{base_url}/api/v1/chat/rooms/{room_id}/messages/{message_id}",
            json={"content": edited_content, "expected_revision": 0},
            headers=authorization(token),
        )
        assert response.status_code == 200, response.text
        assert response.json()["data"]["content"] == edited_content
        assert response.json()["data"]["revision"] == 1

    def test_preserved_whitespace_counts_toward_byte_limit(self, _setup_room) -> None:
        connection, _, _, room_id = _setup_room
        content = "\t" + "a" * 4999
        sent = self._send_and_expect(connection, room_id, content, expect_success=True)
        assert sent["data"]["content"] == content
        rejected = self._send_and_expect(connection, room_id, content + " ", expect_success=False)
        assert "5000" in rejected["data"]["message"]

    def test_empty_content(self, _setup_room) -> None:
        """Empty string → server replies with error."""
        ws, _token, _user, room_id = _setup_room
        msg = self._send_and_expect(ws, room_id, "", expect_success=False)
        assert "empty" in msg["data"]["message"].lower()

    def test_whitespace_only_content(self, _setup_room) -> None:
        """Whitespace-only content → server replies with error."""
        ws, _token, _user, room_id = _setup_room
        msg = self._send_and_expect(ws, room_id, "  \t\n ", expect_success=False)
        assert "empty" in msg["data"]["message"].lower()

    def test_content_too_long(self, _setup_room) -> None:
        """5001-byte content (1 over boundary) → server replies with error."""
        ws, _token, _user, room_id = _setup_room
        content = "a" * 5001
        msg = self._send_and_expect(ws, room_id, content, expect_success=False)
        assert "5000" in msg["data"]["message"]

    def test_control_characters_stripped(self, _setup_room) -> None:
        """Control characters other than newlines and tabs are stripped from content."""
        ws, _token, _user, room_id = _setup_room
        content = "he\x00llo\x01\x07 world"
        ack = self._send_and_expect(ws, room_id, content, expect_success=True)
        assert ack["data"]["content"] == "hello world"

        # newline (\n) should be preserved
        content_nl = "hello\nworld\x00test"
        ack_nl = self._send_and_expect(ws, room_id, content_nl, expect_success=True)
        assert ack_nl["data"]["content"] == "hello\nworldtest"

        # all control characters → empty after strip → error
        content_ctrl = "\x00\x01\x02"
        msg = self._send_and_expect(ws, room_id, content_ctrl, expect_success=False)
        assert "empty" in msg["data"]["message"].lower()

        content_nl_ctrl = "\x00\n\t\x01"
        msg = self._send_and_expect(ws, room_id, content_nl_ctrl, expect_success=False)
        assert "empty" in msg["data"]["message"].lower()
