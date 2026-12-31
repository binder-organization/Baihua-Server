import json
import time
import uuid
from collections import deque

import pytest
import requests
import websocket


def _unique(name: str) -> str:
    """Generate a unique username/email to avoid cross-run conflicts."""
    suffix = uuid.uuid4().hex[:8]
    name = name.replace("_", "-").lower()
    return f"{name}-{suffix}"


def _register_user(
    session: requests.Session, base_url: str, *, prefix: str = "chatuser"
) -> dict:
    """Register a user with a unique name and return the user data dict."""
    username = _unique(prefix)
    response = session.post(
        f"{base_url}/api/v1/user/register",
        json={
            "username": username,
            "email": f"{username}@example.com",
            "password": "Baihua-test-password!",
        },
    )
    assert response.status_code == 201, response.text
    return response.json()["data"]["user"]


def _register_and_login(
    session: requests.Session, base_url: str, *, prefix: str = "chatuser"
) -> tuple[str, dict]:
    """Register + login a unique user.  Returns (token, user_data)."""
    user = _register_user(session, base_url, prefix=prefix)
    login_response = session.post(
        f"{base_url}/api/v1/user/login",
        json={"username": user["username"], "password": "Baihua-test-password!"},
    )
    assert login_response.status_code == 200, login_response.text
    body = login_response.json()
    assert body["code"] == "SUCCESS"
    return body["data"]["token"], user



def _ws_connect(websocket_base: str, token: str, timeout: int = 10) -> websocket.WebSocket:
    """Create a WebSocket connection with access token in Authorization header."""
    return websocket.create_connection(
        f"{websocket_base}/websocket",
        suppress_origin=True,
        header={"authorization": f"Bearer {token}"},
        timeout=timeout,
    )


def _recv(connection: websocket.WebSocket, timeout: int = 10) -> dict:
    """Receive one WebSocket message, parse JSON, with timeout."""
    connection.settimeout(timeout)
    raw = connection.recv()
    return json.loads(raw)


def _recv_until(connection, expected_type, timeout=10, *, matches=None):
    deadline = time.monotonic() + timeout
    observed = deque(maxlen=12)
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            message = _recv(connection, remaining)
        except websocket.WebSocketTimeoutException:
            break
        observed.append(message["type"])
        if message["type"] == expected_type and (matches is None or matches(message)):
            return message
    pytest.fail(f"Missing {expected_type} after {timeout}s. Recent event types: {list(observed)}")


def assert_event_absent(connection, event_type, duration=3):
    deadline = time.monotonic() + duration
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            message = _recv(connection, remaining)
        except websocket.WebSocketTimeoutException:
            return
        assert message["type"] != event_type, f"Unexpected {event_type} event"


def authorization(token):
    return {"Authorization": f"Bearer {token}"}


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
