"""Exercise browser session origin, request header and cookie enforcement."""

import uuid
from contextlib import closing

import pytest
import websocket

from chat_client import _recv_until


ALLOWED_ORIGIN = "https://browser.example.test"
PASSWORD = "Baihua-browser-test-password!"
REFRESH_COOKIE = "__Secure-baihua-refresh-token"
WEBSOCKET_COOKIE = "__Secure-baihua-websocket-token"


def register(session, base_url):
    username = f"browser-{uuid.uuid4().hex[:12]}"
    response = session.post(f"{base_url}/api/v1/user/register", json={
        "username": username,
        "email": f"{username}@example.test",
        "password": PASSWORD,
    })
    assert response.status_code == 201, response.text
    return username


def headers(origin, session_request):
    result = {}
    if origin is not None:
        result["Origin"] = origin
    if session_request is not None:
        result["X-Baihua-Session-Request"] = session_request
    return result


def browser_login(client, base_url, username, *, origin=ALLOWED_ORIGIN,
                  session_request="browser"):
    return client.post(
        f"{base_url}/api/v1/user/login",
        json={"username": username, "password": PASSWORD, "credential_transport": "browser"},
        headers=headers(origin, session_request),
    )


def response_cookies(response):
    result = {}
    for header in response.raw.headers.getlist("Set-Cookie"):
        name_value, *attributes = header.split(";")
        name, value = name_value.split("=", 1)
        result[name] = (value, ";".join(attributes))
    return result


class TestBrowserOrigins:
    def test_browser_login_refresh_and_clear_cookie_are_origin_bound(self, session, base_url):
        username = register(session, base_url)
        rejected = (
            (None, "browser"),
            ("null", "browser"),
            ("http://browser.example.test", "browser"),
            ("https://browser.example.test:8443", "browser"),
            ("https://browser.example.test.evil.test", "browser"),
            ("https://sub.browser.example.test", "browser"),
            (ALLOWED_ORIGIN, None),
            (ALLOWED_ORIGIN, "Browser"),
        )
        for origin, session_request in rejected:
            response = browser_login(
                session, base_url, username, origin=origin, session_request=session_request,
            )
            assert response.status_code == 403, (origin, session_request, response.text)
            assert "set-cookie" not in response.headers
            assert response.json()["data"] is None

        allowed = browser_login(session, base_url, username)
        assert allowed.status_code == 200, allowed.text
        assert "refresh_token" not in allowed.json()["data"]
        cookies = response_cookies(allowed)
        assert set(cookies) == {REFRESH_COOKIE, WEBSOCKET_COOKIE}
        for value, attributes in cookies.values():
            assert value
            assert "Secure" in attributes
            assert "HttpOnly" in attributes
            assert "SameSite=Strict" in attributes
        assert "Path=/api/v1/user/session/refresh" in cookies[REFRESH_COOKIE][1]
        assert "Path=/websocket" in cookies[WEBSOCKET_COOKIE][1]

        refresh_value = cookies[REFRESH_COOKIE][0]
        session_headers = headers(ALLOWED_ORIGIN, "browser")
        conflict = session.post(
            f"{base_url}/api/v1/user/session/refresh",
            json={"request_identifier": str(uuid.uuid4()), "refresh_token": refresh_value},
            headers={**session_headers, "Cookie": f"{REFRESH_COOKIE}={refresh_value}"},
        )
        assert conflict.status_code == 401, conflict.text

        refreshed = session.post(
            f"{base_url}/api/v1/user/session/refresh",
            json={"request_identifier": str(uuid.uuid4())},
            headers={**session_headers, "Cookie": f"{REFRESH_COOKIE}={refresh_value}"},
        )
        assert refreshed.status_code == 200, refreshed.text
        assert "refresh_token" not in refreshed.json()["data"]
        rotated = response_cookies(refreshed)
        assert set(rotated) == {REFRESH_COOKIE, WEBSOCKET_COOKIE}
        assert rotated[REFRESH_COOKIE][0] != refresh_value

        for origin in (None, "null", "https://browser.example.test.evil.test"):
            rejected_refresh = session.post(
                f"{base_url}/api/v1/user/session/refresh",
                json={"request_identifier": str(uuid.uuid4())},
                headers={
                    **headers(origin, "browser"),
                    "Cookie": f"{REFRESH_COOKIE}={rotated[REFRESH_COOKIE][0]}",
                },
            )
            assert rejected_refresh.status_code == 403, (origin, rejected_refresh.text)

        cleared = session.post(
            f"{base_url}/api/v1/user/session/clear-cookies",
            json={},
            headers={
                **session_headers,
                "Cookie": f"{REFRESH_COOKIE}={rotated[REFRESH_COOKIE][0]}",
            },
        )
        assert cleared.status_code == 200, cleared.text
        expired = response_cookies(cleared)
        assert set(expired) == {REFRESH_COOKIE, WEBSOCKET_COOKIE}
        for value, attributes in expired.values():
            assert value == ""
            assert "Max-Age=0" in attributes

        rejected_clear = session.post(
            f"{base_url}/api/v1/user/session/clear-cookies",
            json={},
            headers=headers("https://untrusted.example.test", "browser"),
        )
        assert rejected_clear.status_code == 403, rejected_clear.text
        assert "set-cookie" not in rejected_clear.headers

    def test_websocket_origin_and_browser_cookie_rules(self, session, base_url):
        username = register(session, base_url)
        login = browser_login(session, base_url, username)
        assert login.status_code == 200, login.text
        access_token = response_cookies(login)[WEBSOCKET_COOKIE][0]
        native_login = session.post(
            f"{base_url}/api/v1/user/login",
            json={"username": username, "password": PASSWORD},
        )
        assert native_login.status_code == 200, native_login.text
        native_token = native_login.json()["data"]["token"]
        socket_address = f"{base_url.replace('http', 'ws')}/websocket"

        with closing(websocket.create_connection(
            socket_address,
            suppress_origin=True,
            header={"authorization": f"Bearer {native_token}"},
            timeout=5,
        )) as connection:
            _recv_until(connection, "connected")

        with pytest.raises(websocket.WebSocketBadStatusException) as error:
            websocket.create_connection(
                socket_address,
                origin="https://untrusted.example.test",
                header={"authorization": f"Bearer {native_token}"},
                timeout=5,
            )
        assert error.value.status_code == 403

        with closing(websocket.create_connection(
            socket_address,
            origin=ALLOWED_ORIGIN,
            header={"authorization": f"Bearer {native_token}"},
            timeout=5,
        )) as connection:
            _recv_until(connection, "connected")

        for origin in (None, "https://untrusted.example.test"):
            options = {"origin": origin} if origin is not None else {"suppress_origin": True}
            with pytest.raises(websocket.WebSocketBadStatusException) as error:
                websocket.create_connection(
                    socket_address,
                    header={"Cookie": f"{WEBSOCKET_COOKIE}={access_token}"},
                    timeout=5,
                    **options,
                )
            assert error.value.status_code == 403

        with pytest.raises(websocket.WebSocketBadStatusException) as error:
            websocket.create_connection(
                socket_address,
                origin=ALLOWED_ORIGIN,
                header={
                    "Cookie": f"{WEBSOCKET_COOKIE}={access_token}",
                    "authorization": f"Bearer {access_token}",
                },
                timeout=5,
            )
        assert error.value.status_code in (401, 403)

        with closing(websocket.create_connection(
            socket_address,
            origin=ALLOWED_ORIGIN,
            header={"Cookie": f"{WEBSOCKET_COOKIE}={access_token}"},
            timeout=5,
        )) as connection:
            _recv_until(connection, "connected")
