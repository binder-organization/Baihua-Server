import concurrent.futures
import json
import os
import re
import struct
import uuid
import zlib

import psycopg2
import pytest
import requests
import websocket

from conftest import confirm_password_change
from chat_client import _register_and_login
from database_support import database_connection


def _unique(name: str) -> str:
    """Generate a unique username/email to avoid cross-run conflicts."""
    suffix = uuid.uuid4().hex[:8]
    name = name.replace("_", "-").lower()
    return f"{name}-{suffix}"


class TestRegister:
    VALIDATION_FIELDS = [
        ("username", {}, "Username"),
        ("email", {"username": "testuser"}, "Email"),
        ("password", {"username": "testuser", "email": "tests@example.com"}, "Password"),
    ]

    def test_missing_username(self, session: requests.Session, base_url: str):
        """Should reject register with empty body."""
        resp = session.post(f"{base_url}/api/v1/user/register", json={})
        assert resp.status_code == 400

        body = resp.json()
        assert body["code"] == "VALIDATION_ERROR"
        assert "username is required" in body["message"].lower()

    def test_missing_email(self, session: requests.Session, base_url: str):
        """Should reject register with only username."""
        resp = session.post(
            f"{base_url}/api/v1/user/register",
            json={"username": "testuser"},
        )
        assert resp.status_code == 400

        body = resp.json()
        assert body["code"] == "VALIDATION_ERROR"
        assert "email is required" in body["message"].lower()

    def test_missing_password(self, session: requests.Session, base_url: str):
        """Should reject register without password."""
        resp = session.post(
            f"{base_url}/api/v1/user/register",
            json={"username": "testuser", "email": "tests@example.com"},
        )
        assert resp.status_code == 400
        body = resp.json()
        assert body["code"] == "VALIDATION_ERROR"
        assert "password is required" in body["message"].lower()

    def test_register_success(self, session: requests.Session, base_url: str):
        """Should create a new user and return 201."""
        uname = _unique("regtest")
        resp = session.post(
            f"{base_url}/api/v1/user/register",
            json={
                "username": uname,
                "email": f"{uname}@example.com",
                "password": "Baihua-test-password!",
            },
        )
        assert resp.status_code == 201, resp.text

        body = resp.json()
        assert body["code"] == "SUCCESS"
        assert body["data"]["user"]["username"] == uname
        assert body["data"]["user"]["email"] == f"{uname}@example.com"
        assert set(body["data"]["user"]) == {"username", "email", "email_verified_at"}

    def test_duplicate_username(self, session: requests.Session, base_url: str):
        """Should reject registration with an existing username."""
        uname = _unique("dupuser")
        # Register the first time
        session.post(
            f"{base_url}/api/v1/user/register",
            json={
                "username": uname,
                "email": f"{uname}@example.com",
                "password": "Baihua-test-password!",
            },
        )
        # Register with the same username but different email
        resp = session.post(
            f"{base_url}/api/v1/user/register",
            json={
                "username": uname,
                "email": f"{uname}_other@example.com",
                "password": "Baihua-test-password!",
            },
        )
        assert resp.status_code == 400
        assert resp.json()["code"] == "VALIDATION_ERROR"

    def test_empty_username_string(self, session: requests.Session, base_url: str):
        """Should reject register with empty username string."""
        resp = session.post(
            f"{base_url}/api/v1/user/register",
            json={"username": "", "email": "a@b.com", "password": "Baihua-test-password!"},
        )
        assert resp.status_code == 400
        body = resp.json()
        assert body["code"] == "VALIDATION_ERROR"
        assert "username is required" in body["message"].lower()

    def test_empty_email_string(self, session: requests.Session, base_url: str):
        """Should reject register with empty email string."""
        resp = session.post(
            f"{base_url}/api/v1/user/register",
            json={"username": "testuser", "email": "", "password": "Baihua-test-password!"},
        )
        assert resp.status_code == 400
        body = resp.json()
        assert body["code"] == "VALIDATION_ERROR"
        assert "email is required" in body["message"].lower()

    def test_empty_password_string(self, session: requests.Session, base_url: str):
        """Should reject register with empty password string."""
        resp = session.post(
            f"{base_url}/api/v1/user/register",
            json={"username": "testuser", "email": "a@b.com", "password": ""},
        )
        assert resp.status_code == 400
        body = resp.json()
        assert body["code"] == "VALIDATION_ERROR"
        assert "password is required" in body["message"].lower()

    def test_password_limit_counts_bytes(self, session: requests.Session, base_url: str):
        username = _unique("passwordbytes")
        rejected = session.post(
            f"{base_url}/api/v1/user/register",
            json={
                "username": username,
                "email": f"{username}@example.com",
                "password": "界" * 342,
            },
        )
        assert rejected.status_code == 400, rejected.text
        assert "Password must be at most 1024 bytes." in rejected.json()["message"]

        accepted = session.post(
            f"{base_url}/api/v1/user/register",
            json={
                "username": username,
                "email": f"{username}@example.com",
                "password": "界" * 341,
            },
        )
        assert accepted.status_code == 201, accepted.text

        login = session.post(
            f"{base_url}/api/v1/user/login",
            json={"username": username, "password": "界" * 341},
        )
        assert login.status_code == 200, login.text

        too_long = session.post(
            f"{base_url}/api/v1/user/login",
            json={"username": username, "password": "界" * 341 + "ab"},
        )
        assert too_long.status_code == 400, too_long.text
        assert "Password must be at most 1024 bytes." in too_long.json()["message"]


class TestLogin:
    def test_missing_username(self, session: requests.Session, base_url: str):
        """Login without either identifier should fail validation."""
        resp = session.post(
            f"{base_url}/api/v1/user/login",
            json={"password": "somepass"},
        )
        assert resp.status_code == 400

        body = resp.json()
        assert body["code"] == "VALIDATION_ERROR"
        assert "username or email is required" in body["message"].lower()

    def test_missing_password(self, session: requests.Session, base_url: str):
        """Login without password should fail validation."""
        resp = session.post(
            f"{base_url}/api/v1/user/login",
            json={"username": "someuser"},
        )
        assert resp.status_code == 400
        body = resp.json()
        assert body["code"] == "VALIDATION_ERROR"
        assert "password is required" in body["message"].lower()

    def test_login_without_email_succeeds_validation(self, session: requests.Session, base_url: str):
        """
        Login should NOT require email.

        This was the bug that motivated the middleware refactor:
        validate_user() required BOTH username AND email on all /api/v1/user/*
        routes, which broke login. After the split, validate_login should
        only check username + password and should *not* reject requests
        that omit email.
        """
        resp = session.post(
            f"{base_url}/api/v1/user/login",
            json={"username": "nonexistent", "password": "somepass"},
        )
        # If validation passes but credentials are wrong → 401, not 400
        assert resp.status_code == 401, (
            f"Expected 401 (wrong credentials, not 400 for missing email). "
            f"Got {resp.status_code}: {resp.text}"
        )

    def test_empty_body(self, session: requests.Session, base_url: str):
        """Login with empty body should fail validation."""
        resp = session.post(f"{base_url}/api/v1/user/login", json={})
        assert resp.status_code == 400
        body = resp.json()
        assert body["code"] == "VALIDATION_ERROR"
        assert "username or email is required" in body["message"].lower()

    def test_empty_username_string(self, session: requests.Session, base_url: str):
        """Should reject login with empty username string."""
        resp = session.post(
            f"{base_url}/api/v1/user/login",
            json={"username": "", "password": "somepass"},
        )
        assert resp.status_code == 400
        body = resp.json()
        assert body["code"] == "VALIDATION_ERROR"
        assert "username or email is required" in body["message"].lower()

    def test_email_without_username_passes_validation(
        self, session: requests.Session, base_url: str
    ):
        response = session.post(
            f"{base_url}/api/v1/user/login",
            json={"email": "nobody@example.com", "password": "somepass"},
        )
        assert response.status_code == 401, response.text
        assert response.json()["code"] == "AUTHENTICATION_ERROR"

    def test_username_and_email_together_are_rejected(
        self, session: requests.Session, base_url: str
    ):
        response = session.post(
            f"{base_url}/api/v1/user/login",
            json={
                "username": "someone",
                "email": "someone@example.com",
                "password": "somepass",
            },
        )
        assert response.status_code == 400, response.text
        assert response.json()["code"] == "VALIDATION_ERROR"

    def test_empty_password_string(self, session: requests.Session, base_url: str):
        """Should reject login with empty password string."""
        resp = session.post(
            f"{base_url}/api/v1/user/login",
            json={"username": "someuser", "password": ""},
        )
        assert resp.status_code == 400
        body = resp.json()
        assert body["code"] == "VALIDATION_ERROR"
        assert "password is required" in body["message"].lower()

    def test_login_wrong_credentials(self, session: requests.Session, base_url: str):
        """Should return 401 for wrong password."""
        resp = session.post(
            f"{base_url}/api/v1/user/login",
            json={"username": "nobody_will_register_this", "password": "wrongpass"},
        )
        assert resp.status_code == 401

        body = resp.json()
        assert body["code"] == "AUTHENTICATION_ERROR"

    def test_unknown_account_and_wrong_password_return_same_error(
        self, session: requests.Session, base_url: str
    ):
        username = _unique("loginerror")
        registered = session.post(
            f"{base_url}/api/v1/user/register",
            json={
                "username": username,
                "email": f"{username}@example.com",
                "password": "Baihua-test-password!",
            },
        )
        assert registered.status_code == 201, registered.text
        responses = [
            session.post(
                f"{base_url}/api/v1/user/login",
                json={"username": account, "password": "Wrong-password!"},
            )
            for account in (username, _unique("unknownaccount"))
        ]
        assert all(response.status_code == 401 for response in responses)
        assert responses[0].json()["message"] == responses[1].json()["message"]

class TestValidationMiddleware:
    """Tests for shared middleware behavior (validate_json_body)."""

    def test_register_wrong_content_type(self, session: requests.Session, base_url: str):
        """Register with wrong Content-Type should be rejected before handler."""
        resp = session.post(
            f"{base_url}/api/v1/user/register",
            data="not json",
            headers={"Content-Type": "text/plain"},
        )
        assert resp.status_code == 400
        body = resp.json()
        assert body["code"] == "VALIDATION_ERROR"
        assert "content-type" in body["message"].lower()

    def test_register_invalid_json(self, session: requests.Session, base_url: str):
        """Register with malformed JSON should be rejected."""
        resp = session.post(
            f"{base_url}/api/v1/user/register",
            data="not valid json{{{",
            headers={"Content-Type": "application/json"},
        )
        assert resp.status_code == 400
        body = resp.json()
        assert body["code"] == "INVALID_JSON_ERROR"

    def test_login_wrong_content_type(self, session: requests.Session, base_url: str):
        """Login with wrong Content-Type should be rejected before handler."""
        resp = session.post(
            f"{base_url}/api/v1/user/login",
            data="not json",
            headers={"Content-Type": "text/plain"},
        )
        assert resp.status_code == 400
        body = resp.json()
        assert body["code"] == "VALIDATION_ERROR"
        assert "content-type" in body["message"].lower()

    def test_login_invalid_json(self, session: requests.Session, base_url: str):
        """Login with malformed JSON should be rejected."""
        resp = session.post(
            f"{base_url}/api/v1/user/login",
            data="not valid json{{{",
            headers={"Content-Type": "application/json"},
        )
        assert resp.status_code == 400
        body = resp.json()
        assert body["code"] == "INVALID_JSON_ERROR"


class TestLoginFullFlow:
    @pytest.mark.smoke
    def test_register_then_login_success(self, session: requests.Session, base_url: str):
        """Full flow: register a user, then login, expect token back."""
        uname = _unique("flowtest")
        email = f"{uname}@example.com"
        password = "Baihua-correct-password!"

        # Register
        reg = session.post(
            f"{base_url}/api/v1/user/register",
            json={"username": uname, "email": email, "password": password},
        )
        assert reg.status_code == 201, reg.text

        # Login (without email — verifying the fix)
        log = session.post(
            f"{base_url}/api/v1/user/login",
            json={"username": uname, "password": password},
        )
        assert log.status_code == 200, log.text

        body = log.json()
        assert body["code"] == "SUCCESS"
        assert "token" in body["data"]
        assert body["data"]["user"]["username"] == uname
        assert set(body["data"]["user"]) == {"username", "email", "email_verified_at"}


def _auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


class TestRegisterIdentifierShapedUsername:
    """Identifier-shaped usernames are unambiguous when lookup uses names only."""

    def test_identifier_shaped_username_allowed(
        self, session: requests.Session, base_url: str
    ) -> None:
        uname = str(uuid.uuid4())
        resp = session.post(
            f"{base_url}/api/v1/user/register",
            json={
                "username": uname,
                "email": f"{uname}@example.com",
                "password": "Baihua-test-password!",
            },
        )
        assert resp.status_code == 201, resp.text
        assert resp.json()["data"]["user"]["username"] == uname
        assert "id" not in resp.json()["data"]["user"]

    def test_uuid_like_username_still_allowed(
        self, session: requests.Session, base_url: str
    ) -> None:
        # A hyphenated name with non-hex letters is not parseable as a
        # UUID text form, so it must remain a legal username.
        uname = _unique("uuidish")
        resp = session.post(
            f"{base_url}/api/v1/user/register",
            json={
                "username": uname,
                "email": f"{uname}@example.com",
                "password": "Baihua-test-password!",
            },
        )
        assert resp.status_code == 201, resp.text


class TestPublicProfile:
    """GET /api/v1/user/{user} returns the public profile by id or name."""

    @staticmethod
    def _register_and_login(
        session: requests.Session, base_url: str, *, prefix: str
    ) -> tuple[str, dict]:
        uname = _unique(prefix)
        reg = session.post(
            f"{base_url}/api/v1/user/register",
            json={
                "username": uname,
                "email": f"{uname}@example.com",
                "password": "Baihua-test-password!",
            },
        )
        assert reg.status_code == 201, reg.text
        login = session.post(
            f"{base_url}/api/v1/user/login",
            json={"username": uname, "password": "Baihua-test-password!"},
        )
        assert login.status_code == 200, login.text
        body = login.json()
        return body["data"]["token"], body["data"]["user"]

    def test_get_by_username_without_auth(
        self, session: requests.Session, base_url: str
    ) -> None:
        _, user = self._register_and_login(
            session, base_url, prefix="pubprof"
        )
        resp = session.get(f"{base_url}/api/v1/user/{user['username']}")
        assert resp.status_code == 401, resp.text
        assert resp.json()["code"] == "AUTHENTICATION_ERROR"

    def test_get_by_username_returns_public_fields(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, user = self._register_and_login(
            session, base_url, prefix="pubprof"
        )
        resp = session.get(
            f"{base_url}/api/v1/user/{user['username']}", headers=_auth(token)
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["code"] == "SUCCESS"
        data = body["data"]["user"]
        assert "id" not in data
        assert data["username"] == user["username"]
        assert data["nickname"] is None
        for private_key in ("email", "phone_number", "is_enabled", "created_at"):
            assert private_key not in data

    def test_get_by_username_ignores_case(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, user = self._register_and_login(
            session, base_url, prefix="pubprof"
        )
        by_id = session.get(
            f"{base_url}/api/v1/user/{user['username'].upper()}", headers=_auth(token)
        )
        by_name = session.get(
            f"{base_url}/api/v1/user/{user['username']}", headers=_auth(token)
        )
        assert by_id.status_code == 200, by_id.text
        assert by_name.status_code == 200, by_name.text
        assert by_id.json()["data"]["user"] == by_name.json()["data"]["user"]

    def test_get_unknown_user_returns_404(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, _ = self._register_and_login(
            session, base_url, prefix="pubprof"
        )
        resp = session.get(
            f"{base_url}/api/v1/user/{uuid.uuid4()}", headers=_auth(token)
        )
        assert resp.status_code == 404, resp.text
        assert resp.json()["code"] == "NOT_FOUND_ERROR"


class TestUpdateProfile:
    """Profile and contact updates preserve unrelated fields."""

    @staticmethod
    def _register_and_login(
        session: requests.Session, base_url: str, *, prefix: str
    ) -> tuple[str, dict]:
        uname = _unique(prefix)
        reg = session.post(
            f"{base_url}/api/v1/user/register",
            json={
                "username": uname,
                "email": f"{uname}@example.com",
                "password": "Baihua-test-password!",
            },
        )
        assert reg.status_code == 201, reg.text
        login = session.post(
            f"{base_url}/api/v1/user/login",
            json={"username": uname, "password": "Baihua-test-password!"},
        )
        assert login.status_code == 200, login.text
        body = login.json()
        return body["data"]["token"], body["data"]["user"]

    def test_patch_without_auth(
        self, session: requests.Session, base_url: str
    ) -> None:
        resp = session.patch(
            f"{base_url}/api/v1/user/me", json={"nickname": "X"}
        )
        assert resp.status_code == 401, resp.text
        assert resp.json()["code"] == "AUTHENTICATION_ERROR"

    def test_update_nickname(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, _ = self._register_and_login(
            session, base_url, prefix="updprof"
        )
        resp = session.patch(
            f"{base_url}/api/v1/user/me",
            json={"nickname": "Gavin"},
            headers=_auth(token),
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()["data"]["user"]
        assert data["nickname"] == "Gavin"
        assert data["contact_methods"] == []

    def test_update_phone_e164(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, _ = self._register_and_login(
            session, base_url, prefix="updprof"
        )
        resp = session.post(
            f"{base_url}/api/v1/user/me/contact-methods",
            json={"type": "phone", "label": "Mobile", "value": "+8613800000000"},
            headers=_auth(token),
        )
        assert resp.status_code == 201, resp.text
        entry = resp.json()["data"]["entry"]
        assert entry["value"] == "+8613800000000"
        assert entry["visibility"] == "private"

    def test_partial_update_keeps_other_field(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, _ = self._register_and_login(
            session, base_url, prefix="updprof"
        )
        first = session.patch(
            f"{base_url}/api/v1/user/me",
            json={"nickname": "Gavin"},
            headers=_auth(token),
        )
        assert first.status_code == 200, first.text

        second = session.post(
            f"{base_url}/api/v1/user/me/contact-methods",
            json={"type": "phone", "label": "Mobile", "value": "+8613800000000"},
            headers=_auth(token),
        )
        assert second.status_code == 201, second.text
        data = session.get(f"{base_url}/api/v1/user/me", headers=_auth(token)).json()["data"]["user"]
        assert data["nickname"] == "Gavin"
        assert data["contact_methods"] == [second.json()["data"]["entry"]]

    def test_null_clears_nickname(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, _ = self._register_and_login(
            session, base_url, prefix="updprof"
        )
        set_resp = session.patch(
            f"{base_url}/api/v1/user/me",
            json={"nickname": "Gavin"},
            headers=_auth(token),
        )
        assert set_resp.status_code == 200, set_resp.text

        clear_resp = session.patch(
            f"{base_url}/api/v1/user/me",
            json={"nickname": None},
            headers=_auth(token),
        )
        assert clear_resp.status_code == 200, clear_resp.text
        assert clear_resp.json()["data"]["user"]["nickname"] is None

    def test_empty_body_rejected(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, _ = self._register_and_login(
            session, base_url, prefix="updprof"
        )
        resp = session.patch(
            f"{base_url}/api/v1/user/me", json={}, headers=_auth(token)
        )
        assert resp.status_code == 400, resp.text
        assert resp.json()["code"] == "BAD_REQUEST_ERROR"

    def test_nickname_too_long_rejected(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, _ = self._register_and_login(
            session, base_url, prefix="updprof"
        )
        resp = session.patch(
            f"{base_url}/api/v1/user/me",
            json={"nickname": "x" * 41},
            headers=_auth(token),
        )
        assert resp.status_code == 400, resp.text
        assert resp.json()["code"] == "VALIDATION_ERROR"

    def test_phone_not_e164_rejected(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, _ = self._register_and_login(
            session, base_url, prefix="updprof"
        )
        for bad in ("13800000000", "+08613800000000", "+1234abc", "++8613800000000"):
            resp = session.post(
                f"{base_url}/api/v1/user/me/contact-methods",
                json={"type": "phone", "label": "Mobile", "value": bad},
                headers=_auth(token),
            )
            assert resp.status_code == 400, f"{bad}: {resp.text}"
            assert resp.json()["code"] == "VALIDATION_ERROR"


    def test_profile_visibility_and_expiration(self, session, base_url):
        token, account = _register_and_login(session, base_url, prefix="profile")
        viewer, _ = _register_and_login(session, base_url, prefix="viewer")
        endpoint = f"{base_url}/api/v1/user"
        owner_headers = _auth(token)
        initial = session.get(f"{endpoint}/me", headers=owner_headers).json()["data"]["user"]
        assert initial["visibility"]["birthday"] == "private"
        assert initial["visibility"]["nickname"] == "authenticated"
        assert initial["social_links"] == []
        fields = {
            "nickname": "林" * 40, "bio": "👨‍👩‍👧‍👦" * 200, "about": "First line\nSecond line",
            "birthday_month": 2, "birthday_day": 29, "time_zone": "Asia/Shanghai",
            "status_message": "Away", "status_expires_at": "2020-01-01T00:00:00Z",
            "visibility": {"nickname": "private", "time_zone": "authenticated"},
        }
        response = session.patch(f"{endpoint}/me", headers=owner_headers, json=fields)
        assert response.status_code == 200, response.text
        owner = response.json()["data"]["user"]
        assert owner["nickname"] == fields["nickname"]
        assert owner["status_message"] == "Away"
        assert owner["created_at"] == initial["created_at"]
        assert owner["updated_at"] != initial["updated_at"]
        for invalid in [
            {"birthday_month": 2}, {"birthday_month": 2, "birthday_day": 30},
            {"time_zone": "invalid/zone"}, {"visibility": {"birthday_day": "authenticated"}},
            {"user_id": None}, {"nickname": "林" * 41},
        ]:
            assert session.patch(f"{endpoint}/me", headers=owner_headers, json=invalid).status_code == 400
        public = session.get(f"{endpoint}/{account['username']}", headers=_auth(viewer)).json()["data"]["user"]
        assert public["time_zone"] == "Asia/Shanghai"
        assert public["about"] == fields["about"]
        assert not public.keys() & {"nickname", "birthday_month", "birthday_day", "status_message",
                                    "status_expires_at", "email", "visibility", "created_at", "updated_at"}
        search = session.get(f"{endpoint}/search", headers=_auth(viewer), params={"username": account["username"]})
        assert set(search.json()["data"]["users"][0]) == {"username", "avatar", "bio"}
        cleared = session.patch(f"{endpoint}/me", headers=owner_headers, json={
            "birthday_month": None, "birthday_day": None, "status_message": None,
        }).json()["data"]["user"]
        assert cleared["birthday_day"] is None and cleared["status_expires_at"] is None

    def test_profile_entries_are_independent(self, session, base_url):
        token, account = _register_and_login(session, base_url, prefix="entries")
        viewer, _ = _register_and_login(session, base_url, prefix="viewer")
        endpoint = f"{base_url}/api/v1/user"
        headers = _auth(token)
        collections = {
            "social-links": {"platform": "Portfolio", "url": "https://example.org"},
            "contact-methods": {"type": "email", "label": "Work", "value": "hello@example.org"},
            "languages": {"language": "English"},
            "interests": {"interest": "Chess"},
        }
        for collection, fields in collections.items():
            address = f"{endpoint}/me/{collection}"
            created = session.post(address, headers=headers, json=fields)
            assert created.status_code == 201, created.text
            entry = created.json()["data"]["entry"]
            assert entry["visibility"] == "private"
            item = f"{address}/{entry['id']}"
            assert session.patch(item, headers=_auth(viewer), json={"visibility": "authenticated"}).status_code == 404
            assert session.delete(item, headers=_auth(viewer)).status_code == 404
            public = session.get(f"{endpoint}/{account['username']}", headers=_auth(viewer)).json()["data"]["user"]
            assert public[collection.replace("-", "_")] == []
            session.patch(item, headers=headers, json={"visibility": "authenticated"}).raise_for_status()
            public = session.get(f"{endpoint}/{account['username']}", headers=_auth(viewer)).json()["data"]["user"]
            assert public[collection.replace("-", "_")] == [{"id": entry["id"], "position": 0, **fields}]
            session.delete(item, headers=headers).raise_for_status()
        address = f"{endpoint}/me/languages"
        entries = [session.post(address, headers=headers, json={"language": language}).json()["data"]["entry"]
                   for language in ("English", "中文")]

        def reorder(position):
            return requests.patch(f"{address}/{entries[position]['id']}", headers=headers,
                                  json={"position": 2 - position}, timeout=10)

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
            for response in executor.map(reorder, range(2)):
                assert response.status_code == 200, response.text
        languages = session.get(f"{endpoint}/me", headers=headers).json()["data"]["user"]["languages"]
        assert [entry["language"] for entry in languages] == ["中文", "English"]


class TestChangePassword:
    """PATCH /api/v1/user/me/password changes the caller's password."""

    @staticmethod
    def _register_and_login(
        session: requests.Session, base_url: str, *, prefix: str
    ) -> tuple[str, dict]:
        uname = _unique(prefix)
        reg = session.post(
            f"{base_url}/api/v1/user/register",
            json={
                "username": uname,
                "email": f"{uname}@example.com",
                "password": "Baihua-test-password!",
            },
        )
        assert reg.status_code == 201, reg.text
        login = session.post(
            f"{base_url}/api/v1/user/login",
            json={"username": uname, "password": "Baihua-test-password!"},
        )
        assert login.status_code == 200, login.text
        body = login.json()
        return body["data"]["token"], body["data"]["user"]

    def test_change_without_auth(
        self, session: requests.Session, base_url: str
    ) -> None:
        resp = session.patch(
            f"{base_url}/api/v1/user/me/password",
            json={"old_password": "Baihua-test-password!", "new_password": "Baihua-new-password!"},
        )
        assert resp.status_code == 401, resp.text
        assert resp.json()["code"] == "AUTHENTICATION_ERROR"

    def test_wrong_old_password_rejected(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, user = self._register_and_login(
            session, base_url, prefix="chgpw"
        )
        resp = session.patch(
            f"{base_url}/api/v1/user/me/password",
            json={"old_password": "Wrong-password!", "new_password": "Baihua-new-password!"},
            headers=_auth(token),
        )
        assert resp.status_code == 401, resp.text
        assert resp.json()["code"] == "AUTHENTICATION_ERROR"

    def test_empty_passwords_rejected(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, _ = self._register_and_login(
            session, base_url, prefix="chgpw"
        )
        resp = session.patch(
            f"{base_url}/api/v1/user/me/password",
            json={"old_password": "", "new_password": ""},
            headers=_auth(token),
        )
        assert resp.status_code == 400, resp.text
        assert resp.json()["code"] == "VALIDATION_ERROR"

    def test_long_password_change_is_rejected(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, user = self._register_and_login(session, base_url, prefix="longchange")
        response = session.patch(
            f"{base_url}/api/v1/user/me/password",
            json={"old_password": "Baihua-test-password!", "new_password": "x" * 1025},
            headers=_auth(token),
        )
        assert response.status_code == 400, response.text
        assert "Password must be at most 1024 bytes." in response.json()["message"]

        login = session.post(
            f"{base_url}/api/v1/user/login",
            json={"username": user["username"], "password": "Baihua-test-password!"},
        )
        assert login.status_code == 200, login.text

    def test_change_password_rotates_login(
        self, session: requests.Session, base_url: str, mail_capture
    ) -> None:
        token, user = self._register_and_login(
            session, base_url, prefix="chgpw"
        )
        resp = session.patch(
            f"{base_url}/api/v1/user/me/password",
            json={"old_password": "Baihua-test-password!", "new_password": "Baihua-new-password!"},
            headers=_auth(token),
        )
        assert resp.status_code == 202, resp.text
        assert resp.json()["data"]["expires_at"]
        before = session.post(f"{base_url}/api/v1/user/login", json={"username": user["username"], "password": "Baihua-test-password!"})
        assert before.status_code == 200, before.text
        confirmation = confirm_password_change(session, base_url, mail_capture, user["email"])
        assert confirmation.status_code == 200, confirmation.text
        assert confirmation.json()["data"] is None

        old_login = session.post(
            f"{base_url}/api/v1/user/login",
            json={"username": user["username"], "password": "Baihua-test-password!"},
        )
        assert old_login.status_code == 401, old_login.text

        new_login = session.post(
            f"{base_url}/api/v1/user/login",
            json={"username": user["username"], "password": "Baihua-new-password!"},
        )
        assert new_login.status_code == 200, new_login.text

    def test_change_password_closes_existing_socket(
        self, session: requests.Session, base_url: str, mail_capture
    ) -> None:
        token, user = self._register_and_login(session, base_url, prefix="chgpwsocket")
        socket = websocket.create_connection(
            f"{base_url.replace('http', 'ws')}/websocket",
            suppress_origin=True,
            header={"authorization": f"Bearer {token}"},
            timeout=3,
        )
        try:
            assert json.loads(socket.recv())["type"] == "connected"
            response = session.patch(
                f"{base_url}/api/v1/user/me/password",
                json={"old_password": "Baihua-test-password!", "new_password": "Baihua-new-password!"},
                headers=_auth(token),
            )
            assert response.status_code == 202, response.text
            confirmation = confirm_password_change(session, base_url, mail_capture, user["email"])
            assert confirmation.status_code == 200, confirmation.text
            socket.settimeout(3)
            assert json.loads(socket.recv())["data"]["reason"] == "SESSION_REVOKED"
            assert socket.recv() == ""
        finally:
            socket.close()


class TestLogout:
    """POST /api/v1/user/me/logout revokes the current token on all devices."""

    @staticmethod
    def _register_and_login(
        session: requests.Session, base_url: str, *, prefix: str
    ) -> tuple[str, dict]:
        uname = _unique(prefix)
        reg = session.post(
            f"{base_url}/api/v1/user/register",
            json={
                "username": uname,
                "email": f"{uname}@example.com",
                "password": "Baihua-test-password!",
            },
        )
        assert reg.status_code == 201, reg.text
        login = session.post(
            f"{base_url}/api/v1/user/login",
            json={"username": uname, "password": "Baihua-test-password!"},
        )
        assert login.status_code == 200, login.text
        body = login.json()
        return body["data"]["token"], body["data"]["user"]

    def test_logout_without_auth(
        self, session: requests.Session, base_url: str
    ) -> None:
        resp = session.post(f"{base_url}/api/v1/user/me/logout")
        assert resp.status_code == 401, resp.text
        assert resp.json()["code"] == "AUTHENTICATION_ERROR"

    def test_logout_invalidates_token_and_relogin_works(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, user = self._register_and_login(
            session, base_url, prefix="logout"
        )
        resp = session.post(
            f"{base_url}/api/v1/user/me/logout", headers=_auth(token)
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["code"] == "SUCCESS"
        assert body["data"] is None

        # The pre-logout token must now be rejected everywhere.
        protected = session.get(
            f"{base_url}/api/v1/user/{user['username']}", headers=_auth(token)
        )
        assert protected.status_code == 401, protected.text
        assert protected.json()["code"] == "AUTHENTICATION_ERROR"

        # A fresh login issues a token that works again.
        login = session.post(
            f"{base_url}/api/v1/user/login",
            json={"username": user["username"], "password": "Baihua-test-password!"},
        )
        assert login.status_code == 200, login.text
        new_token = login.json()["data"]["token"]
        ok = session.get(
            f"{base_url}/api/v1/user/{user['username']}", headers=_auth(new_token)
        )
        assert ok.status_code == 200, ok.text

    def test_logout_closes_existing_sockets(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, _ = self._register_and_login(session, base_url, prefix="logoutsocket")
        sockets = [
            websocket.create_connection(
                f"{base_url.replace('http', 'ws')}/websocket",
                suppress_origin=True,
                header={"authorization": f"Bearer {token}"},
                timeout=3,
            )
            for _ in range(2)
        ]
        try:
            for socket in sockets:
                assert json.loads(socket.recv())["type"] == "connected"
            response = session.post(
                f"{base_url}/api/v1/user/me/logout", headers=_auth(token)
            )
            assert response.status_code == 200, response.text
            for socket in sockets:
                socket.settimeout(3)
                assert json.loads(socket.recv())["data"]["reason"] == "SESSION_REVOKED"
                assert socket.recv() == ""
        finally:
            for socket in sockets:
                socket.close()

    def test_revoked_socket_rejects_every_application_event(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, user = self._register_and_login(session, base_url, prefix="revokedevents")
        room_id = str(uuid.uuid4())
        messages = [
            {"type": "typing", "room_id": room_id},
            {"type": "pong"},
            {"type": "send_message", "data": {"room_id": room_id, "content": "text"}},
            {"type": "encrypt_request", "data": {"room_id": room_id}},
            {"type": "encrypt_accept", "data": {"room_id": room_id}},
            {"type": "encrypt_ready", "data": {"room_id": room_id}},
            {"type": "encrypt_message", "data": {"room_id": room_id}},
            {"type": "encrypt_leave", "data": {"room_id": room_id}},
        ]
        sockets = [
            websocket.create_connection(
                f"{base_url.replace('http', 'ws')}/websocket",
                suppress_origin=True,
                header={"authorization": f"Bearer {token}"},
                timeout=3,
            )
            for _ in messages
        ]
        try:
            for socket in sockets:
                assert json.loads(socket.recv())["type"] == "connected"
            with psycopg2.connect(
                host=os.environ["POSTGRES_HOST"],
                port=os.environ["POSTGRES_PORT"],
                user=os.environ["POSTGRES_USER"],
                password=os.environ["POSTGRES_PASSWORD"],
                dbname=os.environ["POSTGRES_DB"],
            ) as connection:
                with connection.cursor() as cursor:
                    cursor.execute(
                        "UPDATE users SET token_version = token_version + 1 WHERE username = %s",
                        (user["username"],),
                    )
            for socket, message in zip(sockets, messages):
                socket.send(json.dumps(message))
                socket.settimeout(3)
                error_message = json.loads(socket.recv())
                assert error_message["type"] == "error"
                assert error_message["data"]["reason"] == "SESSION_REVOKED"
                assert socket.recv() == ""
        finally:
            for socket in sockets:
                socket.close()


class TestDeleteAccount:
    """DELETE /api/v1/user/me deletes the caller after password verification."""

    @staticmethod
    def _register_and_login(
        session: requests.Session, base_url: str, *, prefix: str
    ) -> tuple[str, dict]:
        uname = _unique(prefix)
        reg = session.post(
            f"{base_url}/api/v1/user/register",
            json={
                "username": uname,
                "email": f"{uname}@example.com",
                "password": "Baihua-test-password!",
            },
        )
        assert reg.status_code == 201, reg.text
        login = session.post(
            f"{base_url}/api/v1/user/login",
            json={"username": uname, "password": "Baihua-test-password!"},
        )
        assert login.status_code == 200, login.text
        body = login.json()
        return body["data"]["token"], body["data"]["user"]

    def test_delete_without_auth(
        self, session: requests.Session, base_url: str
    ) -> None:
        resp = session.delete(f"{base_url}/api/v1/user/me")
        assert resp.status_code == 401, resp.text
        assert resp.json()["code"] == "AUTHENTICATION_ERROR"

    def test_delete_without_password_rejected(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, _ = self._register_and_login(
            session, base_url, prefix="delacct"
        )
        resp = session.delete(
            f"{base_url}/api/v1/user/me", json={}, headers=_auth(token)
        )
        assert resp.status_code == 400, resp.text
        assert resp.json()["code"] == "INVALID_JSON_ERROR"

    def test_delete_with_empty_password_rejected(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, _ = self._register_and_login(
            session, base_url, prefix="delacct"
        )
        resp = session.delete(
            f"{base_url}/api/v1/user/me",
            json={"password": ""},
            headers=_auth(token),
        )
        assert resp.status_code == 400, resp.text
        assert resp.json()["code"] == "VALIDATION_ERROR"

    def test_delete_with_wrong_password_rejected(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, _ = self._register_and_login(
            session, base_url, prefix="delacct"
        )
        resp = session.delete(
            f"{base_url}/api/v1/user/me",
            json={"password": "Wrong-password!"},
            headers=_auth(token),
        )
        assert resp.status_code == 401, resp.text
        assert resp.json()["code"] == "AUTHENTICATION_ERROR"

    def test_delete_account_success(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, user = self._register_and_login(
            session, base_url, prefix="delacct"
        )
        with database_connection() as connection, connection.cursor() as cursor:
            cursor.execute("SELECT id FROM users WHERE username = %s", (user["username"],))
            identifier = cursor.fetchone()[0]
        session.post(f"{base_url}/api/v1/user/me/interests", headers=_auth(token), json={"interest": "Chess"}).raise_for_status()
        resp = session.delete(
            f"{base_url}/api/v1/user/me",
            json={"password": "Baihua-test-password!"},
            headers=_auth(token),
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["code"] == "SUCCESS"
        assert body["data"] is None

        with database_connection() as connection, connection.cursor() as cursor:
            for table in ("user_profiles", "user_profile_visibility", "user_profile_interests"):
                cursor.execute(f"SELECT count(*) FROM {table} WHERE user_id = %s", (identifier,))
                assert cursor.fetchone()[0] == 0

        # The deleted account no longer exists: the old token is rejected...
        protected = session.get(
            f"{base_url}/api/v1/user/{user['username']}", headers=_auth(token)
        )
        assert protected.status_code == 401, protected.text
        assert protected.json()["code"] == "AUTHENTICATION_ERROR"

        # ...and the credentials cannot log in again.
        login = session.post(
            f"{base_url}/api/v1/user/login",
            json={"username": user["username"], "password": "Baihua-test-password!"},
        )
        assert login.status_code == 401, login.text
        assert login.json()["code"] == "AUTHENTICATION_ERROR"


class TestProfileBioAvatar:
    """PATCH /api/v1/user/me supports the public bio and avatar fields."""

    @staticmethod
    def _register_and_login(
        session: requests.Session, base_url: str, *, prefix: str
    ) -> tuple[str, dict]:
        uname = _unique(prefix)
        reg = session.post(
            f"{base_url}/api/v1/user/register",
            json={
                "username": uname,
                "email": f"{uname}@example.com",
                "password": "Baihua-test-password!",
            },
        )
        assert reg.status_code == 201, reg.text
        login = session.post(
            f"{base_url}/api/v1/user/login",
            json={"username": uname, "password": "Baihua-test-password!"},
        )
        assert login.status_code == 200, login.text
        body = login.json()
        return body["data"]["token"], body["data"]["user"]

    def test_set_bio_and_avatar(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, _ = self._register_and_login(
            session, base_url, prefix="bioavt"
        )
        resp = session.patch(
            f"{base_url}/api/v1/user/me",
            json={
                "bio": "Rust enjoyer. 百花用户.",
                "avatar": "https://example.com/avatar.png",
            },
            headers=_auth(token),
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()["data"]["user"]
        assert data["bio"] == "Rust enjoyer. 百花用户."
        assert data["avatar"] == "https://example.com/avatar.png"

    def test_public_profile_shows_bio_and_avatar(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, user = self._register_and_login(
            session, base_url, prefix="bioavt"
        )
        set_resp = session.patch(
            f"{base_url}/api/v1/user/me",
            json={
                "bio": "Hello from the tests.",
                "avatar": "http://example.com/avatar.png",
            },
            headers=_auth(token),
        )
        assert set_resp.status_code == 200, set_resp.text

        resp = session.get(
            f"{base_url}/api/v1/user/{user['username']}", headers=_auth(token)
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()["data"]["user"]
        assert data["bio"] == "Hello from the tests."
        assert data["avatar"] == "http://example.com/avatar.png"

    def test_null_clears_bio_and_avatar(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, _ = self._register_and_login(
            session, base_url, prefix="bioavt"
        )
        set_resp = session.patch(
            f"{base_url}/api/v1/user/me",
            json={
                "bio": "Temporary bio.",
                "avatar": "https://example.com/avatar.png",
            },
            headers=_auth(token),
        )
        assert set_resp.status_code == 200, set_resp.text

        clear_resp = session.patch(
            f"{base_url}/api/v1/user/me",
            json={"bio": None, "avatar": None},
            headers=_auth(token),
        )
        assert clear_resp.status_code == 200, clear_resp.text
        data = clear_resp.json()["data"]["user"]
        assert data["bio"] is None
        assert data["avatar"] is None

    def test_bio_too_long_rejected(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, _ = self._register_and_login(
            session, base_url, prefix="bioavt"
        )
        resp = session.patch(
            f"{base_url}/api/v1/user/me",
            json={"bio": "x" * 201},
            headers=_auth(token),
        )
        assert resp.status_code == 400, resp.text
        assert resp.json()["code"] == "VALIDATION_ERROR"

    def test_avatar_without_http_scheme_rejected(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, _ = self._register_and_login(
            session, base_url, prefix="bioavt"
        )
        for bad in ("ftp://example.com/avatar.png", "example.com/avatar.png"):
            resp = session.patch(
                f"{base_url}/api/v1/user/me",
                json={"avatar": bad},
                headers=_auth(token),
            )
            assert resp.status_code == 400, f"{bad}: {resp.text}"
            assert resp.json()["code"] == "VALIDATION_ERROR"


class TestAvatarUpload:
    """POST /api/v1/user/me/avatar uploads an image stored under /static/avatars/."""

    @staticmethod
    def image_payload(
        color: bytes = b"\xff\x00\x00", width: int = 1, height: int = 1
    ) -> bytes:
        def chunk(name: bytes, data: bytes) -> bytes:
            return (
                struct.pack(">I", len(data))
                + name
                + data
                + struct.pack(">I", zlib.crc32(name + data))
            )

        return (
            b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"\x00" + color))
            + chunk(b"IEND", b"")
        )

    @staticmethod
    def _register_and_login(
        session: requests.Session, base_url: str, *, prefix: str
    ) -> tuple[str, dict]:
        uname = _unique(prefix)
        reg = session.post(
            f"{base_url}/api/v1/user/register",
            json={
                "username": uname,
                "email": f"{uname}@example.com",
                "password": "Baihua-test-password!",
            },
        )
        assert reg.status_code == 201, reg.text
        login = session.post(
            f"{base_url}/api/v1/user/login",
            json={"username": uname, "password": "Baihua-test-password!"},
        )
        assert login.status_code == 200, login.text
        body = login.json()
        return body["data"]["token"], body["data"]["user"]

    def test_upload_avatar_success(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, user = self._register_and_login(session, base_url, prefix="avtup")
        resp = session.post(
            f"{base_url}/api/v1/user/me/avatar",
            files={"file": ("a.png", self.image_payload(), "image/png")},
            headers=_auth(token),
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["code"] == "SUCCESS"
        assert re.fullmatch(r"/static/avatars/[0-9a-f-]{36}\.png", body["data"]["user"]["avatar"])

    def test_serve_uploaded_avatar(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, _ = self._register_and_login(session, base_url, prefix="avtsrv")
        upload = session.post(
            f"{base_url}/api/v1/user/me/avatar",
            files={"file": ("a.png", self.image_payload(), "image/png")},
            headers=_auth(token),
        )
        assert upload.status_code == 200, upload.text
        avatar_path = upload.json()["data"]["user"]["avatar"]

        assert session.get(f"{base_url}{avatar_path}").status_code == 401
        viewer, _ = _register_and_login(session, base_url, prefix="avtviewer")
        assert session.get(f"{base_url}{avatar_path}", headers=_auth(viewer)).status_code == 200
        session.patch(f"{base_url}/api/v1/user/me", headers=_auth(token), json={"visibility": {"avatar": "private"}}).raise_for_status()
        assert session.get(f"{base_url}{avatar_path}", headers=_auth(viewer)).status_code == 404
        resp = session.get(f"{base_url}{avatar_path}", headers=_auth(token))
        assert resp.status_code == 200, resp.text
        assert resp.headers["Content-Type"] == "image/png"
        assert resp.content.startswith(b"\x89PNG\r\n\x1a\n")
        assert resp.headers["Cache-Control"] == "no-store"

    def test_replacement_uses_independent_media_filename(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, user = self._register_and_login(session, base_url, prefix="avtreplace")
        first = session.post(
            f"{base_url}/api/v1/user/me/avatar",
            files={"file": ("first.png", self.image_payload(), "image/png")},
            headers=_auth(token),
        )
        expected_path = first.json()["data"]["user"]["avatar"]
        first_bytes = session.get(f"{base_url}{expected_path}", headers=_auth(token)).content
        second = session.post(
            f"{base_url}/api/v1/user/me/avatar",
            files={"file": ("second.png", self.image_payload(b"\x00\xff\x00"), "image/png")},
            headers=_auth(token),
        )
        assert first.status_code == second.status_code == 200
        assert first.json()["data"]["user"]["avatar"] == expected_path
        assert second.json()["data"]["user"]["avatar"] != expected_path
        assert session.get(f"{base_url}{expected_path}", headers=_auth(token)).status_code == 404
        assert session.get(f"{base_url}{second.json()['data']['user']['avatar']}", headers=_auth(token)).content != first_bytes

        session.patch(f"{base_url}/api/v1/user/me", headers=_auth(token), json={"avatar": None}).raise_for_status()
        assert session.get(f"{base_url}{second.json()['data']['user']['avatar']}", headers=_auth(token)).status_code == 404

    def test_rejects_spoofed_image_content(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, user = self._register_and_login(session, base_url, prefix="avtspoof")
        response = session.post(
            f"{base_url}/api/v1/user/me/avatar",
            files={"file": ("malicious.png", b"\x89PNG\r\n\x1a\n<script>alert(1)</script>", "image/png")},
            headers=_auth(token),
        )
        assert response.status_code == 400
        assert response.json()["code"] == "VALIDATION_ERROR"
        assert session.get(f"{base_url}/api/v1/user/{user['username']}", headers=_auth(token)).json()["data"]["user"]["avatar"] is None

    def test_rejects_mismatched_media_type(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, _ = self._register_and_login(session, base_url, prefix="avtmismatch")
        response = session.post(
            f"{base_url}/api/v1/user/me/avatar",
            files={"file": ("disguised.jpg", self.image_payload(), "image/jpeg")},
            headers=_auth(token),
        )
        assert response.status_code == 400
        assert "does not match" in response.json()["message"]

    def test_rejects_excessive_source_pixels(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, _ = self._register_and_login(session, base_url, prefix="avtpixels")
        response = session.post(
            f"{base_url}/api/v1/user/me/avatar",
            files={"file": ("huge.png", self.image_payload(width=5000, height=5000), "image/png")},
            headers=_auth(token),
        )
        assert response.status_code == 400
        assert "dimensions exceed" in response.json()["message"]

    def test_upload_requires_auth(
        self, session: requests.Session, base_url: str
    ) -> None:
        resp = session.post(
            f"{base_url}/api/v1/user/me/avatar",
            files={"file": ("a.png", self.image_payload(), "image/png")},
        )
        assert resp.status_code == 401, resp.text
        assert resp.json()["code"] == "AUTHENTICATION_ERROR"

    def test_upload_oversize_rejected(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, _ = self._register_and_login(session, base_url, prefix="avtbig")
        resp = session.post(
            f"{base_url}/api/v1/user/me/avatar",
            files={"file": ("big.png", b"x" * (2 * 1024 * 1024 + 1), "image/png")},
            headers=_auth(token),
        )
        assert resp.status_code == 413, resp.text
        assert resp.json()["code"] == "PAYLOAD_TOO_LARGE_ERROR"

    def test_upload_non_image_rejected(
        self, session: requests.Session, base_url: str
    ) -> None:
        token, _ = self._register_and_login(session, base_url, prefix="avttxt")
        resp = session.post(
            f"{base_url}/api/v1/user/me/avatar",
            files={"file": ("a.txt", b"hello", "text/plain")},
            headers=_auth(token),
        )
        assert resp.status_code == 400, resp.text
        assert resp.json()["code"] == "VALIDATION_ERROR"

    def test_upload_missing_field(
        self, session: requests.Session, base_url: str
    ) -> None:
        """
        A multipart body without the 'file' field must be rejected.

        Note: passing files={} sends no multipart Content-Type at all, which
        axum rejects as an invalid boundary before the handler runs (plain
        400, not VALIDATION_ERROR), so a real multipart body containing an
        unrelated field is used to exercise the handler's missing-field branch.
        """
        token, _ = self._register_and_login(session, base_url, prefix="avtnof")
        resp = session.post(
            f"{base_url}/api/v1/user/me/avatar",
            files={"unexpected": ("a.txt", b"hello", "text/plain")},
            headers=_auth(token),
        )
        assert resp.status_code == 400, resp.text
        assert resp.json()["code"] == "VALIDATION_ERROR"
