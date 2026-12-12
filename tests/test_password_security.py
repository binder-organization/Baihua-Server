"""Verify password policy, salted storage, and migration of existing credentials."""

import uuid

import bcrypt
import pytest

from test_email_verification import database_connection


PASSWORD = "Baihua-password-security!"


def registered_account(session, base_url, password=PASSWORD):
    username = f"password-{uuid.uuid4().hex[:12]}"
    response = session.post(
        f"{base_url}/api/v1/user/register",
        json={"username": username, "email": f"{username}@example.test", "password": password},
    )
    assert response.status_code == 201, response.text
    return username


def stored_password(username):
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT password FROM users WHERE username = %s", (username,))
            return cursor.fetchone()[0]


class TestPasswordSecurity:
    @pytest.mark.parametrize("password", ["1", "a" * 14, "界" * 14])
    def test_new_password_requires_fifteen_characters(self, session, base_url, password):
        username = f"short-{uuid.uuid4().hex[:12]}"
        response = session.post(
            f"{base_url}/api/v1/user/register",
            json={"username": username, "email": f"{username}@example.test", "password": password},
        )
        assert response.status_code == 400, response.text
        assert "at least 15 characters" in response.json()["message"]

    def test_unicode_minimum_and_independent_salts(self, session, base_url):
        first = registered_account(session, base_url, password="界" * 15)
        second = registered_account(session, base_url, password="界" * 15)
        first_hash, second_hash = stored_password(first), stored_password(second)
        assert first_hash.startswith("$argon2id$v=19$m=19456,t=2,p=1$")
        assert first_hash != second_hash
        login = session.post(f"{base_url}/api/v1/user/login", json={"username": first, "password": "界" * 15})
        assert login.status_code == 200, login.text

    def test_password_suffix_after_seventy_two_bytes_is_significant(self, session, base_url):
        password = "x" * 72 + "correct-suffix"
        username = registered_account(session, base_url, password=password)
        wrong = session.post(f"{base_url}/api/v1/user/login", json={"username": username, "password": "x" * 72 + "wrong-suffix"})
        assert wrong.status_code == 401, wrong.text
        correct = session.post(f"{base_url}/api/v1/user/login", json={"username": username, "password": password})
        assert correct.status_code == 200, correct.text

    def test_legacy_short_password_upgrades_only_after_success(self, session, base_url):
        username = registered_account(session, base_url)
        legacy_hash = bcrypt.hashpw(b"old", bcrypt.gensalt(rounds=4)).decode()
        with database_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute("UPDATE users SET password = %s WHERE username = %s", (legacy_hash, username))
        wrong = session.post(f"{base_url}/api/v1/user/login", json={"username": username, "password": "wrong"})
        assert wrong.status_code == 401, wrong.text
        assert stored_password(username) == legacy_hash
        login = session.post(f"{base_url}/api/v1/user/login", json={"username": username, "password": "old"})
        assert login.status_code == 200, login.text
        assert stored_password(username).startswith("$argon2id$")
        repeated = session.post(f"{base_url}/api/v1/user/login", json={"username": username, "password": "old"})
        assert repeated.status_code == 200, repeated.text
        headers = {"Authorization": f"Bearer {login.json()['data']['token']}"}
        rejected = session.patch(f"{base_url}/api/v1/user/me/password", headers=headers,
                                 json={"old_password": "old", "new_password": "short"})
        assert rejected.status_code == 400, rejected.text
        changed = session.patch(f"{base_url}/api/v1/user/me/password", headers=headers,
                                json={"old_password": "old", "new_password": PASSWORD})
        assert changed.status_code == 200, changed.text
