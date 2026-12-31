"""Verify password policy, salted storage, and migration of existing credentials."""

import uuid

import bcrypt
import pytest

from database_support import database_connection
from conftest import confirm_password_change, open_verification_link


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

    def test_legacy_short_password_upgrades_only_after_success(self, session, base_url, mail_capture):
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
        assert changed.status_code == 202, changed.text
        confirmed = confirm_password_change(session, base_url, mail_capture, f"{username}@example.test")
        assert confirmed.status_code == 200, confirmed.text


    def test_blocklisted_password_rejected(self, session, base_url):
        username = f"blocked-{uuid.uuid4().hex[:12]}"
        response = session.post(f"{base_url}/api/v1/user/register", json={"username": username, "email": f"{username}@example.test", "password": "passwordpassword"})
        assert response.status_code == 400, response.text
        assert "commonly used or compromised" in response.json()["message"]

    def test_weak_argon2_parameters_upgrade_after_success(self, session, base_url):
        username = registered_account(session, base_url)
        # Generated with Argon2id version 19, 8 MiB, one iteration, one lane, and the password above.
        weak_hash = "$argon2id$v=19$m=8192,t=1,p=1$YmFpaHVhLXRlc3Qtc2FsdA$LIW/GduE6ik8Ca0kuBsu8D82yCntC+YO1fHWK/tx3eo"
        with database_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute("UPDATE users SET password = %s WHERE username = %s", (weak_hash, username))
        rejected = session.post(f"{base_url}/api/v1/user/login", json={"username": username, "password": "incorrect"})
        assert rejected.status_code == 401, rejected.text
        assert stored_password(username) == weak_hash
        login = session.post(f"{base_url}/api/v1/user/login", json={"username": username, "password": PASSWORD})
        assert login.status_code == 200, login.text
        assert stored_password(username).startswith("$argon2id$v=19$m=19456,t=2,p=1$")

    def test_account_cooldown_applies_to_email_and_username(self, session, base_url):
        username = registered_account(session, base_url)
        for attempt in range(5):
            response = session.post(f"{base_url}/api/v1/user/login", json={"username": username, "password": "incorrect"})
            assert response.status_code == 401, response.text
        limited = session.post(f"{base_url}/api/v1/user/login", json={"email": f"{username}@example.test", "password": PASSWORD})
        assert limited.status_code == 429, limited.text
        import time
        time.sleep(1.1)
        successful = session.post(f"{base_url}/api/v1/user/login", json={"email": f"{username}@example.test", "password": PASSWORD})
        assert successful.status_code == 200, successful.text
        failed = session.post(f"{base_url}/api/v1/user/login", json={"username": username, "password": "incorrect"})
        assert failed.status_code == 401, failed.text
        successful = session.post(f"{base_url}/api/v1/user/login", json={"username": username, "password": PASSWORD})
        assert successful.status_code == 200, successful.text

    def test_password_change_confirmation_is_single_use_and_invalidated_by_logout(self, session, base_url, mail_capture):
        from urllib.parse import parse_qs, urlsplit
        username = registered_account(session, base_url)
        login = session.post(f"{base_url}/api/v1/user/login", json={"username": username, "password": PASSWORD})
        headers = {"Authorization": f"Bearer {login.json()['data']['token']}"}
        original_hash = stored_password(username)
        response = session.patch(f"{base_url}/api/v1/user/me/password", headers=headers, json={"old_password": PASSWORD, "new_password": "new-long-test-password"})
        assert response.status_code == 202, response.text
        link = mail_capture.wait_for_link(f"{username}@example.test", endpoint="confirm-password-change")
        assert open_verification_link(session, base_url, link).status_code == 200
        assert stored_password(username) == original_hash
        token = parse_qs(urlsplit(link).query)["token"][0]
        confirmation = session.post(f"{base_url}/api/v1/user/confirm-password-change", json={"token": token})
        assert confirmation.status_code == 200, confirmation.text
        replay = session.post(f"{base_url}/api/v1/user/confirm-password-change", json={"token": token})
        assert replay.status_code == 400, replay.text
        assert session.patch(f"{base_url}/api/v1/user/me/password", headers=headers, json={"old_password": PASSWORD, "new_password": "new-long-test-password"}).status_code == 401
        # Reset only the isolated fixture's mail budget to exercise a second pending request.
        with database_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute("DELETE FROM email_verification_sends WHERE user_id = (SELECT id FROM users WHERE username = %s)", (username,))
        login = session.post(f"{base_url}/api/v1/user/login", json={"username": username, "password": "new-long-test-password"})
        headers = {"Authorization": f"Bearer {login.json()['data']['token']}"}
        response = session.patch(f"{base_url}/api/v1/user/me/password", headers=headers, json={"old_password": "new-long-test-password", "new_password": PASSWORD})
        assert response.status_code == 202, response.text
        link = mail_capture.wait_for_link(f"{username}@example.test", count=2, endpoint="confirm-password-change")
        token = parse_qs(urlsplit(link).query)["token"][0]
        assert session.post(f"{base_url}/api/v1/user/me/logout", headers=headers).status_code == 200
        assert session.post(f"{base_url}/api/v1/user/confirm-password-change", json={"token": token}).status_code == 400


    def test_failed_password_change_email_does_not_change_password(self, session, base_url, mail_capture):
        username = registered_account(session, base_url)
        login = session.post(f"{base_url}/api/v1/user/login", json={"username": username, "password": PASSWORD})
        headers = {"Authorization": f"Bearer {login.json()['data']['token']}"}
        original_hash = stored_password(username)
        rejection = mail_capture.directory / f"{username}@example.test.reject"
        rejection.touch()
        try:
            response = session.patch(f"{base_url}/api/v1/user/me/password", headers=headers, json={"old_password": PASSWORD, "new_password": "new-long-test-password"})
            assert response.status_code == 503, response.text
        finally:
            rejection.unlink()
        assert stored_password(username) == original_hash
        with database_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT count(*) FROM password_change_requests JOIN users ON users.id = password_change_requests.user_id WHERE username = %s", (username,))
                assert cursor.fetchone() == (0,)
        assert session.post(f"{base_url}/api/v1/user/login", json={"username": username, "password": PASSWORD}).status_code == 200

    def test_expired_request_and_concurrent_confirmations(self, session, base_url, mail_capture):
        from concurrent.futures import ThreadPoolExecutor
        from urllib.parse import parse_qs, urlsplit
        import requests

        username = registered_account(session, base_url)
        login = session.post(f"{base_url}/api/v1/user/login", json={"username": username, "password": PASSWORD})
        headers = {"Authorization": f"Bearer {login.json()['data']['token']}"}
        response = session.patch(f"{base_url}/api/v1/user/me/password", headers=headers, json={"old_password": PASSWORD, "new_password": "new-long-test-password"})
        assert response.status_code == 202, response.text
        first_link = mail_capture.wait_for_link(f"{username}@example.test", endpoint="confirm-password-change")
        first_token = parse_qs(urlsplit(first_link).query)["token"][0]
        with database_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute("UPDATE password_change_requests SET expires_at = now() - interval '1 second' WHERE user_id = (SELECT id FROM users WHERE username = %s)", (username,))
                cursor.execute("DELETE FROM email_verification_sends WHERE user_id = (SELECT id FROM users WHERE username = %s)", (username,))
        assert open_verification_link(session, base_url, first_link).status_code == 400
        assert session.post(f"{base_url}/api/v1/user/confirm-password-change", json={"token": first_token}).status_code == 400
        response = session.patch(f"{base_url}/api/v1/user/me/password", headers=headers, json={"old_password": PASSWORD, "new_password": "new-long-test-password"})
        assert response.status_code == 202, response.text
        link = mail_capture.wait_for_link(f"{username}@example.test", count=2, endpoint="confirm-password-change")
        token = parse_qs(urlsplit(link).query)["token"][0]
        with ThreadPoolExecutor(max_workers=2) as executor:
            confirmations = list(executor.map(lambda _: requests.post(f"{base_url}/api/v1/user/confirm-password-change", json={"token": token}, timeout=15), range(2)))
        assert sorted(response.status_code for response in confirmations) == [200, 400]
        assert session.post(f"{base_url}/api/v1/user/login", json={"username": username, "password": "new-long-test-password"}).status_code == 200
