from pathlib import Path

import pytest
import requests

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib


def _server_version() -> str:
    cargo_toml = Path(__file__).resolve().parent.parent / "Cargo.toml"
    with open(cargo_toml, "rb") as file:
        data = tomllib.load(file)
    return data["package"]["version"]


class TestGreet:
    @pytest.mark.parametrize(
        ("method", "path", "status"),
        [
            ("GET", "/greet", 200),
            ("GET", "/missing-security-header-test", 404),
            ("GET", "/api/v1/user/search?username=alice", 401),
            ("POST", "/greet", 405),
            ("GET", "/api/v1/user/verify-email?token=invalid", 400),
        ],
    )
    def test_security_headers_cover_success_and_errors(self, session, base_url, method, path, status):
        response = session.request(method, f"{base_url}{path}")
        assert response.status_code == status, response.text
        assert response.headers["Referrer-Policy"] == "no-referrer"
        assert response.headers["X-Content-Type-Options"] == "nosniff"
        assert response.headers["Cache-Control"] == "no-store"
        assert response.headers["Content-Security-Policy"] == (
            "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
        )

    @pytest.mark.smoke
    def test_greet_ok(self, session: requests.Session, base_url: str):
        resp = session.get(f"{base_url}/greet")
        assert resp.status_code == 200

        body = resp.json()
        assert body["code"] == "SUCCESS"
        assert body["message"] == "Welcome to the test server."
        assert body["response_id"]
        assert body["data"]["server_identity"] == "baihua"
        assert body["data"]["server_version"] == _server_version()
        assert body["data"]["api_version"] == "v1"
        assert body["data"]["uptime_seconds"] >= 0
        assert body["data"]["health"] == {"status": "ok", "database": "reachable"}

    def test_protected_endpoint_error_envelope(self, raw_session, base_url):
        import uuid

        identifiers = set()
        for headers in ({}, {"Authorization": "Bearer invalid"}):
            response = raw_session.get(f"{base_url}/api/v1/user/me", headers=headers)
            assert response.status_code == 401
            body = response.json()
            assert body["code"] == "AUTHENTICATION_ERROR"
            assert body["data"] is None
            assert body["message"]
            identifier = uuid.UUID(body["response_id"])
            assert identifier.version == 7
            assert identifier not in identifiers
            identifiers.add(identifier)
