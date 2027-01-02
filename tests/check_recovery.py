"""Rehearse recovery and rollback using two disposable PostgreSQL projects."""

import hashlib
import os
import subprocess
from contextlib import ExitStack, closing
from pathlib import Path

import psycopg2

from chat_client import _register_and_login, authorization
from conftest import BoundedSession, MailCapture, VerifyingSession
from managed_maintenance import prepare_samples, snapshot
from run_tests import PROJECT_ROOT, TestRun, choose_port, log
from test_stickers_and_reactions import IMAGE


def database_snapshot(service):
    environment = service.environment
    with closing(psycopg2.connect(
        host=environment["POSTGRES_HOST"], port=environment["POSTGRES_PORT"],
        dbname=environment["POSTGRES_DB"], user=environment["POSTGRES_USER"],
        password=environment["POSTGRES_PASSWORD"], connect_timeout=5,
    )) as connection:
        return snapshot(connection, 1)


def database_archive(service, archive, restore):
    command = (
        'PGPASSWORD="$BAIHUA_DB_PASSWORD" pg_restore --exit-on-error --no-owner '
        '-U "$BAIHUA_DB_ROLE" -d "$POSTGRES_DB"'
        if restore else
        'PGPASSWORD="$BAIHUA_DB_PASSWORD" pg_dump -U "$BAIHUA_DB_ROLE" -d "$POSTGRES_DB" -Fc'
    )
    with archive.open("rb" if restore else "xb") as stream:
        subprocess.run(
            service.compose_command("exec", "-T", "database", "sh", "-c", command),
            cwd=PROJECT_ROOT, env=service.environment, check=True, timeout=60,
            stdin=stream if restore else subprocess.DEVNULL,
            stdout=subprocess.DEVNULL if restore else stream,
        )


def transfer_snapshot(source, destination):
    backup = source.temporary_directory / "backup"
    backup.mkdir(mode=0o700)
    database_archive(source, backup / "database.dump", restore=False)
    for name in ("avatars", "files"):
        directory = Path(source.environment["BAIHUA_DIR"]) / name
        subprocess.run(["tar", "-C", directory, "-cf", backup / f"{name}.tar", "."],
                       check=True, timeout=30)

    destination.start_database()
    database_archive(destination, backup / "database.dump", restore=True)
    for name in ("avatars", "files"):
        directory = Path(destination.environment["BAIHUA_DIR"]) / name
        directory.mkdir()
        subprocess.run(["tar", "-C", directory, "-xf", backup / f"{name}.tar"],
                       check=True, timeout=30)


def prepare_ordinary_samples(service):
    base = service.server_url
    with VerifyingSession(base, MailCapture(service.mail_messages_directory)) as client:
        token, account = _register_and_login(client, base, prefix="recovery")
        headers = authorization(token)
        avatar = client.post(f"{base}/api/v1/user/me/avatar", headers=headers,
                             files={"file": ("avatar.png", IMAGE, "image/png")})
        assert avatar.status_code == 200
        avatar_path = avatar.json()["data"]["user"]["avatar"]
        avatar_bytes = client.get(base + avatar_path, headers=headers).content
        assert avatar_bytes
        room = client.post(f"{base}/api/v1/chat/rooms", headers=headers, json={"name": "Recovery"})
        assert room.status_code == 201
        room_identifier = room.json()["data"]["id"]
        content = os.urandom(4096)
        digest = hashlib.sha256(content).hexdigest()
        upload = client.post(
            f"{base}/api/v1/chat/rooms/{room_identifier}/files", headers=headers,
            files={"file": ("recovery.bin", content)}, data={"sha256": digest},
        )
        assert upload.status_code == 201
        download = upload.json()["data"]["file"]["download_url"]

    def verify(server_url):
        with BoundedSession() as client:
            login = client.post(f"{server_url}/api/v1/user/login", json={
                "username": account["username"], "password": "Baihua-test-password!",
            })
            assert login.status_code == 200
            headers = authorization(login.json()["data"]["token"])
            assert client.get(server_url + avatar_path, headers=headers).content == avatar_bytes
            assert client.get(server_url + download, headers=headers).content == content
            return headers

    return digest, verify


def verify_rejection(service, digest):
    files = Path(service.environment["BAIHUA_DIR"]) / "files"
    attachment = files / digest
    original = attachment.read_bytes()
    orphan = files / ("f" * 64)
    orphan.write_bytes(b"pending cleanup")
    attachment.unlink()
    for reason in ("missing referenced files", "file size differs"):
        result = subprocess.run(
            [service.temporary_directory / "baihua-server"], cwd=PROJECT_ROOT,
            env=service.environment, capture_output=True, text=True, timeout=15,
        )
        assert result.returncode != 0 and reason in result.stderr, result.stderr
        assert orphan.read_bytes() == b"pending cleanup"
        attachment.write_bytes(original[:1])
    attachment.write_bytes(original)
    return orphan


def run():
    with ExitStack() as cleanup:
        source = TestRun()
        cleanup.callback(source.cleanup)
        source.prepare_mail_certificates()
        source.start_database()
        source.start_local_mail()
        source.start_local_vault()
        source.start_local_server()
        verify_managed = prepare_samples(source.server_url, source.mail_messages_directory)
        digest, verify_ordinary = prepare_ordinary_samples(source)
        source.stop_process(source.server_process)
        expected = database_snapshot(source)
        log("Initialized a fresh deployment and stopped writes for backup.")

        restored = TestRun()
        cleanup.callback(restored.cleanup)
        port = choose_port()
        restored.write_server_configuration(port)
        restored.server_url = f"http://127.0.0.1:{port}"
        for name in (
            "BAIHUA_ENV", "BAIHUA_SESSION_RETRY_ENCRYPTION_KEY", "BAIHUA_VAULT_TRANSIT_SOCKET",
            "BAIHUA_MAIL_SERVER_ADDRESS", "BAIHUA_MAIL_SERVER_PORT",
            "BAIHUA_MAIL_TRUSTED_ROOT_CERTIFICATE_PATH", "BAIHUA_VERIFICATION_BASE_URL",
        ):
            restored.environment[name] = source.environment[name]
        restored.server_log_file = restored.server_log_path.open("w", encoding="utf-8")
        (restored.temporary_directory / "baihua-server").symlink_to(
            source.temporary_directory / "baihua-server"
        )
        (restored.temporary_directory / "migrations").symlink_to(PROJECT_ROOT / "migrations")
        transfer_snapshot(source, restored)
        assert database_snapshot(restored) == expected
        orphan = verify_rejection(restored, digest)
        log("Rejected missing and truncated attachments before cleanup.")

        restored.launch_server()
        assert not orphan.exists()
        headers = verify_ordinary(restored.server_url)
        verify_managed(restored.server_url)
        log("Verified login, avatar, ordinary and managed files, wrapped keys and access controls.")

        rooms = "/api/v1/chat/rooms"
        with BoundedSession() as client:
            created = client.post(restored.server_url + rooms, headers=headers,
                                  json={"name": "Restored instance only"})
            assert created.status_code == 201
            new_room = rooms + "/" + created.json()["data"]["id"]
        restored.stop_process(restored.server_process)
        source.launch_server()
        headers = verify_ordinary(source.server_url)
        verify_managed(source.server_url)
        with BoundedSession() as client:
            assert client.get(source.server_url + new_room, headers=headers).status_code == 404
        assert database_snapshot(source) == expected
        log("Rolled back to the original deployment and verified independent data.")


if __name__ == "__main__":
    run()
