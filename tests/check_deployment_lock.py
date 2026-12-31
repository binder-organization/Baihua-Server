#!/usr/bin/env python3
"""Exercise deployment lock loss, takeover fencing and startup exclusion."""

import time
import subprocess
import hashlib
import os
import threading
import concurrent.futures

import requests
from contextlib import closing

from run_tests import TestRun, log

ADVISORY_LOCK = "SELECT pg_try_advisory_lock(hashtextextended('baihua-account-deployment', 0))"


def connect(environment):
    import psycopg2

    return psycopg2.connect(
        host=environment["POSTGRES_HOST"],
        port=environment["POSTGRES_PORT"],
        dbname=environment["POSTGRES_DB"],
        user=environment["POSTGRES_USER"],
        password=environment["POSTGRES_PASSWORD"],
        connect_timeout=5,
    )


def one(connection, statement, parameters=()):
    with connection.cursor() as cursor:
        cursor.execute(statement, parameters)
        row = cursor.fetchone()
        return row[0] if row else None


def lock_owner(connection):
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT pid FROM pg_stat_activity WHERE application_name = 'baihua-deployment-lock'"
        )
        rows = [row[0] for row in cursor.fetchall()]
    if len(rows) != 1:
        raise RuntimeError(f"Expected one deployment lock connection, found {rows}.")
    return rows[0]


def wait_for_exit(process, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return True
        time.sleep(0.05)
    return process.poll() is not None


def read_log(test_run):
    test_run.server_log_file.flush()
    return test_run.server_log_path.read_text(encoding="utf-8", errors="replace")


def assert_ownership_rejected(connection, token):
    import psycopg2

    with connection.cursor() as cursor:
        cursor.execute("SELECT set_config('baihua.deployment_owner', %s, false)", (token,))
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT baihua_assert_deployment_ownership()")
    except psycopg2.Error as error:
        if "deployment ownership" not in str(error):
            raise
        return
    raise AssertionError(f"The stale deployment token {token} was still accepted.")


def run():
    test_run = TestRun()
    try:
        test_run.prepare_mail_certificates()
        test_run.start_database()
        test_run.start_local_mail()
        test_run.start_local_vault()
        test_run.start_local_server()

        with closing(connect(test_run.environment)) as connection:
            connection.autocommit = True
            owner = lock_owner(connection)
            old_token = one(connection, "SELECT owner_token FROM deployment_ownership")
            if one(connection, ADVISORY_LOCK):
                raise AssertionError("A second session acquired the deployment lock.")
            with connection.cursor() as cursor:
                cursor.execute("SELECT pg_terminate_backend(%s)", (owner,))

        terminated_at = time.monotonic()
        if not wait_for_exit(test_run.server_process, 15):
            raise RuntimeError("The server kept running after its lock connection was terminated.")
        elapsed = time.monotonic() - terminated_at
        log(f"The server exited {elapsed:.3f}s after its deployment lock connection was terminated.")
        if test_run.server_process.returncode == 0:
            raise RuntimeError("Deployment lock loss exited with a success status.")
        if "deployment lock" not in read_log(test_run).lower():
            raise RuntimeError("The server did not log the deployment lock loss.")

        test_run.launch_server()
        with closing(connect(test_run.environment)) as connection:
            connection.autocommit = True
            new_token = one(connection, "SELECT owner_token FROM deployment_ownership")
            if new_token == old_token:
                raise AssertionError("A restarted server did not take over deployment ownership.")
            assert_ownership_rejected(connection, old_token)
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT set_config('baihua.deployment_owner', %s, false)", (new_token,)
                )
                cursor.execute("SELECT baihua_assert_deployment_ownership()")

            own = connect(test_run.environment)
            try:
                own.autocommit = True
                with own.cursor() as cursor:
                    cursor.execute("SELECT set_config('baihua.deployment_owner', %s, false)", (old_token,))
                try:
                    with own.cursor() as cursor:
                        cursor.execute("UPDATE file_storage_identity SET singleton = singleton")
                except Exception as error:
                    if "deployment ownership" not in str(error):
                        raise
                else:
                    raise AssertionError("A stale ownership token could still modify a table.")
            finally:
                own.close()

            # A transaction that already passed the ownership check must hold a
            # share lock that makes a takeover wait for it to finish.
            holder = connect(test_run.environment)
            try:
                holder.autocommit = False
                with holder.cursor() as cursor:
                    cursor.execute(
                        "SELECT set_config('baihua.deployment_owner', %s, true)", (new_token,)
                    )
                    cursor.execute("SELECT baihua_assert_deployment_ownership()")
                with connection.cursor() as cursor:
                    cursor.execute("SET lock_timeout = '500ms'")
                    try:
                        cursor.execute(
                            "UPDATE deployment_ownership SET acquired_at = clock_timestamp() "
                            "WHERE singleton"
                        )
                    except Exception as error:
                        if getattr(error, "pgcode", None) != "55P03":
                            raise
                    else:
                        raise AssertionError("A takeover did not wait for an ownership-check transaction.")
                    cursor.execute("SET lock_timeout = '0'")
                holder.rollback()
            finally:
                holder.close()

            with connection.cursor() as cursor:
                cursor.execute("SET lock_timeout = '5s'")
                cursor.execute(
                    "UPDATE deployment_ownership SET acquired_at = clock_timestamp() WHERE singleton"
                )
                cursor.execute("SET lock_timeout = '0'")

        test_run.stop_process(test_run.server_process)
        with closing(connect(test_run.environment)) as operator:
            operator.autocommit = True
            if not one(operator, ADVISORY_LOCK):
                raise RuntimeError("The operator could not take the maintenance lock.")
            try:
                try:
                    test_run.launch_server()
                except RuntimeError:
                    pass
                else:
                    raise AssertionError("The server started while an operator held the deployment lock.")
                if test_run.server_process.poll() == 0:
                    raise RuntimeError("A conflicting server start exited successfully.")
                with closing(connect(test_run.environment)) as health_connection:
                    health_connection.autocommit = True
                    if one(
                        health_connection,
                        "SELECT pg_try_advisory_xact_lock(hashtextextended('baihua-account-deployment', 0))",
                    ):
                        raise RuntimeError("The maintenance session lost its deployment lock.")
            finally:
                with operator.cursor() as cursor:
                    cursor.execute(
                        "SELECT pg_advisory_unlock(hashtextextended('baihua-account-deployment', 0))"
                    )

        test_run.launch_server()
        exercise_active_upload(test_run)
        exercise_database_restart(test_run)
        exercise_offline_maintenance(test_run)
        log("Verified deployment lock loss, takeover fencing, active upload, database restart and offline maintenance.")
    finally:
        test_run.cleanup()


def exercise_active_upload(test_run):
    from conftest import MailCapture, VerifyingSession
    from chat_client import _register_and_login, authorization
    from pathlib import Path

    with VerifyingSession(test_run.server_url, MailCapture(test_run.mail_messages_directory)) as client:
        token, _user = _register_and_login(client, test_run.server_url, prefix="lockupload")
        response = client.post(test_run.server_url + "/api/v1/chat/rooms",
            headers=authorization(token), json={"name": "Lock loss"})
        assert response.status_code == 201
        address = test_run.server_url + "/api/v1/chat/rooms/" + response.json()["data"]["id"] + "/files"
        content = os.urandom(65536)
        digest = hashlib.sha256(content).hexdigest()
        prepared = requests.Request("POST", address, files={"file": ("loss.bin", content)},
                                    data={"sha256": digest}).prepare()
        release = threading.Event()
        def upload():
            def body():
                yield prepared.body[:-128]
                release.wait(12)
                yield prepared.body[-128:]
            try:
                response = requests.post(address, data=body(), timeout=15, headers={
                    **authorization(token), "Content-Type": prepared.headers["Content-Type"]})
                assert response.status_code != 201
            except requests.RequestException:
                pass
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            pending = executor.submit(upload)
            try:
                directory = Path(test_run.environment["BAIHUA_TEST_FILES_DIRECTORY"]) / "uploads"
                deadline = time.monotonic() + 3
                while not list(directory.glob("*.part")):
                    assert time.monotonic() < deadline
                    time.sleep(0.01)
                with closing(connect(test_run.environment)) as connection:
                    connection.autocommit = True
                    one(connection, "SELECT pg_terminate_backend(%s)", (lock_owner(connection),))
                assert wait_for_exit(test_run.server_process, 10)
            finally:
                release.set()
            pending.result()
        test_run.launch_server()
        with closing(connect(test_run.environment)) as connection:
            assert one(connection, "SELECT count(*) FROM stored_files WHERE content_hash = %s", (digest,)) == 0
        assert not list(directory.glob("*.part"))
        assert not (directory.parent / digest).exists()
        log("Interrupted upload left no committed reference or temporary file after restart.")


def exercise_database_restart(test_run):
    started = time.monotonic()
    test_run.compose("restart", "database")
    assert wait_for_exit(test_run.server_process, 10)
    assert test_run.server_process.returncode != 0
    test_run.compose("up", "-d", "--wait", "database")
    test_run.environment["POSTGRES_PORT"] = str(test_run.mapped_port("database", 5432))
    with closing(connect(test_run.environment)) as connection:
        assert one(connection, "SELECT 1") == 1
    test_run.launch_server()
    log(f"Database restart required a fresh server owner; recovery completed in {time.monotonic() - started:.3f}s.")


def exercise_offline_maintenance(test_run):
    from managed_maintenance import prepare_samples

    verify = prepare_samples(test_run.server_url, test_run.mail_messages_directory)
    environment = test_run.environment.copy()
    environment.pop("POSTGRES_BOOTSTRAP_PASSWORD", None)
    command = [str(test_run.temporary_directory / "baihua-server"), "--rewrap-managed-keys", "2"]
    excluded = subprocess.run(command, env=environment, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=10)
    assert excluded.returncode != 0
    test_run.stop_process(test_run.server_process)
    test_run.vault_fixture.version = 2
    test_run.vault_fixture.delay_seconds = 0.2
    previous_calls = test_run.vault_fixture.calls
    process = subprocess.Popen(command, env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 10
        while test_run.vault_fixture.calls == previous_calls:
            assert process.poll() is None
            assert time.monotonic() < deadline
            time.sleep(0.02)
        with closing(connect(test_run.environment)) as connection:
            connection.autocommit = True
            one(connection, "SELECT pg_terminate_backend(%s)", (lock_owner(connection),))
        assert process.wait(timeout=10) != 0
    finally:
        test_run.stop_process(process)
        test_run.vault_fixture.delay_seconds = 0
    completed = subprocess.run(command, env=environment, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=30)
    assert completed.returncode == 0
    test_run.launch_server()
    verify()
    log("Offline maintenance stopped on lock loss, resumed successfully and preserved readable data.")


if __name__ == "__main__":
    run()
