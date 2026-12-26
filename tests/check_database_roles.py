#!/usr/bin/env python3
"""Check that the standard deployment connects as the least-privilege role."""

import time
from contextlib import closing

from run_tests import TestRun, log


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


def run():
    import psycopg2

    test_run = TestRun()
    try:
        test_run.prepare_mail_certificates()
        test_run.start_database()
        test_run.start_local_mail()
        test_run.start_local_vault()
        test_run.start_local_server()

        with closing(connect(test_run.environment)) as connection:
            connection.autocommit = True
            with connection.cursor() as cursor:
                cursor.execute("SELECT current_user")
                if cursor.fetchone()[0] != test_run.environment["POSTGRES_USER"]:
                    raise RuntimeError("The service did not connect as the configured application role.")
                cursor.execute(
                    "SELECT rolsuper, rolcreatedb, rolcreaterole, rolreplication, "
                    "rolbypassrls, rolinherit FROM pg_roles WHERE rolname = current_user"
                )
                privileges = cursor.fetchone()
                if any(privileges[:5]) or privileges[5]:
                    raise RuntimeError(f"The application role is overprivileged: {privileges}.")
                cursor.execute(
                    "SELECT count(*) FROM pg_auth_members "
                    "WHERE member = (SELECT oid FROM pg_roles WHERE rolname = current_user)"
                )
                if cursor.fetchone()[0]:
                    raise RuntimeError("The application role is a member of another role.")
                cursor.execute(
                    "SELECT pg_get_userbyid(datdba) FROM pg_database "
                    "WHERE datname = current_database()"
                )
                if cursor.fetchone()[0] != test_run.environment["POSTGRES_USER"]:
                    raise RuntimeError("The application role does not own its database.")
                cursor.execute("SELECT count(*) FROM _sqlx_migrations")
                if cursor.fetchone()[0] == 0:
                    raise RuntimeError("The application database has no applied migrations.")

                for statement in (
                    "CREATE ROLE baihua_privilege_probe NOLOGIN",
                    "CREATE DATABASE baihua_privilege_probe",
                ):
                    try:
                        cursor.execute(statement)
                    except psycopg2.Error as error:
                        if "permission denied" not in str(error):
                            raise
                    else:
                        raise AssertionError(f"The application role could run: {statement}")

        # A restart must validate the same baseline checksums and keep working.
        test_run.stop_process(test_run.server_process)
        test_run.launch_server()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try:
                response = test_run.local_requests.open(
                    f"{test_run.server_url}/greet", timeout=2
                )
                with response:
                    if response.status == 200:
                        break
            except OSError:
                pass
            time.sleep(0.1)
        else:
            raise RuntimeError("The restarted server did not become healthy.")
        log("Verified database role separation and migration revalidation after restart.")
    finally:
        test_run.cleanup()


if __name__ == "__main__":
    run()
