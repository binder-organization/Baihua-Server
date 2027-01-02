#!/usr/bin/env python3
"""Run the integration suite against an isolated server and database."""

import argparse
import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from collections import deque
from contextlib import ExitStack, closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

from suite_contract import verify_results

if not __debug__:
    raise RuntimeError("Test checks require Python assertions.")


PROJECT_ROOT = Path(__file__).resolve().parent.parent
TEST_COMPOSE_FILE = PROJECT_ROOT / "tests" / "compose.test.yml"
LOG_DIRECTORY = PROJECT_ROOT / "tests" / "logs"


def log(message):
    print(f"[tests-runner] {message}", flush=True)


def run_checks():
    checks = (
        ("formatting", ["cargo", "fmt", "--check"]),
        ("linting", ["cargo", "clippy", "--locked", "--all-targets", "--", "-D", "warnings"]),
    )
    for label, command in checks:
        log(f"Checking {label}...")
        result = subprocess.run(command, cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=1200)
        if result.returncode:
            print(result.stdout, end="")
            print(result.stderr, end="", file=sys.stderr)
            return False
    return True


def choose_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


class TestRun:
    def __init__(self, container_mode=False):
        self.identifier = uuid.uuid4().hex[:12]
        self.project_name = f"baihua-test-{self.identifier}"
        temporary_parent = Path.home() if container_mode and sys.platform == "darwin" else "/tmp"
        self.temporary_directory = Path(
            tempfile.mkdtemp(prefix=f"{self.project_name}-", dir=temporary_parent)
        )
        self.test_files_directory = self.temporary_directory / "files"
        self.test_files_directory.mkdir()
        self.test_files_directory.chmod(0o777)
        self.mail_directory = self.temporary_directory / "mail"
        self.mail_directory.mkdir()
        self.mail_directory.chmod(0o777)
        self.mail_messages_directory = self.mail_directory / "messages"
        self.mail_messages_directory.mkdir()
        self.mail_messages_directory.chmod(0o777)
        LOG_DIRECTORY.mkdir(parents=True, exist_ok=True)
        self.server_log_path = LOG_DIRECTORY / f"server_{self.identifier}.log"
        self.server_log_file = None
        self.server_process = None
        self.mail_process = None
        self.relay_process = None
        self.relay_database = None
        self.owns_relay_database = False
        self.vault_fixture = None
        self.compose_started = False
        self.server_url = None
        self.local_requests = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.environment = os.environ.copy()
        self.report_directory = LOG_DIRECTORY / "reports" / self.identifier
        self.timings = {}
        self.failed_stages = []
        allowed_settings = {
            "BAIHUA_TEST_OPENSSL_BINARY", "BAIHUA_TEST_PREBUILT_IMAGE", "BAIHUA_TEST_SERVER_IMAGE",
            "BAIHUA_TEST_ENTRY_IMAGE", "BAIHUA_TEST_STANDARD_ENTRY_IMAGE",
        }
        for name in list(self.environment):
            if name.startswith(("POSTGRES_", "COMPOSE_", "BAIHUA_")) and name not in allowed_settings:
                del self.environment[name]
        for name in ("BIND_HOST", "BIND_PORT", "DATABASE_URL", "PYTHONOPTIMIZE", "PYTEST_ADDOPTS",
                     "PYTEST_PLUGINS", "PGHOSTADDR", "PGSERVICE", "PGSERVICEFILE", "PGOPTIONS",
                     "PGSSLMODE", "PGSSLROOTCERT"):
            self.environment.pop(name, None)
        self.environment.update({
            "PGCONNECT_TIMEOUT": "5",
            "NO_PROXY": "127.0.0.1,localhost,::1",
            "no_proxy": "127.0.0.1,localhost,::1",
            "POSTGRES_USER": f"baihua_test_{self.identifier}",
            "POSTGRES_PASSWORD": uuid.uuid4().hex + uuid.uuid4().hex,
            "POSTGRES_BOOTSTRAP_PASSWORD": uuid.uuid4().hex + uuid.uuid4().hex,
            "POSTGRES_DB": f"baihua_test_{self.identifier}",
            "BAIHUA_SESSION_RETRY_ENCRYPTION_KEY": uuid.uuid4().hex + uuid.uuid4().hex,
            "BAIHUA_ENCRYPTED_GRACE_PERIOD_SECS": "5",
            "BAIHUA_REQUIRE_ENCRYPTED_TRANSPORT": "false",
            "BAIHUA_REQUIRE_DATABASE_ROLE_SEPARATION": "true",
            "BAIHUA_ALLOWED_ORIGINS": "https://browser.example.test",
            "BAIHUA_GREET_MESSAGE": "Welcome to the test server.",
            "BAIHUA_TEST_FILES_DIRECTORY": str(self.test_files_directory),
            "BAIHUA_TEST_CONFIGURATION_PATH": str(self.temporary_directory / "app" / "config.toml"),
            "BAIHUA_TEST_MAIL_DIRECTORY": str(self.mail_directory),
            "BAIHUA_TEST_MAIL_MESSAGES_DIRECTORY": str(self.mail_messages_directory),
            "BAIHUA_MAIL_SENDER_ADDRESS": "verification@example.test",
            "BAIHUA_MAIL_USERNAME": "",
            "BAIHUA_MAIL_PASSWORD": "",
            "BAIHUA_MAIL_SECURITY": "starttls",
        })

    def measure(self, operation, *arguments):
        started = time.monotonic()
        try:
            return operation(*arguments)
        except BaseException:
            self.failed_stages.append(operation.__name__)
            raise
        finally:
            seconds = round(time.monotonic() - started, 3)
            self.timings[operation.__name__] = seconds
            log(f"{operation.__name__} took {seconds} seconds")

    def prepare_mail_certificates(self):
        root_certificate = self.mail_directory / "root.pem"
        root_key = self.mail_directory / "root.key"
        server_certificate = self.mail_directory / "server.pem"
        server_key = self.mail_directory / "server.key"
        server_request = self.mail_directory / "server.csr"
        extensions = self.mail_directory / "server.ext"
        extensions.write_text(
            "subjectAltName=DNS:mail,DNS:localhost,IP:127.0.0.1\n"
            "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n",
            encoding="utf-8",
        )
        commands = (
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(root_key), "-out", str(root_certificate),
             "-days", "1", "-subj", "/CN=Baihua Test Mail Root",
             "-addext", "basicConstraints=critical,CA:TRUE"],
            ["openssl", "req", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(server_key), "-out", str(server_request),
             "-subj", "/CN=mail"],
            ["openssl", "x509", "-req", "-in", str(server_request),
             "-CA", str(root_certificate), "-CAkey", str(root_key),
             "-CAcreateserial", "-out", str(server_certificate),
             "-days", "1", "-extfile", str(extensions)],
        )
        for command in commands:
            result = subprocess.run(command, capture_output=True, text=True, timeout=30)
            if result.returncode:
                raise RuntimeError(result.stderr or result.stdout)
        self.environment["BAIHUA_MAIL_TRUSTED_ROOT_CERTIFICATE_PATH"] = str(root_certificate)

    def start_local_mail(self):
        port_file = self.temporary_directory / "mail.port"
        self.mail_process = subprocess.Popen(
            [sys.executable, str(PROJECT_ROOT / "tests" / "mail_server.py"),
             "--host", "127.0.0.1", "--port", "0", "--port-file", str(port_file),
             "--directory", str(self.mail_messages_directory),
             "--certificate", str(self.mail_directory / "server.pem"),
             "--key", str(self.mail_directory / "server.key")],
            cwd=PROJECT_ROOT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.environment["BAIHUA_MAIL_SERVER_ADDRESS"] = "127.0.0.1"
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.mail_process.poll() is not None:
                raise RuntimeError("The test mail server exited before startup.")
            if port_file.exists():
                self.environment["BAIHUA_MAIL_SERVER_PORT"] = port_file.read_text(encoding="ascii")
                return
            time.sleep(0.05)
        raise RuntimeError("The test mail server did not start.")

    def start_container_services(self):
        self.environment["BAIHUA_MAIL_SERVER_ADDRESS"] = "mail"
        self.environment["BAIHUA_MAIL_SERVER_PORT"] = "2525"
        self.environment["BAIHUA_MAIL_TRUSTED_ROOT_CERTIFICATE_PATH"] = "/mail/root.pem"
        self.start_database("mail")

    def compose_command(self, *arguments):
        return [
            "docker", "compose", "--env-file", os.devnull, "-f", str(TEST_COMPOSE_FILE),
            "-p", self.project_name, *arguments,
        ]

    def compose(self, *arguments, timeout=120):
        result = subprocess.run(
            self.compose_command(*arguments),
            cwd=PROJECT_ROOT,
            env=self.environment,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if result.returncode:
            raise RuntimeError(result.stderr or result.stdout)
        return result.stdout.strip()

    def mapped_port(self, service, internal_port, profile=None):
        arguments = [] if profile is None else ["--profile", profile]
        output = self.compose(*arguments, "port", service, str(internal_port))
        return int(output.rsplit(":", 1)[-1])

    def start_database(self, *additional_services):
        self.compose_started = True
        self.compose("up", "-d", "--wait", "database", *additional_services)
        self.environment["POSTGRES_HOST"] = "127.0.0.1"
        self.environment["POSTGRES_PORT"] = str(self.mapped_port("database", 5432))
        log(f"Isolated database: {self.project_name}")

    def use_explicit_local_database(self):
        required = (
            "POSTGRES_HOST", "POSTGRES_PORT", "POSTGRES_USER",
            "POSTGRES_PASSWORD", "POSTGRES_DB",
        )
        if any(not os.environ.get(name) for name in required):
            raise RuntimeError(
                "Local mode requires explicit PostgreSQL connection variables."
            )
        if os.environ["POSTGRES_HOST"] not in ("localhost", "127.0.0.1", "::1"):
            raise RuntimeError("Local mode only accepts a local PostgreSQL host.")
        if not os.environ["POSTGRES_DB"].startswith("baihua_test_"):
            raise RuntimeError("Local mode requires a baihua_test_ database name.")
        if not 1 <= int(os.environ["POSTGRES_PORT"]) <= 65535:
            raise RuntimeError("Local mode requires a valid PostgreSQL port.")
        self.environment.update({name: os.environ[name] for name in required})
        relay_database = os.environ.get("BAIHUA_TEST_RELAY_DB")
        if relay_database:
            if (not relay_database.startswith("baihua_test_")
                    or len(relay_database.encode()) > 63
                    or relay_database == self.environment["POSTGRES_DB"]):
                raise RuntimeError("BAIHUA_TEST_RELAY_DB must name a separate baihua_test_ database.")
            self.relay_database = relay_database
        # The explicit local database uses one operator-provided role. Role
        # separation is verified only by deployments that configure it.
        self.environment.pop("POSTGRES_BOOTSTRAP_PASSWORD", None)
        self.environment.pop("BAIHUA_REQUIRE_DATABASE_ROLE_SEPARATION", None)
        log(f"Using explicitly selected test database: {self.environment['POSTGRES_DB']}")

    def write_server_configuration(self, port, host="127.0.0.1"):
        app_directory = self.temporary_directory / "app"
        app_directory.mkdir()
        (app_directory / "config.toml").write_text(
            f'[web]\nhost = "{host}"\nport = {port}\nrequest_timeout_secs = 2\n'
            '[logs]\n[database]\ntransport_security = "disable"\n[user]\n'
            "[rate_limit]\nlogin_max_requests = 10000\nregister_max_requests = 10000\n"
            "[file]\nmaximum_concurrent_uploads_per_user = 1\n"
            "maximum_concurrent_uploads = 2\n"
            "maximum_temporary_upload_bytes = 12582912\n"
            "upload_idle_timeout_secs = 4\n"
            "upload_maximum_duration_secs = 6\n"
            "maximum_concurrent_downloads = 2\n"
            "maximum_total_download_mibps = 8\n",
            encoding="utf-8",
        )
        self.environment["BAIHUA_DIR"] = str(app_directory)

    def start_local_vault(self):
        from vault_fixture import TransitFixture

        self.vault_fixture = TransitFixture(self.temporary_directory)
        self.environment["BAIHUA_VAULT_TRANSIT_SOCKET"] = str(self.vault_fixture.socket)
        self.environment["BAIHUA_TEST_VAULT_FAILURE"] = str(self.vault_fixture.failure)

    def prepare_relay_policy(self):
        temporary = self.temporary_directory
        key = temporary / "relay-policy.key"
        public_key = temporary / "relay-policy-public.der"
        public_key_encoded = temporary / "relay-policy-public.txt"
        payload = temporary / "relay-policy-payload.json"
        signature = temporary / "relay-policy-signature.bin"
        policy = temporary / "relay-policy.json"
        openssl = os.environ.get("BAIHUA_TEST_OPENSSL_BINARY", "openssl")
        subprocess.run([openssl, "genpkey", "-algorithm", "ML-DSA-65", "-out", str(key)], check=True, capture_output=True, timeout=60)
        subprocess.run([openssl, "pkey", "-in", str(key), "-pubout", "-outform", "DER", "-out", str(public_key)], check=True, capture_output=True, timeout=60)
        public_key_encoded.write_text(base64.b64encode(public_key.read_bytes()[-1952:]).decode())
        now = datetime.now(timezone.utc)
        payload.write_text(json.dumps({
            "revision": 1, "minimum_protocol_version": 1,
            "valid_from": (now - timedelta(minutes=1)).isoformat(),
            "valid_until": (now + timedelta(days=1)).isoformat(),
            "suites": [{"name": "test-suite", "protocol_version": 1, "key_agreement": "X25519+ML-KEM-768",
                        "identity_signature": "ML-DSA-65", "encryption": "AES-256-GCM",
                        "key_derivation": "HKDF-SHA-512", "reviewed_protocol": "test-only opaque framing"}],
        }))
        subprocess.run([openssl, "pkeyutl", "-sign", "-inkey", str(key), "-rawin", "-in", str(payload), "-out", str(signature)], check=True, capture_output=True, timeout=60)
        policy.write_text(json.dumps({"payload": base64.b64encode(payload.read_bytes()).decode(),
            "signature": base64.b64encode(signature.read_bytes()).decode()}))
        return policy, public_key_encoded

    def create_relay_database(self):
        if self.relay_database is not None:
            return
        import psycopg2
        from psycopg2 import sql

        database = self.environment["POSTGRES_DB"]
        relay_database = f"baihua_test_relay_{self.identifier}"
        admin = self.database_admin_parameters()
        connection = psycopg2.connect(
            host=self.environment["POSTGRES_HOST"], port=self.environment["POSTGRES_PORT"],
            dbname=database, user=admin["user"], password=admin["password"], connect_timeout=5,
        )
        connection.autocommit = True
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT rolcreatedb OR rolsuper FROM pg_roles WHERE rolname = current_user")
                if not cursor.fetchone()[0]:
                    raise RuntimeError(
                        "The role lacks CREATEDB. Set BAIHUA_TEST_RELAY_DB to a separate "
                        "precreated baihua_test_ database owned by the application role."
                    )
                cursor.execute(
                    sql.SQL("CREATE DATABASE {} OWNER {}").format(
                        sql.Identifier(relay_database),
                        sql.Identifier(self.environment["POSTGRES_USER"]),
                    )
                )
                self.relay_database = relay_database
                self.owns_relay_database = True
        finally:
            connection.close()

    def start_local_relay(self):
        policy, public_key_encoded = self.prepare_relay_policy()
        endpoint = f"127.0.0.1:{choose_port()}"
        relay_environment = self.environment.copy()
        relay_environment.pop("POSTGRES_BOOTSTRAP_PASSWORD", None)
        database_host = self.environment["POSTGRES_HOST"]
        if database_host == "::1":
            database_host = "[::1]"
        relay_environment.update({
            "BAIHUA_ENV": "development", "BAIHUA_RELAY_LISTEN": endpoint,
            "BAIHUA_RELAY_DB_URL": f"postgres://{quote(self.environment['POSTGRES_USER'], safe='')}:{quote(self.environment['POSTGRES_PASSWORD'], safe='')}@{database_host}:{self.environment['POSTGRES_PORT']}/{self.relay_database}",
            "BAIHUA_RELAY_CAPABILITY_SECRET": base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("="),
            "BAIHUA_RELAY_POLICY_PATH": str(policy), "BAIHUA_RELAY_POLICY_PUBLIC_KEY_PATH": str(public_key_encoded),
            "BAIHUA_RELAY_MESSAGE_RETENTION_SECONDS": "60", "BAIHUA_RELAY_ATTACHMENT_RETENTION_SECONDS": "60",
        })
        self.environment["BAIHUA_TEST_RELAY_URL"] = f"http://{endpoint}"
        self.environment["BAIHUA_TEST_RELAY_DB"] = self.relay_database
        self.relay_process = subprocess.Popen(
            [str(self.temporary_directory / "baihua-server"), "--anonymous-relay"],
            env=relay_environment, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.relay_process.poll() is not None:
                raise RuntimeError("Anonymous relay exited during startup.")
            try:
                with self.local_requests.open(f"http://{endpoint}/health", timeout=1) as response:
                    if response.status == 200:
                        return
            except (OSError, urllib.error.URLError):
                time.sleep(0.1)
        raise RuntimeError("Anonymous relay did not start.")

    def build_local_server(self):
        build = subprocess.run(
            [
                "cargo", "build", "--locked",
                "--config", "profile.dev.package.argon2.opt-level=3",
                "--config", "profile.dev.package.blake2.opt-level=3",
                "--config", "profile.dev.package.blowfish.opt-level=3",
            ],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True, timeout=1200,
        )
        if build.returncode:
            raise RuntimeError(build.stderr or build.stdout)

    def start_local_server(self):
        self.measure(self.build_local_server)
        self.measure(self.launch_local_server)

    def launch_local_server(self):
        binary = self.temporary_directory / "baihua-server"
        shutil.copy2(PROJECT_ROOT / "target" / "debug" / "baihua-server", binary)
        (self.temporary_directory / "migrations").symlink_to(
            PROJECT_ROOT / "migrations", target_is_directory=True
        )
        port = choose_port()
        self.write_server_configuration(port)
        self.environment["BAIHUA_TEST_FILES_DIRECTORY"] = str(
            self.temporary_directory / "app" / "files"
        )
        self.environment["BAIHUA_ENV"] = "production"
        self.environment["BAIHUA_VERIFICATION_BASE_URL"] = f"https://localhost:{port}"
        self.server_log_file = self.server_log_path.open("w", encoding="utf-8")
        self.server_url = f"http://127.0.0.1:{port}"
        self.launch_server()

    def launch_server(self):
        # The bootstrap password initializes the database container only; the
        # server process receives the application credentials.
        server_environment = self.environment.copy()
        server_environment.pop("POSTGRES_BOOTSTRAP_PASSWORD", None)
        self.server_process = subprocess.Popen(
            [str(self.temporary_directory / "baihua-server")],
            cwd=PROJECT_ROOT,
            env=server_environment,
            stdin=subprocess.DEVNULL,
            stdout=self.server_log_file,
            stderr=subprocess.STDOUT,
        )
        self.wait_until_healthy()

    def start_container_server(self):
        self.write_server_configuration(2424, host="0.0.0.0")
        self.environment["BAIHUA_VERIFICATION_BASE_URL"] = "https://localhost:2424"
        build_options = (
            ("--no-build", "--pull", "never")
            if self.environment.get("BAIHUA_TEST_PREBUILT_IMAGE") == "1"
            else ("--build",)
        )
        self.compose(
            "--profile", "container", "up", "-d", *build_options,
            "--wait", "server", timeout=1200,
        )
        port = self.mapped_port("server", 2424, profile="container")
        self.server_url = f"http://127.0.0.1:{port}"
        self.wait_until_healthy()
        self.verify_shared_files_directory()

    def verify_shared_files_directory(self):
        marker = f"mount-check-{self.identifier}"
        marker_path = self.test_files_directory / marker
        try:
            self.compose(
                "--profile", "container", "exec", "-T", "-u", "baihua",
                "server", "touch", f"/app/.baihua/files/{marker}",
            )
            if not marker_path.is_file():
                raise RuntimeError(
                    "The container files directory is not shared with the host. "
                    "On macOS, configure Colima to share the test directory."
                )
        finally:
            marker_path.unlink(missing_ok=True)

    def wait_until_healthy(self):
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if self.server_process is not None and self.server_process.poll() is not None:
                raise RuntimeError(self.server_log_tail())
            try:
                with self.local_requests.open(f"{self.server_url}/greet", timeout=2) as response:
                    if response.status == 200:
                        log(f"Server ready: {self.server_url}")
                        return
            except (urllib.error.URLError, TimeoutError, OSError):
                pass
            time.sleep(0.5)
        raise RuntimeError(f"Server did not become healthy. {self.server_log_tail()}")

    def server_log_tail(self):
        if not self.server_log_path.exists():
            return "No server log was created."
        with self.server_log_path.open(encoding="utf-8", errors="replace") as log_file:
            return "\n".join(deque(log_file, maxlen=30))

    def run_tests(self, arguments):
        self.environment["BAIHUA_TEST_BASE_URL"] = self.server_url
        self.environment["BAIHUA_TEST_REPORT_DIRECTORY"] = str(self.report_directory)
        if not arguments.test and not arguments.smoke:
            self.environment["BAIHUA_TEST_FULL_SUITE"] = "container" if arguments.docker else "local"
        selected = arguments.test or ["tests"]
        command = [
            sys.executable, "-m", "pytest", *selected,
            "-v", "-ra", "--strict-markers", "--tb=short", "--durations=20",
        ]
        if arguments.smoke:
            command.extend(["-m", "smoke"])
        result = subprocess.run(command, cwd=PROJECT_ROOT, env=self.environment, timeout=1500)
        if not result.returncode:
            verify_results(self.report_directory, self.environment.get("BAIHUA_TEST_FULL_SUITE"))
        return result.returncode

    def verify_rewrap(self):
        import psycopg2
        from managed_maintenance import prepare_samples, snapshot

        if not self.compose_started or self.vault_fixture is None or self.server_process is None:
            raise RuntimeError("Maintenance requires an isolated test server and DB.")
        verify_readback = prepare_samples(self.server_url, self.mail_messages_directory)
        self.server_process.terminate()
        self.server_process.wait(timeout=10)
        with closing(psycopg2.connect(
            host=self.environment["POSTGRES_HOST"], port=self.environment["POSTGRES_PORT"],
            dbname=self.environment["POSTGRES_DB"], user=self.environment["POSTGRES_USER"],
            password=self.environment["POSTGRES_PASSWORD"], connect_timeout=5,
        )) as connection:
            connection.autocommit = True
            before = snapshot(connection, 1)
            self.vault_fixture.version = 2
            command = [str(self.temporary_directory / "baihua-server"), "--rewrap-managed-keys", "2"]

            def rotate():
                server_environment = self.environment.copy()
                server_environment.pop("POSTGRES_BOOTSTRAP_PASSWORD", None)
                return subprocess.run(command, env=server_environment, cwd=PROJECT_ROOT,
                                      capture_output=True, timeout=60).returncode

            self.vault_fixture.rejected_request.clear()
            self.vault_fixture.failure.touch()
            try:
                if rotate() == 0:
                    raise RuntimeError("Maintenance succeeded with Transit unavailable.")
                if not self.vault_fixture.rejected_request.is_set():
                    raise RuntimeError("Maintenance failed before reaching Transit.")
            finally:
                self.vault_fixture.failure.unlink(missing_ok=True)
            if snapshot(connection, 1) != before:
                raise RuntimeError("Failed maintenance changed existing data.")
            if rotate():
                raise RuntimeError("Maintenance failed after Transit recovered.")
            after = snapshot(connection, 2)
            if before.keys() != after.keys():
                raise RuntimeError("Maintenance changed the set of managed objects.")
            if rotate() or snapshot(connection, 2) != after:
                raise RuntimeError("Repeated maintenance was not idempotent.")
        self.launch_server()
        verify_readback()
        log("Verified managed key rotation, retry, restart and readback.")

    @staticmethod
    def stop_process(process):
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

    def drop_relay_database(self):
        import psycopg2
        from psycopg2 import sql

        admin = self.database_admin_parameters()
        connection = psycopg2.connect(
            host=self.environment["POSTGRES_HOST"], port=self.environment["POSTGRES_PORT"],
            dbname=self.environment["POSTGRES_DB"], user=admin["user"],
            password=admin["password"], connect_timeout=5,
        )
        connection.autocommit = True
        try:
            with connection.cursor() as cursor:
                cursor.execute(sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(self.relay_database)))
        finally:
            connection.close()

    def database_admin_parameters(self):
        bootstrap_password = self.environment.get("POSTGRES_BOOTSTRAP_PASSWORD")
        if bootstrap_password:
            return {"user": "postgres", "password": bootstrap_password}
        return {
            "user": self.environment["POSTGRES_USER"],
            "password": self.environment["POSTGRES_PASSWORD"],
        }

    def reject_unknown_project(self):
        raise RuntimeError("Refusing cleanup of an unrelated Compose project.")

    def cleanup(self):
        with ExitStack() as cleanup:
            cleanup.callback(shutil.rmtree, self.temporary_directory)
            if self.compose_started and self.project_name == f"baihua-test-{self.identifier}":
                cleanup.callback(self.compose, "--profile", "container", "down", "-v", "--remove-orphans")
            elif self.compose_started:
                cleanup.callback(self.reject_unknown_project)
            elif self.owns_relay_database:
                if self.relay_database == f"baihua_test_relay_{self.identifier}":
                    cleanup.callback(self.drop_relay_database)
                else:
                    cleanup.callback(self.reject_unknown_project)
            if self.server_log_file is not None:
                cleanup.callback(self.server_log_file.close)
            if self.vault_fixture is not None:
                cleanup.callback(self.vault_fixture.close)
            for process in (self.mail_process, self.server_process, self.relay_process):
                if process is not None:
                    cleanup.callback(self.stop_process, process)

    def describe_kept_resources(self):
        log(f"Kept server: {self.server_url}")
        log(f"Kept temporary directory: {self.temporary_directory}")
        if self.compose_started:
            log(f"Kept container project: {self.project_name}")
        if self.vault_fixture is not None:
            log("Transit stays available while this runner is active. Press Ctrl+C to clean up.")
            try:
                while self.vault_fixture.thread.is_alive():
                    time.sleep(1)
            except KeyboardInterrupt:
                log("Ending inspection.")
        elif self.compose_started:
            log("Clean it with: " + " ".join(self.compose_command("down", "-v")))


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--docker", action="store_true", help="Run the server in a container")
    parser.add_argument("--local", action="store_true", help="Use an explicit local test database")
    parser.add_argument("--keep", action="store_true", help="Keep containers or hold local services until Ctrl+C")
    parser.add_argument("--skip-checks", action="store_true", help="Skip formatting and linting checks")
    parser.add_argument("--verify-rewrap", action="store_true", help="Verify offline key rewrap after local tests")
    parser.add_argument("--smoke", action="store_true", help="Run critical smoke scenarios")
    parser.add_argument("--test", action="append", help="Select a test path or node; repeat as needed")
    arguments = parser.parse_args()
    if arguments.verify_rewrap and (arguments.docker or arguments.keep or arguments.local):
        parser.error("--verify-rewrap requires a disposable local server without --keep")
    if arguments.docker and arguments.local:
        parser.error("--docker and --local cannot be combined")
    if sys.version_info < (3, 10):
        log("Python 3.10 or newer is required.")
        return 1
    if not arguments.skip_checks and not run_checks():
        return 1

    test_run = TestRun(container_mode=arguments.docker)
    completed = False
    result = 1
    started = time.monotonic()
    scope = "selected" if arguments.test else "smoke" if arguments.smoke else "full"
    mode = "container" if arguments.docker else "local"
    try:
        test_run.report_directory.mkdir(parents=True)
        log(f"Running {mode} suite ({scope}). Reports in {test_run.report_directory}")
        test_run.measure(test_run.prepare_mail_certificates)
        if arguments.docker:
            test_run.measure(test_run.start_container_services)
            test_run.measure(test_run.start_container_server)
        else:
            test_run.measure(test_run.use_explicit_local_database if arguments.local else test_run.start_database)
            if not arguments.smoke or arguments.keep:
                test_run.measure(test_run.create_relay_database)
            test_run.measure(test_run.start_local_mail)
            test_run.measure(test_run.start_local_vault)
            test_run.start_local_server()
            if not arguments.smoke or arguments.keep:
                test_run.measure(test_run.start_local_relay)
        result = test_run.measure(test_run.run_tests, arguments)
        if result:
            test_run.failed_stages.append("run_tests")
        if not result and arguments.verify_rewrap:
            test_run.measure(test_run.verify_rewrap)
        completed = True
        return result
    except KeyboardInterrupt:
        result = 130
        log("Interrupted.")
        return result
    except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError) as error:
        log(f"Test environment failed: {error}")
        return 1
    finally:
        cleanup_failed = True
        keep_containers = arguments.keep and completed and arguments.docker
        try:
            if arguments.keep and completed:
                test_run.describe_kept_resources()
            if not keep_containers:
                test_run.measure(test_run.cleanup)
            cleanup_failed = False
        finally:
            summary = {
                "mode": mode, "scope": scope, "completed": completed,
                "failed_stages": test_run.failed_stages, "revision": os.environ.get("GITHUB_SHA"),
                "python": sys.version.split()[0], "runner": sys.platform,
                "database": "existing" if arguments.local else "disposable",
                "architecture": os.environ.get("RUNNER_ARCH", "unknown"),
                "run": os.environ.get("GITHUB_RUN_ID"), "attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
                "maintenance_requested": arguments.verify_rewrap,
                "cleanup_failed": cleanup_failed, "kept": keep_containers,
                "successful": completed and result == 0 and not cleanup_failed,
                "seconds": test_run.timings, "total_seconds": round(time.monotonic() - started, 3),
            }
            if test_run.report_directory.exists():
                (test_run.report_directory / "stages.json").write_text(
                    json.dumps(summary, indent=2), encoding="utf-8"
                )


if __name__ == "__main__":
    sys.exit(run())
