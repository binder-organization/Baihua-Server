#!/usr/bin/env python3
"""Run the integration suite against an isolated server and database."""

import argparse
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
import base64
import json
from datetime import datetime, timedelta, timezone
from urllib.parse import quote
from collections import deque
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
TEST_COMPOSE_FILE = PROJECT_ROOT / "tests" / "compose.test.yml"
LOG_DIRECTORY = PROJECT_ROOT / "tests" / "logs"
EXPECTED_TEST_CLASSES = (
    "tests/test_chat.py::ChatTest::",
    "tests/test_group_chat.py::TestGroupChat::",
    "tests/test_encrypted_chat.py::EncryptedChatTest::",
    "tests/test_room_requests.py::RoomRequestChatTest::",
    "tests/test_email_verification.py::TestEmailVerification::",
)


def log(message):
    print(f"[tests-runner] {message}", flush=True)


def run_checks():
    checks = (
        ("formatting", ["cargo", "fmt", "--check"]),
        ("linting", ["cargo", "clippy", "--locked", "--all-targets", "--", "-D", "warnings"]),
    )
    for label, command in checks:
        log(f"Checking {label}...")
        result = subprocess.run(command, cwd=PROJECT_ROOT, capture_output=True, text=True)
        if result.returncode:
            print(result.stdout, end="")
            print(result.stderr, end="", file=sys.stderr)
            return False
    return True


def verify_collection():
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "tests"],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
    )
    if result.returncode:
        print(result.stdout, end="")
        print(result.stderr, end="", file=sys.stderr)
        return False
    missing_classes = [
        class_name for class_name in EXPECTED_TEST_CLASSES
        if class_name not in result.stdout
    ]
    if missing_classes:
        log(f"Test collection missed: {', '.join(missing_classes)}")
        return False
    log(result.stdout.splitlines()[-1])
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
        self.vault_fixture = None
        self.compose_started = False
        self.server_url = None
        self.environment = os.environ.copy()
        self.environment.update({
            "POSTGRES_USER": f"baihua_test_{self.identifier}",
            "POSTGRES_PASSWORD": uuid.uuid4().hex + uuid.uuid4().hex,
            "POSTGRES_DB": f"baihua_test_{self.identifier}",
            "BAIHUA_SESSION_RETRY_ENCRYPTION_KEY": uuid.uuid4().hex + uuid.uuid4().hex,
            "BAIHUA_ENCRYPTED_GRACE_PERIOD_SECS": "5",
            "BAIHUA_REQUIRE_ENCRYPTED_TRANSPORT": "false",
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
            result = subprocess.run(command, capture_output=True, text=True)
            if result.returncode:
                raise RuntimeError(result.stderr or result.stdout)
        self.environment["BAIHUA_MAIL_TRUSTED_ROOT_CERTIFICATE_PATH"] = str(root_certificate)

    def start_local_mail(self):
        mail_port = choose_port()
        self.mail_process = subprocess.Popen(
            [sys.executable, str(PROJECT_ROOT / "tests" / "mail_server.py"),
             "--host", "127.0.0.1", "--port", str(mail_port),
             "--directory", str(self.mail_messages_directory),
             "--certificate", str(self.mail_directory / "server.pem"),
             "--key", str(self.mail_directory / "server.key")],
            cwd=PROJECT_ROOT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        self.environment["BAIHUA_MAIL_SERVER_ADDRESS"] = "127.0.0.1"
        self.environment["BAIHUA_MAIL_SERVER_PORT"] = str(mail_port)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.mail_process.poll() is not None:
                raise RuntimeError("The test mail server exited before startup.")
            try:
                with socket.create_connection(("127.0.0.1", mail_port), timeout=1):
                    return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("The test mail server did not start.")

    def start_container_mail(self):
        self.environment["BAIHUA_MAIL_SERVER_ADDRESS"] = "mail"
        self.environment["BAIHUA_MAIL_SERVER_PORT"] = "2525"
        self.environment["BAIHUA_MAIL_TRUSTED_ROOT_CERTIFICATE_PATH"] = "/mail/root.pem"
        self.compose("up", "-d", "--wait", "mail")

    def compose_command(self, *arguments):
        return [
            "docker", "compose", "-f", str(TEST_COMPOSE_FILE),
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

    def start_database(self):
        self.compose_started = True
        self.compose("up", "-d", "--wait", "database")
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
        self.environment.update({name: os.environ[name] for name in required})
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
        subprocess.run([openssl, "genpkey", "-algorithm", "ML-DSA-65", "-out", str(key)], check=True, capture_output=True)
        subprocess.run([openssl, "pkey", "-in", str(key), "-pubout", "-outform", "DER", "-out", str(public_key)], check=True, capture_output=True)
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
        subprocess.run([openssl, "pkeyutl", "-sign", "-inkey", str(key), "-rawin", "-in", str(payload), "-out", str(signature)], check=True, capture_output=True)
        policy.write_text(json.dumps({"payload": base64.b64encode(payload.read_bytes()).decode(),
            "signature": base64.b64encode(signature.read_bytes()).decode()}))
        return policy, public_key_encoded

    def start_local_relay(self):
        import psycopg2
        from psycopg2 import sql

        database = self.environment["POSTGRES_DB"]
        relay_database = f"baihua_test_relay_{self.identifier}"
        connection = psycopg2.connect(
            host=self.environment["POSTGRES_HOST"], port=self.environment["POSTGRES_PORT"],
            dbname=database, user=self.environment["POSTGRES_USER"], password=self.environment["POSTGRES_PASSWORD"],
        )
        connection.autocommit = True
        try:
            with connection.cursor() as cursor:
                cursor.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(relay_database)))
                self.relay_database = relay_database
        finally:
            connection.close()
        policy, public_key_encoded = self.prepare_relay_policy()
        endpoint = f"127.0.0.1:{choose_port()}"
        relay_environment = self.environment.copy()
        relay_environment.update({
            "BAIHUA_ENV": "development", "BAIHUA_RELAY_LISTEN": endpoint,
            "BAIHUA_RELAY_DB_URL": f"postgres://{quote(self.environment['POSTGRES_USER'], safe='')}:{quote(self.environment['POSTGRES_PASSWORD'], safe='')}@{self.environment['POSTGRES_HOST']}:{self.environment['POSTGRES_PORT']}/{self.relay_database}",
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
                with urllib.request.urlopen(f"http://{endpoint}/health", timeout=1) as response:
                    if response.status == 200:
                        return
            except (OSError, urllib.error.URLError):
                time.sleep(0.1)
        raise RuntimeError("Anonymous relay did not start.")

    def start_local_server(self):
        build = subprocess.run(
            ["cargo", "build", "--locked"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
        )
        if build.returncode:
            raise RuntimeError(build.stderr or build.stdout)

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
        self.server_process = subprocess.Popen(
            [str(binary)],
            cwd=PROJECT_ROOT,
            env=self.environment,
            stdin=subprocess.DEVNULL,
            stdout=self.server_log_file,
            stderr=subprocess.STDOUT,
        )
        self.server_url = f"http://127.0.0.1:{port}"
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
                with urllib.request.urlopen(f"{self.server_url}/greet", timeout=2) as response:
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
        selected = arguments.test or ["tests"]
        command = [
            sys.executable, "-m", "pytest", *selected,
            "-v", "--tb=short", "--durations=20",
        ]
        if arguments.smoke:
            command.extend(["-m", "smoke"])
        return subprocess.run(
            command, cwd=PROJECT_ROOT, env=self.environment
        ).returncode

    def verify_rewrap(self):
        import psycopg2

        if self.vault_fixture is None or self.server_process is None:
            raise RuntimeError("Rewrap verification requires the local test server and Transit fixture.")
        self.server_process.terminate()
        self.server_process.wait(timeout=10)
        self.vault_fixture.version = 2
        subprocess.run([str(self.temporary_directory / "baihua-server"), "--rewrap-managed-keys", "2"],
            env=self.environment, cwd=PROJECT_ROOT, check=True, capture_output=True, timeout=60)
        connection = psycopg2.connect(host=self.environment["POSTGRES_HOST"],port=self.environment["POSTGRES_PORT"],
            dbname=self.environment["POSTGRES_DB"],user=self.environment["POSTGRES_USER"],password=self.environment["POSTGRES_PASSWORD"])
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT count(*) FILTER (WHERE (convert_from(managed_payload, 'UTF8')::jsonb->'wrapped_data_key'->>'version')::int <> 2), count(*) FROM messages WHERE managed_payload IS NOT NULL")
                old, total = cursor.fetchone()
                if old or not total:
                    raise RuntimeError("Managed data-key rewrap verification failed.")
        finally:
            connection.close()
        log("Verified managed message data-key rewrap to version 2.")

    def cleanup(self):
        if self.relay_process is not None and self.relay_process.poll() is None:
            self.relay_process.terminate()
            self.relay_process.wait(timeout=5)
        if self.relay_database:
            import psycopg2
            from psycopg2 import sql
            connection = psycopg2.connect(
                host=self.environment["POSTGRES_HOST"], port=self.environment["POSTGRES_PORT"],
                dbname=self.environment["POSTGRES_DB"], user=self.environment["POSTGRES_USER"],
                password=self.environment["POSTGRES_PASSWORD"],
            )
            connection.autocommit = True
            try:
                with connection.cursor() as cursor:
                    cursor.execute(sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(self.relay_database)))
            finally:
                connection.close()
        if self.vault_fixture is not None:
            self.vault_fixture.close()
        if self.mail_process is not None and self.mail_process.poll() is None:
            self.mail_process.terminate()
            self.mail_process.wait(timeout=5)
        if self.server_process is not None and self.server_process.poll() is None:
            self.server_process.terminate()
            try:
                self.server_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.server_process.kill()
                self.server_process.wait()
        if self.server_log_file is not None:
            self.server_log_file.close()
        if self.compose_started and self.project_name.startswith("baihua-test-"):
            try:
                self.compose("down", "-v", "--remove-orphans")
            except (RuntimeError, subprocess.TimeoutExpired) as error:
                log(f"Could not clean up {self.project_name}: {error}")
        shutil.rmtree(self.temporary_directory)

    def describe_kept_resources(self):
        log(f"Kept server: {self.server_url}")
        log(f"Kept temporary directory: {self.temporary_directory}")
        if self.compose_started:
            log(f"Kept container project: {self.project_name}")
            log("Clean it with: " + " ".join(self.compose_command("down", "-v")))
        if self.server_log_file is not None:
            self.server_log_file.close()


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--docker", action="store_true", help="Run the server in a container")
    parser.add_argument("--local", action="store_true", help="Use an explicit local test database")
    parser.add_argument("--keep", action="store_true", help="Keep resources for inspection")
    parser.add_argument("--skip-checks", action="store_true", help="Skip formatting and linting checks")
    parser.add_argument("--verify-rewrap", action="store_true", help="Verify offline key rewrap after local tests")
    parser.add_argument("--smoke", action="store_true", help="Run critical smoke scenarios")
    parser.add_argument("--test", action="append", help="Select a test path or node; repeat as needed")
    arguments = parser.parse_args()
    if arguments.verify_rewrap and (arguments.docker or arguments.keep):
        parser.error("--verify-rewrap requires a disposable local server without --keep")
    if arguments.docker and arguments.local:
        parser.error("--docker and --local cannot be combined")
    if sys.version_info < (3, 10):
        log("Python 3.10 or newer is required.")
        return 1
    if not arguments.skip_checks and not run_checks():
        return 1
    if not verify_collection():
        return 1

    test_run = TestRun(container_mode=arguments.docker)
    completed = False
    try:
        test_run.prepare_mail_certificates()
        if arguments.local:
            test_run.use_explicit_local_database()
        else:
            test_run.start_database()
        if arguments.docker:
            test_run.start_container_mail()
            test_run.start_container_server()
        else:
            test_run.start_local_mail()
            test_run.start_local_vault()
            test_run.start_local_server()
            test_run.start_local_relay()
        result = test_run.run_tests(arguments)
        if not result and arguments.verify_rewrap:
            test_run.verify_rewrap()
        completed = True
        return result
    except KeyboardInterrupt:
        log("Interrupted.")
        return 130
    except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError) as error:
        log(f"Test environment failed: {error}")
        return 1
    finally:
        if arguments.keep and completed:
            test_run.describe_kept_resources()
        else:
            test_run.cleanup()


if __name__ == "__main__":
    sys.exit(run())
