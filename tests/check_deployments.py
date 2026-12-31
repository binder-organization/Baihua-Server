#!/usr/bin/env python3
"""Exercise deployment files using disposable projects, credentials and volumes."""

import argparse
import base64
import json
import os
import shlex
import socket
import subprocess
import sys
import time

import requests

from run_tests import PROJECT_ROOT, TestRun, choose_port


def execute(command, environment):
    result = subprocess.run(command, cwd=PROJECT_ROOT, env=environment,
                            capture_output=True, text=True, timeout=300)
    if result.returncode:
        raise RuntimeError(result.stdout + result.stderr)
    return result.stdout


def database_sql(command, environment, sql):
    return subprocess.run(
        [*command, "exec", "-T", "database", "sh", "-c",
         'PGPASSWORD="$BAIHUA_DB_PASSWORD" psql -v ON_ERROR_STOP=1 '
         '-U "$BAIHUA_DB_ROLE" -d "$POSTGRES_DB" -qAt -c ' + shlex.quote(sql)],
        cwd=PROJECT_ROOT, env=environment, capture_output=True, text=True, timeout=300,
    )


def certificates(directory, environment, algorithm="ML-DSA-44"):
    openssl = environment.get("BAIHUA_TEST_OPENSSL_BINARY", "openssl")
    root = directory / "root.pem"
    root_key = directory / "root.key"
    key = directory / "server.key"
    request = directory / "server.request"
    extensions = directory / "server.extensions"
    extensions.write_text("basicConstraints=critical,CA:FALSE\n"
                          "authorityKeyIdentifier=keyid:always\n"
                          "keyUsage=critical,digitalSignature\n"
                          "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n")
    commands = (
        ["req", "-x509", "-newkey", algorithm, "-noenc", "-days", "1",
         "-subj", "/CN=Deployment Test Root", "-keyout", str(root_key), "-out", str(root),
         "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "subjectKeyIdentifier=hash",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign"],
        ["req", "-new", "-newkey", algorithm, "-noenc", "-subj", "/CN=localhost",
         "-keyout", str(key), "-out", str(request)],
        ["x509", "-req", "-in", str(request), "-CA", str(root), "-CAkey", str(root_key),
         "-CAcreateserial", "-days", "1", "-extfile", str(extensions),
         "-out", str(directory / "server.pem")],
    )
    for command in commands:
        execute([openssl, *command], environment)


def check_deployment(mode, browser=False):
    fixture = TestRun(container_mode=True)
    try:
        verify_deployment(mode, fixture, browser)
    finally:
        fixture.cleanup()


def verify_deployment(mode, fixture, browser):
    project = fixture.project_name + "-deployment"
    environment = fixture.environment.copy()
    encrypted_port = choose_port()
    greeting_port = choose_port()
    while greeting_port == encrypted_port:
        greeting_port = choose_port()
    environment.update({
        "BAIHUA_DOMAIN": "localhost",
        "BAIHUA_ALLOWED_ORIGINS": f"https://localhost:{encrypted_port}",
        "BAIHUA_TRUSTED_PROXY_SECRET": os.urandom(32).hex(),
        "BAIHUA_PUBLIC_BIND_ADDRESS": "127.0.0.1",
        "BAIHUA_PUBLIC_PORT": str(encrypted_port),
        "BAIHUA_GREETING_PORT": str(greeting_port),
        "BAIHUA_DATABASE_PORT": "0",
        "POSTGRES_BOOTSTRAP_PASSWORD": os.urandom(32).hex(),
        "POSTGRES_TRANSPORT_SECURITY": "disable",
        "POSTGRES_TRUSTED_ROOT_CERTIFICATE_PATH": "",
        "BAIHUA_MAIL_SERVER_ADDRESS": "mail.example.test",
        "BAIHUA_MAIL_SERVER_PORT": "587",
        "BAIHUA_MAIL_ALLOW_TRADITIONAL_TRANSPORT": "true",
        "BAIHUA_MAIL_TRUSTED_ROOT_CERTIFICATE_PATH": "",
        "BAIHUA_MAIL_SETTINGS_DIRECTORY": str(fixture.mail_directory),
        "BAIHUA_CERTIFICATE_DIRECTORY": str(fixture.mail_directory),
        "BAIHUA_VERIFICATION_BASE_URL": f"https://localhost:{encrypted_port}",
        "BAIHUA_REQUIRE_ENCRYPTED_TRANSPORT": "true",
        "BAIHUA_VAULT_TRANSIT_SOCKET": "",
    })
    for variable in ("DATABASE", "AVATAR", "FILE", "CERTIFICATE"):
        environment[f"BAIHUA_{variable}_VOLUME"] = f"{project}-{variable.lower()}"
    server_image = environment.get("BAIHUA_TEST_SERVER_IMAGE", "baihua-server-integration:latest")
    entry_image = environment.get("BAIHUA_TEST_ENTRY_IMAGE", "baihua-entry-integration:latest")
    overlay = fixture.temporary_directory / "deployment.json"
    standard = mode in ("standard", "standard-automatic")
    if standard:
        filename = "docker-compose.yml"
        certificates(fixture.mail_directory, environment, algorithm="rsa:2048")
        certificate_store = fixture.temporary_directory / "certificates"
        certificate_directory = certificate_store / "live" / "localhost"
        certificate_directory.mkdir(parents=True)
        (certificate_directory / "fullchain.pem").write_bytes((fixture.mail_directory / "server.pem").read_bytes())
        (certificate_directory / "privkey.pem").write_bytes((fixture.mail_directory / "server.key").read_bytes())
        standard_entry_image = environment.get("BAIHUA_TEST_STANDARD_ENTRY_IMAGE", "baihua-standard-entry-integration:latest")
        environment["BAIHUA_CERTIFICATE_MODE"] = "provided"
        volumes = [f"{certificate_store}:/etc/letsencrypt:ro"]
        if mode == "standard-automatic":
            environment.update({"BAIHUA_CERTIFICATE_MODE": "automatic", "BAIHUA_ACME_EMAIL": "test@example.test"})
            certificate_fixture = PROJECT_ROOT / "tests" / "certbot_fixture.sh"
            volumes = [f"{certificate_directory}:/test-certificate:ro", f"{certificate_fixture}:/usr/local/bin/certbot:ro"]
        services = {"server": {"image": server_image}, "reverse-proxy": {
            "image": standard_entry_image, "volumes": volumes}}
        arguments = ["--profile", "production"]
    else:
        certificates(fixture.mail_directory, environment)
        arguments = []
        if mode == "post-quantum":
            filename = "compose.post-quantum.yml"
            services = {"server": {"image": server_image}, "entry": {"image": entry_image}}
        else:
            filename = "compose.relay.yml"
            policy, public_key = fixture.prepare_relay_policy()
            policy_directory = fixture.temporary_directory / "policy"
            policy_directory.mkdir(mode=0o755)
            (policy_directory / "policy.json").write_bytes(policy.read_bytes())
            (policy_directory / "public-key.txt").write_bytes(public_key.read_bytes())
            environment.update({
                "BAIHUA_RELAY_DB_BOOTSTRAP_PASSWORD": os.urandom(32).hex(),
                "BAIHUA_RELAY_DB_PASSWORD": os.urandom(32).hex(),
                "BAIHUA_RELAY_PROXY_SECRET": os.urandom(32).hex(),
                "BAIHUA_RELAY_CAPABILITY_SECRET": base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("="),
                "BAIHUA_RELAY_DOMAIN": "localhost",
                "BAIHUA_RELAY_PUBLIC_PORT": str(encrypted_port),
                "BAIHUA_RELAY_CERTIFICATE_DIRECTORY": str(fixture.mail_directory),
                "BAIHUA_RELAY_POLICY_DIRECTORY": str(policy_directory),
            })
            environment["BAIHUA_RELAY_DB_URL"] = (
                f"postgres://baihua_relay:{environment['BAIHUA_RELAY_DB_PASSWORD']}@localhost/baihua_relay")
            services = {"relay": {"image": server_image}, "entry": {"image": entry_image}}
    overlay.write_text(json.dumps({"services": services}))
    command = ["docker", "compose", "--env-file", "/dev/null", "-p", project,
               "-f", str(PROJECT_ROOT / filename), "-f", str(overlay), *arguments]
    try:
        execute([*command, "config", "--quiet"], environment)
        if standard:
            selected = execute([*command[:-2], "config", "--services"], environment).splitlines()
            if selected != ["database"]:
                raise RuntimeError(f"Unexpected default services: {selected}")
        execute([*command, "up", "-d", "--no-build", "--wait", "--wait-timeout", "120"], environment)
        role = database_sql(
            command, environment,
            "SELECT current_user, rolsuper, rolcreatedb, rolcreaterole, rolreplication, "
            "rolbypassrls, rolinherit FROM pg_roles WHERE rolname = current_user",
        )
        fields = role.stdout.strip().split("|")
        expected_role = "baihua_relay" if mode == "relay" else environment["POSTGRES_USER"]
        if role.returncode or len(fields) != 7 or fields[0] != expected_role:
            raise RuntimeError(f"Could not verify the application role: {role.stdout}{role.stderr}")
        if fields[1:] != ["f"] * 6:
            raise RuntimeError(f"The application role has unexpected privileges: {fields}.")
        for statement in ("CREATE ROLE baihua_deployment_probe NOLOGIN",
                          "CREATE DATABASE baihua_deployment_probe"):
            probe = database_sql(command, environment, statement)
            if probe.returncode == 0 or "permission denied" not in probe.stdout + probe.stderr:
                raise RuntimeError(f"The application role ran a privileged statement: {statement}")
        if mode != "relay":
            with requests.Session() as client:
                client.trust_env = False
                for attempt in range(30):
                    try:
                        response = client.get(
                            f"http://localhost:{greeting_port}/greet?deployment=check", timeout=2)
                        response.raise_for_status()
                        assert response.json()["data"]["server_identity"] == "baihua"
                        break
                    except requests.RequestException:
                        time.sleep(1)
                else:
                    raise RuntimeError("Deployment greeting did not become available.")
        if standard:
            root = fixture.mail_directory / "root.pem"
            with requests.Session() as client:
                client.trust_env = False
                address = f"https://localhost:{encrypted_port}/api/v1/user/me"
                for attempt in range(30):
                    try:
                        response = client.get(address, verify=str(root), timeout=2)
                        assert response.status_code == 401, response.text
                        break
                    except requests.RequestException as error:
                        last_connection_error = error
                        time.sleep(1)
                else:
                    raise RuntimeError("Standard encrypted entry did not become available.") from last_connection_error
                if browser:
                    import bcrypt
                    from browser_probe import check_browser
                    password = "Baihua-browser-deployment-password!"
                    password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=4)).decode()
                    inserted = database_sql(command, environment,
                        "INSERT INTO users (id, username, email, password, email_verified_at) VALUES "
                        f"(gen_random_uuid(), 'browser-probe', 'browser@example.test', '{password_hash}', clock_timestamp())")
                    if inserted.returncode:
                        raise RuntimeError("Could not prepare the synthetic browser account.")
                    check_browser(f"https://localhost:{encrypted_port}", "browser-probe", password)
                redirect = client.get(f"http://localhost:{greeting_port}/api/v1/user/me?probe=1",
                                      allow_redirects=False, timeout=5)
                assert redirect.status_code == 308
                assert redirect.headers["Location"] == address + "?probe=1"
                if mode == "standard-automatic":
                    challenge = client.get(f"http://localhost:{greeting_port}/.well-known/acme-challenge/fixture", timeout=5)
                    assert challenge.status_code == 200 and challenge.text == "certificate-fixture"
                    for attempt in range(30):
                        if execute([*command, "exec", "-T", "reverse-proxy", "sh", "-c",
                                    "test ! -f /run/certificate-renewed || echo renewed"], environment).strip():
                            break
                        time.sleep(1)
                    else:
                        raise RuntimeError("Certificate renewal hook did not run.")
                execute([*command, "up", "-d", "--no-deps", "--force-recreate", "reverse-proxy"], environment)
                for attempt in range(30):
                    try:
                        if client.get(address, verify=str(root), timeout=2).status_code == 401:
                            break
                    except requests.RequestException:
                        pass
                    time.sleep(1)
                else:
                    raise RuntimeError("Proxy recreation interrupted protected requests.")
                if browser:
                    execute([*command, "up", "-d", "--no-deps", "--force-recreate", "--wait", "server"], environment)
                    check_browser(f"https://localhost:{encrypted_port}", "browser-probe", password)
        else:
            probe = [sys.executable, "tests/post_quantum_probe.py", f"127.0.0.1:{encrypted_port}",
                     "localhost", str(fixture.mail_directory / "root.pem"), "--openssl",
                     environment.get("BAIHUA_TEST_OPENSSL_BINARY", "openssl")]
            if mode == "relay":
                probe += ["--path", "/api/v1/relay/policy", "--expected-body", '"payload"']
            else:
                probe += ["--path", "/api/v1/user/me", "--expected-status", "401",
                          "--expected-body", '"AUTHENTICATION_ERROR"']
            for attempt in range(30):
                try:
                    with socket.create_connection(("127.0.0.1", encrypted_port), timeout=2):
                        break
                except OSError:
                    time.sleep(1)
            else:
                raise RuntimeError("Encrypted entry did not become available.")
            execute(probe, environment)
        print(f"Passed deployment: {mode}", flush=True)
    except Exception:
        print(execute([*command, "logs", "--no-color", "--tail", "50"], environment), file=sys.stderr)
        raise
    finally:
        execute([*command, "down", "-v", "--remove-orphans"], environment)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--browser", action="store_true")
    parser.add_argument("--deployment", action="append",
                        choices=("standard", "standard-automatic", "post-quantum", "relay"))
    arguments = parser.parse_args()
    for deployment in arguments.deployment or ("standard", "standard-automatic", "post-quantum", "relay"):
        check_deployment(deployment, browser=arguments.browser)
