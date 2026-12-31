#!/usr/bin/env python3
"""Check security startup failures against an isolated plaintext test database."""

import subprocess

from run_tests import PROJECT_ROOT, TestRun


def run():
    test_run = TestRun(container_mode=True)
    try:
        test_run.prepare_mail_certificates()
        test_run.write_server_configuration(2424, host="0.0.0.0")
        test_run.environment["BAIHUA_VERIFICATION_BASE_URL"] = "https://localhost:2424"
        test_run.start_container_services()
        previous_file = test_run.test_files_directory / ("a" * 64)
        previous_file.write_bytes(b"unrelated storage")
        scenarios = (
            ("short token secret", {"BAIHUA_SESSION_RETRY_ENCRYPTION_KEY": "a"}, "32 hexadecimal bytes"),
            ("empty application password", {"POSTGRES_PASSWORD": ""},
             "application database password cannot be empty"),
            ("bootstrap account as application role", {"POSTGRES_USER": "postgres"},
             "cannot be the bootstrap administrator"),
            ("plaintext browser origin", {"BAIHUA_ALLOWED_ORIGINS": "http://localhost:8080"},
             "must use the https scheme"),
            ("browser origin with a path",
             {"BAIHUA_ALLOWED_ORIGINS": "https://chat.example.test/path"},
             "must contain an exact scheme"),
            ("automatic DB fallback", {"POSTGRES_TRANSPORT_SECURITY": "prefer"},
             "DB transport security must be"),
            ("encrypted DB required", {"POSTGRES_TRANSPORT_SECURITY": "require"},
             "server does not support TLS"),
            ("verified DB required", {"POSTGRES_TRANSPORT_SECURITY": "verify-full"},
             "server does not support TLS"),
            ("unmarked file storage", {}, "Cannot initialize nonempty file storage"),
            ("unrelated file storage", {}, "File storage belongs to a different DB"),
        )
        for name, overrides, expected in scenarios:
            if name == "unrelated file storage":
                marker = test_run.test_files_directory / ".baihua-storage"
                marker.write_text("0192f4c1-7a3e-7d21-9a1b-2c3d4e5f6a7b", encoding="utf-8")
            options = []
            for key, value in overrides.items():
                options.extend(["-e", f"{key}={value}"])
            result = subprocess.run(
                test_run.compose_command(
                    "--profile", "container", "run", "--rm", "--no-deps",
                    *options, "server",
                ),
                cwd=PROJECT_ROOT,
                env=test_run.environment,
                capture_output=True,
                text=True,
                timeout=30,
            )
            output = result.stdout + result.stderr
            if result.returncode == 0 or expected not in output:
                raise RuntimeError(f"Startup rejection failed: {name}\n{output}")
            if previous_file.read_bytes() != b"unrelated storage":
                raise RuntimeError("Startup changed unrelated file storage.")
            print(f"Passed: {name}", flush=True)
    finally:
        test_run.cleanup()


if __name__ == "__main__":
    run()
