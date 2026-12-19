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
        test_run.start_database()
        test_run.start_container_mail()
        scenarios = (
            ("short token secret", {"BAIHUA_SESSION_RETRY_ENCRYPTION_KEY": "a"}, "32 hexadecimal bytes"),
            ("automatic DB fallback", {"POSTGRES_TRANSPORT_SECURITY": "prefer"},
             "DB transport security must be"),
            ("encrypted DB required", {"POSTGRES_TRANSPORT_SECURITY": "require"},
             "server does not support TLS"),
            ("verified DB required", {"POSTGRES_TRANSPORT_SECURITY": "verify-full"},
             "server does not support TLS"),
        )
        for name, overrides, expected in scenarios:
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
            print(f"Passed: {name}", flush=True)
    finally:
        test_run.cleanup()


if __name__ == "__main__":
    run()
