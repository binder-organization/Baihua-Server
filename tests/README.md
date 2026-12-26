# Test guide

## Choose the scope

| Command | Scope |
|---|---|
| `python3 tests/check_runner.py` | Standard-library checks of reporting, cleanup and selection. No service or Docker required. |
| `cargo test --locked` | Rust unit tests, including the rules under `tests/unit/`. |
| `python3 tests/run_tests.py --smoke` | Selected critical journeys. Skips local relay provisioning unless resources are kept. |
| `python3 tests/run_tests.py --test tests/test_rooms.py` | Partial selection by file or pytest node. Repeat `--test` to add paths. |
| `python3 tests/run_tests.py --verify-rewrap` | Local service, disposable PostgreSQL, Transit fixture, relay, full integration suite and offline maintenance. |
| `python3 tests/run_tests.py --docker` | Container service with the production image. The local relay and Transit fixtures are unavailable. |
| `python3 tests/check_database_roles.py` | Disposable standard database: application role privileges, ownership and migration revalidation after restart. |
| `python3 tests/check_deployment_lock.py` | Disposable local stack: deployment lock loss, takeover fencing and maintenance exclusion. |

Use Python 3.10 or later with the dependencies in `tests/requirements.txt`. The workflow uses Python 3.12 with `tests/constraints-python312.txt`. Update the constraints with the dependency set used in a reviewed run. The local relay needs an OpenSSL build with the algorithms used by the policy fixture.

The runner checks Rust formatting and linting by default. The workflow performs those checks in a separate job. A partial selection never substitutes for full validation. Both integration jobs use separate disposable Compose projects. Tests that share a service also share limits, storage state and failure controls. Keep those cases sequential within each service.

After building the current server image, run `python3 tests/check_security_startup.py` to verify configuration failures and rejection of unmarked or mismatched file volumes. The check keeps a sample file in the disposable volume and verifies that every rejected start leaves it intact. The deployment checks use separate temporary projects.

The browser-session tests use `https://browser.example.test` from `BAIHUA_ALLOWED_ORIGINS`, which the runner sets for every stack. They cover browser login, refresh, cookie clearing, conflicting credentials, WebSocket origin checks and native clients without an `Origin` header.

`python3 tests/check_database_roles.py` starts an isolated standard database and server, confirms the application role has no administrative privileges, role memberships or inherited privileges, and checks that it cannot create roles or databases. It also restarts the server to confirm the baseline migration checksums still validate. `python3 tests/check_deployment_lock.py` terminates only the deployment lock connection, observes the server exit, restarts it, checks that a stale ownership token cannot write, verifies takeover waits for an ownership-check transaction, and confirms an operator-held maintenance lock excludes startup.

Run `python3 tests/check_recovery.py` to rehearse a fresh installation, backup, restoration into a second isolated PostgreSQL project and rollback to the original deployment. The check uses a local server, the test mail service and the same local Transit fixture for both deployments. It compares wrapped keys, checks login and avatar bytes, reads ordinary and managed attachments, and verifies that missing or truncated files prevent cleanup. It also checks that a room created on the restored copy is absent after rollback. The fixture requires no production credentials or data.

## Preserve coverage

The runner checks the selected cases against `required_cases.txt` during the actual pytest collection. Each line contains a file, class and method separated by `::`. Parameterized cases append a space and the sorted JSON object of static parameters, one line per combination. Keep the list synchronized with additions. Review every removal or rename. Use synthetic values only.

Complete local runs require every case to pass. The container run permits only the seven cases in `suite_contract.py` to skip in the specified phase with the expected fixture reason. Validate the same behavior locally before changing this list. Avoid names as fixture switches. Use explicit fixtures and share helpers through `chat_client.py` and `database_support.py`.

Use real protocol deadlines where timing is part of the contract. For event-driven behavior use a monotonic deadline and match the relevant room or message. For failed writes verify the persisted state as well as the rejection.

## Resources and maintenance

Default mode starts a PostgreSQL container with an isolated volume. The `--local` option instead uses an existing loopback PostgreSQL instance and explicitly supplied credentials for a DB named with the `baihua_test_` prefix. This mode writes data. Only select a DB dedicated to testing. The runner does not drop that DB. Offline maintenance requires the disposable local service and cannot be combined with `--local`, `--docker` or `--keep`.

The maintenance check prepares records across ten managed fields. It stops the service, requires a failed attempt to reach the unavailable Transit fixture, restores Transit and checks the object set and versions. A second successful pass must leave the stored envelopes unchanged. The restarted service must return the expected data and enforce access limits.

If resources are kept for inspection, use the exact project-specific cleanup command printed by the runner. Never target the development or production project.

## Interpret the reports

Each invocation writes into its own directory under `tests/logs/reports/`. The workflow retains separate local and container artifacts for 14 days.

- `stages.json` records scope, environment, timing, failure stages, maintenance and cleanup status. A successful pytest result alone cannot establish that maintenance or cleanup succeeded.
- `results.json` records setup, call and teardown outcomes and durations. Missing phases count as incomplete execution. A failure before collection can leave only the stage report.
- `results.xml` provides JUnit results. The structured reports exclude raw parameter values, exception bodies, credentials, mail contents and server logs. Treat local diagnostic logs separately.

Read existing reports with `python3 tests/summarize_reports.py tests/logs/reports`. Use separate input directories for cold builds, warm builds and different runner sizes. The summary groups comparable modes and prints the median from five successful samples and the 95th percentile from twenty. These are runner durations. Measure total workflow latency, image construction and queue time separately. Compare the common cases across both environments before attributing a slowdown to the test language.
