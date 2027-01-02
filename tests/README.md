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

Default mode starts a PostgreSQL container with an isolated volume. The `--local` option instead uses an existing loopback PostgreSQL instance and explicitly supplied credentials for a DB named with the `baihua_test_` prefix. This mode writes data. Only select a DB dedicated to testing. The runner does not drop that DB. For runs that start the anonymous relay, set `BAIHUA_TEST_RELAY_DB` to a separate, empty `baihua_test_` database owned by the same role. The runner leaves this database in place. Without that setting, the role needs `CREATEDB` to create the disposable relay database.

With `--keep`, local runs stay active after the suite finishes to keep Transit keys in memory. Press Ctrl+C to stop the services and clean up disposable resources. Container runs leave the Compose project running and print the cleanup command.

Offline maintenance requires the disposable local service and cannot be combined with `--local`, `--docker` or `--keep`.

The maintenance check prepares records across ten managed fields. It stops the service, requires a failed attempt to reach the unavailable Transit fixture, restores Transit and checks the object set and versions. A second successful pass must leave the stored envelopes unchanged. The restarted service must return the expected data and enforce access limits.

If resources are kept for inspection, use the exact project-specific cleanup command printed by the runner. Never target the development or production project.

## Interpret the reports

Each invocation writes into its own directory under `tests/logs/reports/`. The workflow retains separate local and container artifacts for 14 days.

- `stages.json` records scope, environment, timing, failure stages, maintenance and cleanup status. A successful pytest result alone cannot establish that maintenance or cleanup succeeded.
- `results.json` records setup, call and teardown outcomes and durations. Missing phases count as incomplete execution. A failure before collection can leave only the stage report.
- `results.xml` provides JUnit results. The structured reports exclude raw parameter values, exception bodies, credentials, mail contents and server logs. Treat local diagnostic logs separately.

Read existing reports with `python3 tests/summarize_reports.py tests/logs/reports`. Use separate input directories for cold builds, warm builds and different runner sizes. The summary groups comparable modes and prints the median from five successful samples and the 95th percentile from twenty. These are runner durations. Measure total workflow latency, image construction and queue time separately. Compare the common cases across both environments before attributing a slowdown to the test language.

## Stage three deployment and concurrency checks

Run formatting and linting once after the changes, followed by the unit tests,
`check_runner.py`, the complete local suite with `--verify-rewrap`, and the complete
container suite. Run `check_database_roles.py`, `check_deployment_lock.py`,
`check_security_startup.py`, `check_deployments.py` and `check_recovery.py` against
the same final source and freshly built server image. The deployment lock check
also interrupts an active upload, restarts PostgreSQL and interrupts then resumes
offline maintenance. It never operates on the development project.

`test_revocation_races.py` races refresh and login against global logout with an
expired session, bypasses in-process notifications to check socket authorization,
revokes each upload authorization scope, interrupts downloads after revocation,
and resumes a download with a refreshed credential. Stream interruption is
measured at the client; already buffered bytes are not proof of a server send
after revocation. The suite retains the request identifiers for unexpected errors.
Server database diagnostics log error codes, table and constraint names without
logging row values. The earlier intermittent logout failure has no established
root cause; passing stress repetitions is evidence of coverage, not proof that
all scheduling orders are safe.

Install the optional browser tools with `python3 -m pip install playwright` and
`python3 -m playwright install chromium`. Then run
`python3 tests/check_deployments.py --deployment standard --browser`. Chromium
uses a disposable context and ignores only the test certificate. The probe
loads a route-fulfilled same-origin HTML document because API responses carry
`default-src 'none'`, and disables the Chromium local-network-access WebSocket
check for localhost. The check uses the actual Nginx entry and verifies login,
protected cookie attributes, cookie refresh, WebSocket authentication, cookie
clearing, cross-origin preflight rejection and server recreation. No personal
browser profile is accessed.

For performance measurements, run:

```bash
python3 tests/check_performance.py --output tests/logs/performance.json
```

Optionally pass `--baseline-binary /absolute/path/to/previous/baihua-server` for a
binary built from the same schema baseline. The script adds a three-millisecond
delay to the local Transit fixture and measures ordinary and managed pages of
10, 50 and 100 messages with text, repeated quotes, attachments and reactions.
It also measures 1, 10 and 50 receiving connections, history requests with 0,
2, 4 and 8 concurrent uploads, and one-mebibyte downloads for both binaries.
The history data set is shared; fanout, download and upload-load cases use
fresh rooms or accounts for each binary. Connection states and database
statement counts come from PostgreSQL; they are not client-side pool acquisition
times. Reports include raw aggregate samples and medians; five samples do not
support a tail percentile or a production capacity claim. Test credentials,
message contents and keys are never written into the performance report. Keep
the same hardware, configuration and fixture delays when comparing results.

### Stage three verification results

The 2026-12-31 run used macOS 27.0.1 on arm64, Python 3.14.11, PostgreSQL 18.6
and Chromium 161.0.8219.4. The baseline binary was built from commit `9ff7b8f`
before the working-tree changes.

The first complete local run with `--verify-rewrap` reported 240 passed and one
failure: `test_rotation_recovery_and_socket_reauthentication` received HTTP 500
with `session_refresh_tokens_check1`. A focused login and refresh stress loop
also reproduced `user_sessions_check4`, and the database clock stepped backwards
by about 0.2 seconds once in 20,000 round-trip readings. Session, token and
device timestamp writes now use `GREATEST(...)` with the row timestamps they
must not precede. The new
`test_wall_clock_rollback_keeps_session_updates_available` shifts stored
timestamps into the future and covers refresh, login replacement and global
logout. After the fix the complete local run passed 242 tests and verified
managed key rotation, retry, restart and readback. The complete container run
passed 235 tests with seven expected fixture skips. The six affected local
files were rerun separately (110 passed), as was their container selection
(109 passed, one expected skip). The 18 unit tests, 12 runner checks,
`check_database_roles.py`, `check_recovery.py`, `check_deployment_lock.py`,
`check_security_startup.py` (10 rejection scenarios) and all four deployment
modes in `check_deployments.py` passed on the final source; the browser probe
only covers the `standard` and `standard-automatic` modes.

The first deployment lock attempt before the fix failed after its database
restart with a connection-pool timeout; an immediate rerun passed, as did the
post-fix run. The source of that timeout was not established. The browser probe
initially loaded `/greet`, whose `default-src 'none'` policy blocked its fetch.
It now uses a route-fulfilled same-origin HTML document and disables the
Chromium local-network-access WebSocket check for localhost. The browser probe
then passed in both standard modes, and all four deployment modes passed.

#### Performance comparison

Each of two baseline-versus-current runs shared the same fixture, configuration
and history data set for both binaries. Each value is a median of five warm
samples; the first request and the individual samples remain in the report.

| Managed quote page size | Baseline run 1 | Current run 1 | Baseline run 2 | Current run 2 |
|---:|---:|---:|---:|---:|
| 10 messages | 146.9 | 99.5 | 132.5 | 86.8 |
| 50 messages | 550.0 | 328.9 | 532.9 | 320.1 |
| 100 messages | 1071.1 | 566.4 | 1058.9 | 550.0 |

Values are milliseconds. Transit reveal calls for those pages were 20, 100 and
200 before and 11, 51 and 101 after, in both runs. The other 21 history cases
did not change in a consistent direction across the two runs (percentage change
between -36% and +70%). With five warm samples per case, those differences are
not attributable to the change.

The remaining medians were:

| Workload (median milliseconds) | Baseline 1 | Current 1 | Baseline 2 | Current 2 |
|---|---:|---:|---:|---:|
| Receive fanout, 1 distinct account | 13.4 | 13.0 | 15.9 | 11.1 |
| Receive fanout, 10 distinct accounts | 18.5 | 28.5 | 22.0 | 41.9 |
| Receive fanout, 50 distinct accounts | 24.1 | 40.5 | 28.6 | 28.8 |
| Receive fanout, 50 connections for one account | 27.0 | 32.4 | 29.1 | 28.4 |
| History request with 0 uploads | 18.9 | 19.1 | 18.9 | 18.9 |
| History request with 2 uploads | 16.1 | 17.9 | 16.2 | 20.3 |
| History request with 4 uploads | 12.1 | 21.3 | 19.8 | 21.7 |
| History request with 8 uploads | 17.9 | 33.9 | 16.6 | 22.1 |
| One-mebibyte download | 1179.1 | 1256.5 | 1169.8 | 1186.3 |

These fanout and upload-load medians were noisy. A control run with the same
binary on both sides measured 24.0 against 18.6 milliseconds for the 10-receiver
fanout and 20.7 against 16.1 milliseconds for the eight-upload case. The
five-sample medians therefore do not establish a regression, and no capacity
conclusion follows. No request failed at any tested upload count, and
PostgreSQL showed 2, 4 and 8 `idle in transaction` connections while the
corresponding upload connections were held. The configured download rate was
eight mebibits per second.
