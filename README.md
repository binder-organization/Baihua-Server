# Baihua: The Communication Tool for Developers

[![Author: Gavin Zheng](https://img.shields.io/badge/Author-Gavin_Zheng-f2f28d)](https://github.com/GavZheng)
![Language: Rust](https://img.shields.io/badge/Language-Rust-orange)
![Version: 0.1.6](https://img.shields.io/badge/Version-0.1.6-blue)
![License: Apache v2](https://img.shields.io/badge/License-Apache%20v2-green)
![Github Stars](https://img.shields.io/github/stars/Binder-organize/Baihua-Server?style=flat&color=red)
[![Contributor Covenant](https://img.shields.io/badge/Contributor%20Covenant-3.0-4baaaa.svg)](CODE_OF_CONDUCT.md)
[![Docs](https://img.shields.io/badge/Docs-GitHub%20Pages-blue?logo=github)](https://binder-organize.github.io/Baihua-Server-Docs)

[English](README.md) | [简体中文](./docs/zh-CN/README_zh-CN.md)

Baihua is a team communication tool customized for developers, built with **Rust**, designed to help developers complete various tasks efficiently.

---

## Table of Contents
- [Table of Contents](#table-of-contents)
- [Why We Need Baihua](#why-we-need-baihua)
- [Quick Start](#quick-start)
- [Stage three operational boundaries](#stage-three-operational-boundaries)
- [How to Participate in Baihua's Development](#how-to-participate-in-baihuas-development)
- [Special Thanks](#special-thanks)
- [Contributors](#contributors)
- [FAQ](#faq)
- [License](#license)

---

## Why We Need Baihua
In today's development work, we often need to switch frequently between multiple tools and platforms: for example, operating Git in the terminal, checking project Issues in the browser, managing CI/CD in another panel, and tracking progress using spreadsheets or separate tools... This fragmented workflow not only reduces efficiency but also interrupts the developer's most precious state of 'flow'.

Baihua is born to end this fragmented experience. It is a team communication tool customized for developers, deeply integrating the tools you use daily—such as Git, GitHub/GitLab, dependency management, and build systems—unifying them into a coherent workflow.

---

## Quick Start

### Prerequisites

- **Docker** (for PostgreSQL)
- **Rust 1.100.1 toolchain** (with rustfmt + clippy)
- **CMake, a C++ compiler, OpenSSL development headers, and pkg-config** (for building AWS-LC and TLS dependencies)
- **Python 3.10+** and `pip install -r tests/requirements.txt` (for tests)
- **OpenSSL 3.5 or newer** (to create isolated test certificates and sign the anonymous relay policy)

### Development

This release supports fresh installations only. Use an empty DB, a new application directory (`BAIHUA_DIR`) and new volumes. Earlier releases cannot be upgraded in place.

```bash
# 1. Set up environment variables
cp .env.example .env
```

Before starting the server, edit `.env` to set `BAIHUA_MAIL_SENDER_ADDRESS`, `BAIHUA_MAIL_SERVER_ADDRESS` and `BAIHUA_VERIFICATION_BASE_URL`. For authenticated mail, set `BAIHUA_MAIL_USERNAME` and `BAIHUA_MAIL_PASSWORD`.

```bash
# 2. Start PostgreSQL via Docker
docker compose up -d database

# 3. Start the server (auto-runs migrations on first start)
cargo run
```

The server starts on `http://localhost:2424`. An interactive console is available in the terminal — type `help` for commands.

To run the Python integration suite with an isolated DB, encrypted mail delivery and a local server, use the following command.

```bash
python3 tests/run_tests.py
```

Use `python3 tests/run_tests.py --docker` to run the server inside a container. On macOS with Colima, the runner places its temporary file directory under your home directory so Docker can access the bind mount. If you run the container manually with another bind mount, use a host directory shared with the Colima virtual machine and writable by the `baihua` user.

The [test guide](tests/README.md) describes fast feedback, environment differences, required cases, maintenance checks and timing reports.

### Production

Deploy the entire stack with Docker Compose:

```bash
# 1. Prepare production environment variables
cp .env.production.example .env.production
# Then edit .env.production with your production values, including BAIHUA_ACME_EMAIL for automatic certificates.

# 2. Build and start everything (first build may take 10-15 min)
docker compose --env-file .env.production --profile production up -d --build
```

> The first build downloads and compiles all Rust dependencies from scratch inside Docker.
> Later build times depend on which build layers remain cached.
> To watch build progress, use `docker compose --env-file .env.production --profile production up --build` (without `-d`).

Configure email verification in `.env.production`: set the mail sender, server, and password, and check that the verification address matches the public domain. Nonempty mail values from this file override `config.toml`; the mail password is read only from the environment. No additional production configuration file is needed.

Set `BAIHUA_GREET_MESSAGE` in `.env.production` to customize the public `/greet` message. The default is `Hello Baihua.`. The response always includes `server_identity: "baihua"` so clients can recognize the server independently of the message.

Before starting a public deployment, check these items:

- Install Docker and Docker Compose on the deployment host.
- Point `BAIHUA_DOMAIN` to the deployment host.
- Allow incoming traffic on ports 80 and 2424. Port 80 serves the plaintext greeting, certificate verification, and redirects; clients use encrypted connections on port 2424.
- Replace `POSTGRES_PASSWORD` and `POSTGRES_BOOTSTRAP_PASSWORD` with two different strong random values, replace `BAIHUA_SESSION_RETRY_ENCRYPTION_KEY` with a strong random value, and generate a separate `BAIHUA_TRUSTED_PROXY_SECRET`.
- Set `BAIHUA_ALLOWED_ORIGINS` to the exact browser origins that may use cookie sessions and browser WebSocket connections.
- Keep `.env.production` outside version control.
- Back up the database, avatar, and file volumes before maintenance or recovery.

This starts the database, server, and encrypted public entry point:

| Service | Container | Port |
|---------|-----------|------|
| **database** | Compose-managed | 2423 (localhost only) |
| **server** | Compose-managed | Protected Unix socket only |
| **reverse proxy** | Compose-managed | 80 for the plaintext greeting, certificate verification, and redirects; 2424 for encrypted connections |

The database port is bound to the deployment host's local address and is not exposed to the internet. The server has no host port; Nginx reaches it through a protected shared Unix socket. Clients connect to `https://BAIHUA_DOMAIN:2424`. Port 80 serves the public plaintext `/greet` endpoint, certificate verification, and redirects for other paths. WebSocket clients connect to `wss://BAIHUA_DOMAIN:2424/websocket`. Uploaded avatars are stored in the `baihua-account-avatar-data` volume; file message bytes are stored in `baihua-account-file-data`; database records are stored in `baihua-account-postgres-data`.

When encrypted transport is required in production, the server accepts encrypted requests only when they arrive through the configured protected proxy socket and carry the matching proxy secret. The public `/greet` endpoint accepts unencrypted requests from any source without proxy authentication. The standard and strict post-quantum account deployments serve it on port 80; the greeting port can be changed with `BAIHUA_GREETING_PORT`. The anonymous relay exposes its relay entry point without `/greet`. An alternative proxy must overwrite `X-Forwarded-Proto` with `https` after terminating an encrypted connection, set `X-Real-IP` to the client address, and send the matching proxy secret. The existing production setting `BAIHUA_REQUIRE_ENCRYPTED_TRANSPORT` controls this requirement.

The strict post-quantum deployment uses [a separate Compose file](compose.post-quantum.yml) and [environment template](.env.post-quantum.example). It requires a private post-quantum certificate authority and a compatible client. The [deployment guide](https://binder-organize.github.io/Baihua-Server-Docs/docs/v0.1.5/deployment#strict-post-quantum-transport-development-server) covers certificate distribution, the configured mail provider and transport acceptance.

### Database credentials

The standard deployment separates the PostgreSQL bootstrap administrator from the application role. `POSTGRES_BOOTSTRAP_PASSWORD` is passed only to the database container, which uses it while an empty data directory is initialized. The initialization script creates the `POSTGRES_USER` login role with `NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, `NOREPLICATION`, and `NOINHERIT`, makes it the owner of `POSTGRES_DB`, and removes the default public access to that database. It also refuses an empty application password, the bootstrap password as the application password, or the bootstrap role as the application role. The server receives only the application credentials. The standard and strict post-quantum Compose files set `BAIHUA_REQUIRE_DATABASE_ROLE_SEPARATION=true`, so startup also rejects a connected role with administrative privileges, role memberships, or inherited privileges.

The initialization script runs only on a new data directory. Changing environment variables on an existing volume does not change existing roles; inspect `current_user`, `pg_roles`, `pg_auth_members`, and the database owner before claiming that permissions were tightened. The application role owns the application database and can create the tables, indexes, functions, and triggers required by the baseline migrations. Run `python3 tests/check_database_roles.py` to verify this on a disposable stack. The backup and restore commands below use the application role through `BAIHUA_DB_ROLE` and `BAIHUA_DB_PASSWORD`, never the bootstrap account.

### Browser origins

Browser login, cookie refresh, cookie clearing, and WebSocket upgrades share `websocket.allowed_origins`. The standard deployment reads the comma-separated list from `BAIHUA_ALLOWED_ORIGINS`; for example `BAIHUA_ALLOWED_ORIGINS=https://chat.example.com,https://web.example.com:8443`. Entries match the scheme, host, and optional port exactly and must not contain a path, query string, trailing slash, or wildcard. Production accepts only `https` origins. An empty list rejects every browser-origin request. Native clients that send `Authorization` without an `Origin` header keep working, while any WebSocket request that carries an `Origin` is checked. Browser session requests also require `X-Baihua-Session-Request: browser`. Session cookies keep `Secure`, `HttpOnly`, `SameSite=Strict`, and their path restrictions.

### Deployment lock

The server holds a dedicated PostgreSQL session-level advisory lock. A periodic probe on that same connection, separate from the business pool, detects a lost lock. When the probe fails or the database restarts, the server stops accepting requests with 503, closes WebSocket connections, stops cleanup and managed-room conversion, and exits so the deployment can start a fresh process. The replacement must acquire the lock again before migrations and file verification. A `deployment_ownership` row lock and per-row trigger guard database writes and file mutations, so a transaction from an old process cannot commit after takeover and taking over waits for an in-flight writer to finish. Startup and `--rewrap-managed-keys` use the same protection. Run `python3 tests/check_deployment_lock.py` to rehearse lock loss, takeover, and maintenance exclusion on a disposable stack.

### Message visibility

Ordinary and managed rooms check current history permissions for each recipient before delivering messages, edits, deletions, stickers and reaction notifications. With `since_join`, the latest join time applies. A hidden quote target leaves only `message_id` and `available: false` in `quote`. Receipts, live events and history share the stored `created_at` timestamp. In production, WebSocket DB and internal errors return a code and a generic message.

### Chat encryption

Ordinary rooms can be upgraded to server-managed encryption and downgraded after one current administrator confirms. The proposer can confirm, including in a two-person room. Managed room content and attachments are encrypted at rest with Vault Transit data-key wrapping. Add [the Vault socket overlay](compose.vault.yml) to the account deployment when using a protected external Vault proxy.

New end-to-end sessions use the dedicated anonymous relay. [The relay Compose deployment](compose.relay.yml) provides a separate database, origin socket and public entry point. It requires an independently signed protocol-admission policy and a compatible client implementation. The [encryption and deployment guides](https://binder-organize.github.io/Baihua-Server-Docs/docs/v0.1.5/encrypted-chat) describe queue capabilities, ciphertext expiry and key management.

After rotating the external Vault wrapping key, stop the account service and run `baihua-server --rewrap-managed-keys <version>` with the target key version and the regular deployment configuration. The offline pass is safe to retry.

Run one server instance for each database and local file volume. File storage, active upload tracking, and WebSocket connections are local to the server process. An exclusive account DB deployment lock also protects offline maintenance. Multiple server instances require shared file storage and distributed coordination, which this version does not provide.

File uploads default to a 5 gibibyte limit, a 50 gibibyte logical quota for each user, at most two concurrent uploads for each user, and a 30 second wait for the next upload chunk. Configure these values with `file.max_bytes`, `file.per_user_quota_bytes`, `file.maximum_concurrent_uploads_per_user`, and `file.upload_idle_timeout_secs` in `config.toml`. File upload requests are exempt from the ordinary request timeout. Each chunk resets the idle timeout. The overall deadline defaults to 7200 seconds (`file.upload_maximum_duration_secs`). A valid access token is required at admission. Its normal expiry during transfer is allowed, but the account, device, session and room membership must remain valid at completion.

The container entrypoint starts as root to prepare application directories, then runs the server as the `baihua` user. If a bind mount rejects ownership changes, startup continues only when that user can write to the mounted directory.

To accept public traffic, set `BAIHUA_DOMAIN` in `.env.production` to a domain whose address points to this host. Nginx starts automatically with the production profile, uses Certbot to obtain and renew the certificate, and serves `/greet` over plaintext while redirecting other unencrypted requests to port 2424. Encrypted transport is enforced by default; set `BAIHUA_REQUIRE_ENCRYPTED_TRANSPORT=false` only if you deliberately need the server to accept unencrypted requests. Allow incoming connections on ports 80 and 2424:

```bash
docker compose --env-file .env.production --profile production up -d --build
```

Nginx forwards WebSocket connections and Certbot manages public certificates. Its certificate state is stored in `baihua-account-nginx-certificates`; preserve this volume during updates. The server and database ports are not exposed to the internet.

If you already use another reverse proxy, load balancer, or ingress controller, remove the `reverse-proxy` service from the Compose deployment and mount the protected origin socket volume into your existing entry point and forward traffic to `/run/baihua-origin/application.sock`. Supply the independent proxy secret and overwrite the client address and forwarded protocol headers. Make sure it provides encrypted connections and forwards WebSocket upgrade requests.

The server is gated by the database health check and includes a Docker HEALTHCHECK (`GET /greet`). Logs:

```bash
docker compose --env-file .env.production --profile production logs -f
```

To stop the stack while keeping database records, uploaded avatars, file message bytes, and certificates:

```bash
docker compose --env-file .env.production --profile production down
```


### Standard Nginx certificates

All deployments build their Nginx entry from `deploy/nginx`. The standard target adds Certbot for public certificate management. The strict post-quantum and anonymous relay targets use the same Nginx and OpenSSL base without Certbot, and still require their separately provisioned private certificates.

For automatic public certificates, keep `BAIHUA_CERTIFICATE_MODE=automatic`, set `BAIHUA_ACME_EMAIL` to the operator contact address, and ensure the public domain resolves to this host and port 80 reaches Nginx. This setting enables automatic agreement to the certificate authority terms. Nginx serves `/greet` and the domain validation challenge path during initial issuance. Once Certbot obtains the certificate, Nginx enables the encrypted listener. Subsequent certificate renewal attempts run every twelve hours and reload Nginx after successful renewal. Keep port 80 reachable for renewal. If issuance fails, inspect proxy logs and verify the domain and inbound port. Initial failures retry after one hour.

To use an externally managed certificate, set `BAIHUA_CERTIFICATE_MODE=provided`. Place the full certificate chain and its private key in the configured `BAIHUA_CERTIFICATE_VOLUME`, under `live/<domain>/fullchain.pem` and `live/<domain>/privkey.pem`. The volume is mounted at `/etc/letsencrypt`; it must contain the certificate before startup. After externally renewing the files, run `docker compose --env-file .env.production --profile production exec reverse-proxy nginx -s reload -c /run/baihua-nginx.conf`. Keep the private key protected and back up the certificate volume.

### Fresh installations only

Use a new Compose project and empty DB, avatar, file and certificate volumes. Start from the new production environment template. Do not reuse a previous release’s environment file or run an in-place upgrade. For a native installation, use a fresh application directory and DB.

Startup validates migration checksums and the hidden `.baihua-storage` marker, then checks every referenced file for presence and size before cleanup. A matching marker identifies the installation. A size check cannot detect corruption that preserves length. Back up and restore all data from the same snapshot. Substitute the configured names for the default volume names below.

After startup, check service health and recent logs.

```bash
docker compose --env-file .env.production --profile production exec -T server curl -fsS --unix-socket /run/baihua-origin/application.sock http://localhost/greet
docker compose --env-file .env.production --profile production logs --tail=100
```

### Back up and restore production data

Stop writes during the maintenance window. Store the backup outside the repository and image build context. Protect `.env.production`, custom configuration and mail credentials separately. For managed rooms, back up the Vault Transit key named `baihua` and every version referenced by the snapshot using your Vault backup procedure. Confirm access to those versions before restoring.

```bash
umask 077
set -e
backup_directory=$(mktemp -d "$HOME/baihua-backup.XXXXXXXX")
trap 'docker compose --env-file .env.production --profile production start server' EXIT
docker compose --env-file .env.production --profile production stop server
docker compose --env-file .env.production exec -T database sh -c 'PGPASSWORD="$BAIHUA_DB_PASSWORD" pg_dump -U "$BAIHUA_DB_ROLE" -d "$POSTGRES_DB" -Fc' > "$backup_directory/database.dump"
docker run --rm --mount type=volume,src=baihua-account-avatar-data,dst=/avatars,readonly --mount "type=bind,src=$backup_directory,dst=/backups" alpine tar -C /avatars -cf /backups/avatars.tar .
docker run --rm --mount type=volume,src=baihua-account-file-data,dst=/files,readonly --mount "type=bind,src=$backup_directory,dst=/backups" alpine tar -C /files -cf /backups/files.tar .
docker compose --env-file .env.production --profile production start server
trap - EXIT
```

Back up Nginx's certificate state into the same directory:

```bash
docker run --rm --mount type=volume,src=baihua-account-nginx-certificates,dst=/certificates,readonly --mount "type=bind,src=$backup_directory,dst=/backups" alpine tar -C /certificates -cf /backups/nginx-certificates.tar .
(cd "$backup_directory" && openssl dgst -sha256 database.dump avatars.tar files.tar nginx-certificates.tar > SHA256SUMS)
```

Use a fresh Compose project, an empty DB and new volumes. Set four unused volume names and unused ports in the recovery environment file, then substitute those names below. Use the server image and configuration that match the backup. Verify the archives before starting the database or restoring files.

```bash
set -e
backup_directory="$HOME/baihua-backup.SELECTED_DIRECTORY"
(cd "$backup_directory" && openssl dgst -sha256 database.dump avatars.tar files.tar nginx-certificates.tar | diff - SHA256SUMS)
docker compose --env-file .env.production up -d --wait database
docker compose --env-file .env.production exec -T database sh -c 'PGPASSWORD="$BAIHUA_DB_PASSWORD" pg_restore --exit-on-error --no-owner -U "$BAIHUA_DB_ROLE" -d "$POSTGRES_DB"' < "$backup_directory/database.dump"
docker run --rm --mount type=volume,src=baihua-account-avatar-data,dst=/avatars --mount "type=bind,src=$backup_directory,dst=/backups,readonly" alpine tar -C /avatars -xf /backups/avatars.tar
docker run --rm --mount type=volume,src=baihua-account-file-data,dst=/files --mount "type=bind,src=$backup_directory,dst=/backups,readonly" alpine tar -C /files -xf /backups/files.tar
docker compose --env-file .env.production --profile production up -d server
```

Restore the certificate archive to the empty certificate volume and start Nginx.

```bash
docker run --rm --mount type=volume,src=baihua-account-nginx-certificates,dst=/certificates --mount "type=bind,src=$backup_directory,dst=/backups,readonly" alpine tar -C /certificates -xf /backups/nginx-certificates.tar
docker compose --env-file .env.production --profile production up -d reverse-proxy
```

Before switching traffic, check service health, login, avatars and message history. Download ordinary and managed attachments. Keep user writes paused until validation succeeds. If validation fails, stop the restored stack and return traffic to the original deployment. Account for writes made on the new stack before rolling back after cutover. Run `python3 tests/check_recovery.py` to rehearse the procedure with disposable databases and a local Transit fixture.

### Deployment isolation and verification

For an independent second installation, choose a distinct Compose project name and set `BAIHUA_DATABASE_VOLUME`, `BAIHUA_AVATAR_VOLUME`, `BAIHUA_FILE_VOLUME`, `BAIHUA_CERTIFICATE_VOLUME` to new names. Select unused `BAIHUA_DATABASE_PORT`, `BAIHUA_GREETING_PORT`, and `BAIHUA_PUBLIC_PORT`, or a separate `BAIHUA_PUBLIC_BIND_ADDRESS`. Changing a volume name does not migrate its contents.

The strict post-quantum deployment defaults to project `baihua-post-quantum`. For a fresh installation, select an unused `BAIHUA_POST_QUANTUM_PROJECT` to isolate its volumes.

Pull requests validate the merge candidate. The `commit validation` workflow can also be started manually for any branch from the Actions tab or with `gh workflow run check.yml --ref <branch>`; manual runs always execute the full validation policy. Pushes may reuse successful checks and integration tests from the last 24 hours for the same commit or a parent with an identical file tree. Dependency audits run again on every push. Explicit reruns request fresh validation. The workflow runs the Python runner checks and Rust unit tests and checks every target with Rust 1.100.1, matching the production builder. Integration includes both the container suite and the local fixture suite with Vault, anonymous relay, and offline key rewrapping. `python3 tests/check_deployments.py` additionally checks all three deployment files with temporary projects and disposable volumes; it expects prebuilt `baihua-server-integration:latest`, `baihua-entry-integration:latest` (the `strict` target), and `baihua-standard-entry-integration:latest` (the `standard` target) images and OpenSSL with the required algorithms. Set `BAIHUA_TEST_SERVER_IMAGE`, `BAIHUA_TEST_ENTRY_IMAGE`, `BAIHUA_TEST_STANDARD_ENTRY_IMAGE`, or `BAIHUA_TEST_OPENSSL_BINARY` to use other test images or binaries. On Linux, `tests/openssl_container.sh` uses the entry image's OpenSSL and shares only the temporary directory and host network for deployment probes.

---

## Stage three operational boundaries

Browser sessions should use the same HTTPS origin as the account service. The
origin allowlist does not enable cross-origin resource sharing: the standard
entry does not grant credentialed cross-origin preflight requests. Serve a web
client behind the same origin, and keep its exact origin in `BAIHUA_ALLOWED_ORIGINS`.
See [the test guide](tests/README.md#stage-three-deployment-and-concurrency-checks)
for the real-browser proxy check and the isolated fault and performance checks.

Each uploaded avatar receives a new media address. Clients must use the address
returned by the latest upload or profile response. The previous media file is
retired after a successful replacement. This prevents an old deployment's failed
upload from restoring over a new deployment's avatar. An uncertain database
commit retains its new file until a fenced reference check can establish that it
is unused; operators should investigate a reconciliation warning before deleting
files manually.

Managed history reuses the decoded quote length only within one request, keyed
by room, message and the exact encrypted envelope. Visibility checks still run for
every selected message. Download permissions are still checked before each
64-kibibyte block after rate-limit waiting. Larger blocks and permission caching
have not been introduced.

The 2026-12-31 verification passed the complete local suite (242 tests) with
offline rewrap, the complete container suite (235 passed and 7 expected fixture
skips), the deployment checks and the isolated fault checks. Managed quote
pages at 100 messages still performed the 100 per-message payload reveals but
shared one quote reveal, cutting Transit calls from 200 to 101. See the
[stage three verification results](tests/README.md#stage-three-verification-results)
for the recorded failure, the reruns and both comparison tables.

---

## How to Participate in Baihua's Development
Baihua is an open-source project. We warmly welcome and highly anticipate developers from all over the world to join and participate in Baihua's development process.
You can contribute to Baihua's development in the following ways:
1.  Submit bug reports and feature suggestions: If you discover bugs or have any feature suggestions while using Baihua, please refer to the [Baihua Security Policy](SECURITY.md).
2.  Contribute code: If you have the ability and willingness to contribute code to Baihua, please refer to the [Baihua Contributor Guide](CONTRIBUTING.md).

---

## Special Thanks
We sincerely thank the following individuals for their outstanding contributions to Baihua (listed in alphabetical order by first name):
-   [Bob](https://github.com/ChepleBob30): Made many non-code contributions to Baihua's development and is Baihua's first user.

---

## Contributors
<a href="https://github.com/Binder-organize/Baihua-Server/contributors">
  <img src="https://contrib.rocks/image?repo=Binder-organize/Baihua-Server" alt="Contributors"/>
</a>

---

## FAQ
**Q1:** What development equipment does Gavin use?  
**A1:** MacBook Air M1.

**Q2:** More information about Gavin?  
**A2:** You can visit [Gavin's GitHub Profile](https://github.com/GavZheng).

**Q3:** Why choose Rust?  
**A3:** After a comprehensive evaluation of candidate languages such as Python/C++/C, Rust was confirmed as the optimal technical choice to meet the project requirements, thanks to its excellent cross-platform capabilities, memory safety features, and high execution efficiency.

---

## License
[Apache v2](LICENSE), Copyright 2026 Gavin Zheng.
