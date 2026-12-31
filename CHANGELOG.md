# Changelog

All notable changes to Baihua Server will be documented in this file.

## [0.1.6] - 2026-12-31

### Breaking Changes

- **Fresh installation only** — replace the five development migrations with three baseline files (`001_users.sql`, `002_rooms.sql` and `003_messages.sql`). Databases, application directories and volumes created by v0.1.5 cannot be upgraded in place; start from an empty database, a new `BAIHUA_DIR` and new volumes, and recreate the environment files from the new templates.
- **Authentication replaced** — JSON Web Tokens and `JWT_SECRET` are removed. Login now issues an opaque access token and a rotating refresh token backed by persistent device sessions, with explicit session expiry, device management and per-session revocation. Existing clients must adopt the access and refresh token flow; browser clients must use the cookie flow described below.
- **Email verification and password policy** — accounts must verify their email address before login, invitation, profile visibility, search or room access, and the server refuses to start without email verification configuration. New passwords require at least 15 characters; `PATCH /api/v1/user/me/password` now starts an email-confirmed change and returns 202 instead of changing the password immediately.
- **User and member identifiers changed** — user objects returned by registration, login, profile and search no longer include `id`; member objects replace `user_id` with `username`. `is_active` is renamed to `is_enabled` and `email_verified_at` is added. Profile lookup and search use usernames only, and the `user_id` search parameter is removed. Room `created_by` and `members` contain usernames, and member removal uses `/api/v1/chat/rooms/{room_id}/members/{username}` instead of a user identifier.
- **Account deletion changed** — `DELETE /api/v1/user/me` now accepts a `room_successors` map from room identifiers to successor usernames and leaves every room inside the password-verified transaction. A populated room whose last administrator is being deleted requires a successor; rooms where the account is the last member are deleted with their unreferenced files, membership changes are published only after commit, and the user's open WebSocket connections are closed immediately.
- **Room model replaced** — the `is_group` flag and the create-or-get private room endpoint are removed. `POST /api/v1/chat/rooms` now requires a name, always creates a room and sends invitations to the supplied usernames; accepting a room request creates a separate room. Room objects gain history visibility, encryption mode and transition and archive fields, while member lists use usernames.
- **Legacy end-to-end encryption removed** — the account-bound WebSocket handshake and encrypted message events are removed and return a conflict error. New end-to-end sessions use the separate anonymous relay deployment and the account server rejects new `end_to_end` rooms and requests. Server-managed encryption through Vault Transit is the only encryption mode managed by the account server.
- **Deployment replaced** — Caddy is removed. The standard, strict post-quantum and anonymous relay deployments use the new Nginx entry images, Compose files and environment templates. The account server listens on a protected Unix socket (`BAIHUA_PROXY_SOCKET`), authenticates the proxy with a shared secret (`BAIHUA_TRUSTED_PROXY_SECRET`) and rejects unencrypted production requests by default.
- **Database transport and roles tightened** — database transport security defaults to `verify-full` for TCP; unencrypted local TCP connections require the explicit `POSTGRES_TRANSPORT_SECURITY=disable` exception, while a configured `POSTGRES_SOCKET_DIRECTORY` connection always uses an unencrypted local socket. Standard and post-quantum deployments separate the PostgreSQL bootstrap administrator from the non-superuser application role and require `POSTGRES_BOOTSTRAP_PASSWORD`.
- **Health endpoint removed** — `GET /health` is removed from the account server; the anonymous relay keeps its own `/health` probe. `/greet` now reports server identity, version, API version, uptime and database health, accepts unencrypted requests and is the Docker health check target.
- **Configuration changed** — `jsonwebtoken_expiration_hours`, `bcrypt_cost` and `encrypted_grace_period_secs` are removed; session, mail, greeting and file-budget settings are added or expanded; the new `web.require_encrypted_transport` setting defaults to `true` and `websocket.token_revalidate_interval_secs` defaults to 60 seconds. Regenerate `config.toml` and the environment files from the new profile and templates.

### Added

- **Email verification** — add `GET /api/v1/user/verify-email` and `POST /api/v1/user/resend-verification` with single-use, expiring tokens; resending replaces the previous link and is limited per address. Registration now sends a verification link, and unverified accounts remain unable to log in, be invited, appear in profiles or search results, or access rooms.
- **Mail delivery** — add configurable SMTP delivery through the `email_verification` profile section and `BAIHUA_MAIL_*` variables: STARTTLS or implicit TLS, password or access-token authentication, a trusted root certificate, sender name and address, subject, message template with `{{username}}`, `{{verification_url}}` and `{{expires_minutes}}` placeholders, token lifetime and per-address send limit. Verification links expire after 15 minutes and each address may receive 2 messages per minute by default. The mail password is read only from `BAIHUA_MAIL_PASSWORD`.
- **Shared mailboxes and email login** — allow several accounts to verify and share one email address. `POST /api/v1/user/login` accepts either `username` or `email`; email login uses the sole verified account for that address and is refused once more than one account has verified it (a sole unverified account still resolves and returns the verification error).
- **Password security** — hash new passwords with Argon2id, upgrade weak Argon2id parameters and legacy bcrypt hashes after successful login, enforce a 15-character minimum and a 1024-byte maximum, reject digests from the built-in common-password list and the optional `BAIHUA_PASSWORD_BLOCKLIST_PATH` list, add per-account exponential cooldown, limit concurrent password computation and perform equivalent work for unknown accounts.
- **Password change confirmation** — `PATCH /api/v1/user/me/password` now verifies the old password, stores a pending hash and sends an email link, returning 202 with `expires_at`. Add `GET` and `POST /api/v1/user/confirm-password-change` to inspect and confirm the request. A confirmation is bound to the requesting session and account version, is single-use, expires with the token lifetime and revokes all sessions when applied.
- **Device sessions** — add persistent login devices and sessions, opaque access tokens, rotating refresh tokens, request identifiers with an encrypted retry response window, idle and absolute session lifetimes, device names, a configurable device limit with optional oldest-device replacement, replay detection and expiry cleanup. Token lifetimes default to 900 seconds for access tokens, 30 days for idle sessions and 90 days for absolute sessions, and the device limit defaults to 20. Token lookup uses digests; short refresh retry responses are stored encrypted with `BAIHUA_SESSION_RETRY_ENCRYPTION_KEY`, and `BAIHUA_SESSION_RETRY_PREVIOUS_ENCRYPTION_KEY` supports key rotation. Production requires a valid 32-byte hexadecimal session recovery key.
- **Session and device endpoints** — add `POST /api/v1/user/session/refresh`, `POST /api/v1/user/session/clear-cookies`, `POST /api/v1/user/me/logout-current`, `GET /api/v1/user/me/devices`, `DELETE /api/v1/user/me/devices/{device}`, `GET /api/v1/user/me/sessions` and `DELETE /api/v1/user/me/sessions/{session}`. Revoking a device requires the current account password. `POST /api/v1/user/me/logout` remains the account-wide logout and retains device records.
- **Browser sessions** — add login with `credential_transport: "browser"`, Secure, HttpOnly and SameSite=Strict refresh and WebSocket cookies with path restrictions, exact-origin checks through `websocket.allowed_origins` and the `BAIHUA_ALLOWED_ORIGINS` environment variable, and the `X-Baihua-Session-Request: browser` header on browser authentication requests. Production accepts HTTPS origins only; credentialed cross-origin requests are not enabled.
- **Username changes** — add `PATCH /api/v1/user/me/username`, requiring the current password. Normalize usernames to lowercase, restrict them to 1–39 letters, digits and single hyphens, reject reserved names, require a 30-day cooldown between changes, revoke all sessions after a change and reserve every previously used username permanently, including after account deletion.
- **Account controls in the console** — add `user status <username>`, `user disable <username>` and `user enable <username>`. Disabling an account revokes its sessions and open connections.
- **Room invitations** — add invitation inbox, sent list and accept, decline and cancel actions through `GET /api/v1/chat/rooms/invitations`, `POST /api/v1/chat/rooms/{room_id}/invitations` (also reachable through `POST /members`) and `POST /api/v1/chat/rooms/invitations/{invitation_id}/{action}`. Invitations accept an optional message, expire, allow one pending invitation per room and recipient, enforce sender daily and receiver pending limits, and apply all batch checks atomically.
- **Room administration** — add `PATCH /api/v1/chat/rooms/{room_id}` for the room name and history visibility, and `PATCH /api/v1/chat/rooms/{room_id}/members/{username}` for promotion, demotion and successor transfer. The first two members of a room become administrators; later members receive the member role until promoted. Administrators can manage each other, the last administrator of a populated room must transfer the role before leaving, and the room is deleted with unreferenced files when its last member leaves.
- **Room change events** — record room settings, administrator and encryption changes as messages with a structured `system_event` field, and broadcast the corresponding room and message events to subscribed connections.
- **History visibility** — add per-room `all` and `since_join` history visibility, configurable at creation and through room update. Apply it to message history, live events, file downloads, quote details, sticker and reaction access and room last-message previews for each recipient.
- **Room request acceptance** — accepting a room request now creates a separate room and reuses the recorded `accepted_room_id` on repeated acceptance. Expired requests are marked when listed, declined or cancelled, while acceptance rejects an already expired request; responses include the current member list and count.
- **Message editing** — add `PATCH /api/v1/chat/rooms/{room_id}/messages/{message_id}` for text messages with optional `expected_revision`, and `GET /api/v1/chat/rooms/{room_id}/messages/{message_id}/edits` with `limit` and `before_revision` paging. Only the sender may edit, while any viewer of the message may read its revisions. Keep the original text and every superseded revision in `message_revisions`, expose `edited_at`, `revision` and `change_sequence`, and reject stale edits.
- **Message deletion** — add `DELETE /api/v1/chat/rooms/{room_id}/messages/{message_id}` for senders and current room administrators. Deletion removes content, reactions, attachments and revision history while retaining an ordered tombstone with `deleted_at` and `deleted_by_username`; deleted messages no longer appear in previews, quotes, reactions, downloads or sticker targets, and the deletion is broadcast.
- **Quoted messages** — add a `quote` payload with `message_id` and an optional character `range` to `send_message`, file uploads and sticker messages, including replies to file and system messages. Validate that the target is in the room and visible to the viewer, return `available: false` and remove quote details when the target is hidden or deleted, and drop ranges that no longer fit after an edit.
- **Emoji reactions** — add `PUT` and `DELETE` on `/api/v1/chat/rooms/{room_id}/messages/{message_id}/reactions`, reaction summaries with `emoji`, `count` and `reacted_by_me`, and `GET /api/v1/chat/reaction-emoji` for the Unicode 16 canonical catalogue; reaction and sticker inputs also accept aliases. Enforce per-user and per-message limits, message visibility and `message_reactions_changed` notifications.
- **Stickers and emoticons** — add personal image and Unicode sticker libraries, sticker packs, image download, sending stickers to a room, optionally placing a sticker message at a position on a target message, and saving a sticker from an existing message. Messages retain access to image files after the sender removes an item from the library, and sticker messages are covered by quote, deletion and visibility rules.
- **Message sequencing and recovery** — add `room_sequence` and `change_sequence` fields, `after`, `message_id`, `after_sequence` and `through_sequence` message queries, `through_sequence` and `next_sequence` results, and `room_watermarks` in the WebSocket `connected` event. Edits and deletions allocate a new change sequence so clients can recover changed messages by sequence.
- **Server-managed encryption** — add `server_managed` rooms backed by Vault Transit data-key wrapping and AES-256-GCM envelopes. Encrypt room names, messages and revisions, quotes, reactions, invitation and room-request messages, attachment metadata and file contents, and sticker metadata at rest, with per-object keys bound to their room and object context. Add `compose.vault.yml` and `BAIHUA_VAULT_TRANSIT_SOCKET` for the protected Vault socket.
- **Encryption transitions** — add `GET` and `POST /api/v1/chat/rooms/{room_id}/encryption/upgrade`, `GET /api/v1/chat/rooms/{room_id}/encryption/transition`, `POST /api/v1/chat/rooms/{room_id}/encryption/downgrade`, `POST /api/v1/chat/rooms/{room_id}/encryption/downgrade/{transition_id}/confirm` and `DELETE /api/v1/chat/rooms/{room_id}/encryption/downgrade/{transition_id}`. Starting, confirming and cancelling a transition requires a current administrator; background workers persist and retry transitions and preserve message identifiers, ordering and attachments. Any current administrator may confirm a pending downgrade, which has a 15-minute confirmation window and must have an unchanged member snapshot.
- **Offline key rewrap** — add `baihua-server --rewrap-managed-keys <version>` to move every managed envelope to a new Vault Transit key version, skipping entries that are already on that version and releasing the deployment lock only after completion. The pass is safe to retry.
- **Anonymous end-to-end relay** — add a separate `--anonymous-relay` service mode with its own database, proxy socket, queue credentials and `compose.relay.yml` deployment. Add account-independent queues, signed credential-bound invitations with encrypted credential delivery, send, receive, withdraw and acknowledgement object endpoints, queue credential rotation and revocation, configurable retention and expiry cleanup. Repeating an invitation claim with the same credential returns the same bundle.
- **Relay policy** — validate a maintainer-signed protocol policy with ML-DSA-65, require approved protocol versions and suites (X25519 and ML-KEM key agreement, ML-DSA identity signatures, AES-256-GCM and HKDF-SHA-512), reject policy rollback and enforce the policy on new invitations and objects.
- **Device-scoped encryption endpoints** — add `POST /api/v1/chat/encryption/devices/{device_id}/revoke`, `GET /api/v1/chat/encryption/devices/{device_id}/sync`, `PUT /api/v1/chat/encryption/devices/{device_id}/acknowledgements` and `GET /api/v1/chat/encryption/devices/{device_id}/attachments/{event_id}`. The sync, acknowledgement and attachment endpoints require the `X-Baihua-Device-Credential` header; revocation uses the account session. Authenticated device records protect key material and deliveries.
- **Strict post-quantum deployment** — add `compose.post-quantum.yml` and the strict Nginx entry requiring TLS 1.3 with X25519MLKEM768 key exchange, ML-DSA-44 signatures and AES-256-GCM. Require the authenticated post-quantum proxy mark, support a local PostgreSQL socket and require post-quantum mail transport unless `BAIHUA_MAIL_ALLOW_TRADITIONAL_TRANSPORT=true` is set explicitly.
- **Nginx certificate management** — add automatic certificate issuance and renewal through Certbot (`BAIHUA_CERTIFICATE_MODE=automatic` and `BAIHUA_ACME_EMAIL`), externally managed certificate mode (`provided`), and a shared standard entry that serves `/greet` and certificate challenges on port 80.
- **Deployment isolation** — add variables for bind addresses, ports and the database, avatar, file and certificate volume names, plus a configurable project name for the strict post-quantum deployment, so independent installations can coexist. That deployment defaults to project `baihua-post-quantum`.
- **Deployment lock** — add a session-level PostgreSQL advisory lock on a dedicated connection with periodic probes. On loss of ownership the server returns 503, closes connections, stops cleanup and managed-room work and exits. A `deployment_ownership` row with per-row triggers fences database writes and file mutations, makes takeover wait for in-flight writers, and covers migrations, startup cleanup and offline key rewrapping.
- **Database role separation** — add `POSTGRES_BOOTSTRAP_PASSWORD` and `BAIHUA_REQUIRE_DATABASE_ROLE_SEPARATION`. The bootstrap administrator creates a non-superuser, non-creating, non-replicating, non-inheriting application role that owns the database; startup rejects privileged roles, role memberships, inherited privileges and empty or conflicting credentials.
- **Server-wide upload budgets** — add `file.maximum_concurrent_uploads`, `file.maximum_temporary_upload_bytes`, `file.maximum_stored_file_bytes` and `file.upload_maximum_duration_secs` and enforce them together with the existing per-user quota, per-user upload limit and idle timeout. Expired or failed uploads release their temporary file and upload slot.
- **Server-wide download budgets** — add `file.maximum_concurrent_downloads` and `file.maximum_total_download_mibps` and enforce shared concurrency and aggregate bandwidth limits for downloads. Revocation interrupts a streaming download and releases its slot.
- **File storage identity** — add a database identifier and a `.baihua-storage` marker. Startup refuses an unmarked non-empty file directory, a mismatched database identity or missing files, and checks every referenced file against its recorded size before orphan cleanup. A failed upload is reconciled under deployment ownership before any new file is discarded.
- **Avatar processing** — validate the declared and actual image format, enforce the configurable source pixel limit, resize accepted images to `avatar.maximum_dimension`, re-encode them, and use a new media path for every replacement. The previous avatar is retired only after the replacement commits. The defaults are 16,000,000 source pixels and 512 pixels for the resized image.
- **Response reasons and security headers** — add an optional machine-readable `reason` field to error responses and add `Content-Security-Policy`, `X-Content-Type-Options`, `Referrer-Policy` and `Cache-Control: no-store` to responses.
- **Validation pipeline** — extend the commit validation workflow to validate pull request merge candidates and run Rust checks, unit tests, container and local integration suites, deployment probes, startup checks and dependency auditing. Add required-case enforcement, stage reports and timing summaries, reuse successful push validation for identical trees within 24 hours, and allow manual validation on any branch. Add dependency review, a weekly dependency audit and Dependabot updates, and cache Docker and Python dependencies.
- **Verification tools and coverage** — add integration suites for email verification, password security, sessions, usernames, rooms, message editing, quotes, stickers and reactions, browser origins and revocation races, plus Rust unit tests for validation rules and standalone checks for database roles, deployment ownership, backup and restore, browser origins, startup security and performance comparisons.

### Changed

- **Greeting** — `/greet` accepts `greet.message` and `BAIHUA_GREET_MESSAGE` (500 characters maximum) and always returns `server_identity: "baihua"`, `server_version`, `api_version`, `uptime_seconds` and a health object. Database failures make the probe fail.
- **WebSocket protocol** — `connected` includes `room_watermarks`; add `message_edited`, `message_deleted`, `message_reactions_changed`, `room_stickers_changed`, `room_membership_changed`, `room_encryption_transition_changed`, `room_encryption_upgrade_completed` and `room_encryption_downgrade_completed` events and `reauthenticate` and `reauthenticated` messages. Every application message rechecks the session, membership changes subscribe or unsubscribe the connection, outgoing queues are bounded, writes have timeouts and authentication failures during the socket loop close with structured reasons and codes.
- **Message responses** — replace `sender_id` with `sender_username` and add `room_sequence`, `quote`, `edited_at`, `deleted_at`, `deleted_by_username`, `revision`, `change_sequence`, `system_event`, `sticker` and `reactions`. `ciphertext` remains for records saved by the previous encryption protocol.
- **Room responses** — remove `is_group`, expose usernames instead of account identifiers in `created_by` and `members`, and add `history_visibility`, `encryption_mode`, `encryption_transition_status`, `encryption_transition_target`, `encryption_write_mode` and `archived` fields.
- **In-flight uploads** — an upload admitted with a valid access token may complete after that token expires, but the session, account, device and room membership are all rechecked before the commit. Downloads still recheck permission before each block.
- **Quote preparation** — share decoded managed quote lengths within one message page, reducing Vault Transit reveal calls for repeated quotes without caching across viewers.
- **Database baseline** — rebuild the schema as three baseline files and add tables for usernames, email verification, device sessions, password change requests, encryption devices, room invitations, encryption transitions, message revisions and reactions, sticker libraries, file storage identity, deployment ownership, end-to-end events and the anonymous relay.
- **Dependencies and images** — remove the JSON Web Token dependency and unused SQLx database drivers, add Argon2, image, SMTP and AWS-LC dependencies, cache the Docker dependency build layer, pin the Rust 1.88.0 toolchain in continuous integration and make the Docker health check use `/greet`, the proxy socket or the relay health endpoint as appropriate.
- **Documentation** — update the English and Chinese README, contributor and test guides, deployment templates and security notes for the Nginx entries, strict post-quantum and relay deployments, fresh-install requirements, database roles, origin checks, backup and restore, Vault key recovery, and recorded verification results.

### Fixed

- **Session revocation** — revoke open WebSocket connections and reject further socket, upload and download work immediately after logout, session or device revocation, account deletion, account disable, username change or password change, without waiting for periodic revalidation. A revoked upload cannot commit.
- **Message and quote visibility** — apply the recipient's history visibility to live messages, edits, deletions, quotes, stickers and reaction notifications; hide quote details and ranges when the target is unavailable. Reject edits, reactions, quotes and sticker targets for deleted or hidden messages; deleting an already-deleted message remains idempotent.
- **Message whitespace** — preserve tabs and leading or trailing whitespace when sending and editing messages, count it toward the 5000-byte limit, and reject whitespace-only messages while retaining the existing trimming rules for room requests and invitations.
- **File storage integrity** — verify storage ownership and every referenced file's size before startup cleanup; fail closed on incomplete storage and fence old writers after takeover. Hold the deployment ownership row lock across startup orphan and temporary upload cleanup, and let in-flight cleanup finish before reporting a lost deployment lock. Reconcile uncertain avatar commits before deleting their new file.
- **Sticker upload limits** — keep the upload concurrency slot reserved until the normalized image is stored and committed, and recheck the authenticated session inside the storage transaction so a logout or device revocation during body reading or image normalization cannot commit.
- **Protocol validation** — require room membership for typing events, validate quoted ranges and message targets, and validate relay and device credentials, keys and invitations while rejecting malformed or duplicate fields.
- **Credential races** — recheck the stored password hash, token version, email verification state and session inside locking transactions for login and credential updates, and reject stale state instead of overwriting a newer credential.
- **Error disclosure** — the SQLx error conversion logs only the database error code, constraint name and table name without row values, production responses return generic internal errors, and WebSocket operation failures log only their error category.
- **Timestamp handling** — use the stored timestamp for message responses, receipts and live events, and clamp session, token and device timestamps against existing row values so a clock rollback cannot break authentication checks.

## [0.1.5] - 2026-10-06

### Added

- **File messages** — add authenticated file upload and download endpoints for chat rooms, with streamed uploads, SHA-256 verification, per-user storage quotas, concurrent upload limits, content deduplication, and automatic cleanup when message references are removed.
- **Encrypted file messages** — allow encrypted private chat sessions to relay encrypted file bytes and encrypted metadata without exposing plaintext file contents to the server.
- **Public deployment profile** — add an optional reverse proxy profile with automatic certificate management for deployments that expose the server publicly.
- **Backup and restore guidance** — document coordinated backups and restores for the database, avatars, file messages, and certificate state.

### Changed

- **Room listing pagination** — add `limit`, `offset`, and `has_more` fields to room listing responses and validate pagination values.
- **Message and user search pagination validation** — reject non-positive page limits with a validation error instead of silently accepting invalid values.
- **Encrypted session configuration** — make the encrypted session disconnect grace period configurable through the profile configuration and environment variables.
- **Container startup** — prepare persistent storage directories with least-privilege ownership and fail safely when mounted paths are not writable by the service user.
- **Runtime and test infrastructure** — improve server throughput, isolate integration test resources, add file message coverage, and add development console commands for debugging and restart control.

### Fixed

- **WebSocket delivery races** — prevent disconnect cleanup and multi-connection broadcast handling from losing messages during reconnection or concurrent connection changes.
- **File cleanup** — reclaim uploaded file data when validation, database insertion, room cleanup, or encrypted session termination removes the final reference.
- **Upload limits** — enforce file size, request idle timeout, quota, and concurrent upload limits while streaming request bodies.

## [0.1.4] - 2026-08-21

### Breaking Changes

- **API response field renamed** — the `error_code` field in the standard JSON response envelope is renamed to `code`. Success responses now return `"code": "SUCCESS"` instead of `"error_code": "OK"`. Error responses return `"code": "<ERROR_CODE>"` (e.g. `"NOT_FOUND_ERROR"`, `"BAD_REQUEST_ERROR"`). Clients must update any code that reads the `error_code` field.
- **Seed dev user removed** — development mode no longer auto-creates a seed admin user. The `SEED_PASSWORD` environment variable is removed from `.env.example`. Developers must now register accounts manually via `POST /api/v1/user/register`.

### Added

- **Room request flow** — new `/api/v1/chat/rooms/requests` endpoints for sending, listing (pending/sent), accepting, declining, and cancelling room requests. Private room creation now requires mutual consent: the sender must first send a request, and the receiver must accept it before a room is created. A `room_requests` table with `cancelled` status and supporting indexes is added via `003_create_room_requests_table.sql`. Configurable via `[room_request]` section: `message_max_bytes` (default 500), `expiry_hours` (default 120), `pending_max` (default 50), `send_daily_limit` (default 20).
- **User self-management** — `DELETE /api/v1/user/me` deletes the account after re-verifying the password; rooms and messages are preserved by switching `created_by` and `sender_id` to nullable (`ON DELETE SET NULL`), so remaining members see null references instead of losing the conversation.
- **Session revocation** — `POST /api/v1/user/me/logout` bumps `users.token_version` so every previously issued JWT stops passing the version check. `PATCH /api/v1/user/me/password` verifies the old password before hashing and storing the new one, then bumps `token_version` to force all devices to re-authenticate. `token_version` is embedded in JWT claims and validated in the HTTP auth middleware, the WebSocket handshake, the periodic re-validation tick, and `send_message`, returning 401 "Session expired" on mismatch.
- **User profile fields** — `bio` (<= 200 chars) and `avatar` (http/https URL) fields added to the user profile. `PATCH /api/v1/user/me` keeps the absent/null/unset three-state semantics. `GET /api/v1/user/{user}` and `GET /api/v1/user/search` return bio and avatar in every user object.
- **Avatar upload** — `POST /api/v1/user/me/avatar` accepts a multipart image upload, limited to 2 MB (configurable via `[avatar] max_bytes`) with a jpeg/png/gif/webp whitelist; the file is streamed in chunks so oversized bodies are rejected with 413 while reading, saved under `~/.baihua/avatars/{uuid}.{ext}`, and the avatar column points at `/static/avatars/{filename}`. `GET /static/avatars/{filename}` serves uploaded avatars publicly with a strict UUID+extension regex to prevent path traversal.
- **Conflict error code** — `409 CONFLICT_ERROR` added for encrypted session state conflicts and room request state transitions.
- **JsonBody extractor** — consolidates JSON rejection handling across handlers, replacing per-handler parsing logic.
- **Error middleware** — 405 Method Not Allowed, 408 Request Timeout, 413 Content Too Large, 503 Service Unavailable error responses added.
- **Configurable request timeout and body size** — `web.request_timeout_secs` (default 30) and `web.max_body_size` (default 10 MB) are now configurable via the profile config instead of hardcoded.
- **WebSocket origin allowlist** — reject browser-originated WebSocket upgrades when the `Origin` header does not appear in a configurable `websocket.allowed_origins` allowlist, preventing cross-site WebSocket hijacking. Non-browser clients that omit the `Origin` header continue unaffected. The allowlist is empty by default (all origins permitted).
- **WebSocket configuration** — `websocket.heartbeat_interval_secs` (default 30), `websocket.message_rate_limit` (default 30), `websocket.message_rate_window_secs` (default 10), and `websocket.token_revalidate_interval_secs` (default 600) are now configurable via the profile config instead of hardcoded constants.
- **Rate limit configuration** — login and register rate limits are now configurable via `[rate_limit]` section: `login_max_requests` (default 60), `login_window_secs` (default 60), `register_max_requests` (default 30), `register_window_secs` (default 60). Rate limiters are no longer static singletons; they are per-instance on `ServerState`.
- **Configurable bcrypt cost factor** — `user.bcrypt_cost` (default 10, validated range 4–31) replaces the hardcoded library default.
- **Database pool configuration** — `database.pool_idle_timeout_secs` (default 600) and `database.pool_max_lifetime_secs` (default 3600) are now configurable via the profile config.
- **X-Request-ID echo** — every HTTP response echoes the `X-Request-ID` header back so clients can correlate a response with the request that triggered it. When the client omits the header, a server-generated UUID v7 is returned.
- **Room request expiry sweep** — background task periodically expires pending room requests.
- **BIND_HOST env var** — override bind address via environment variable; default stays `127.0.0.1` for local dev safety, containers set `BIND_HOST=0.0.0.0` via docker-compose.
- **Room request E2E test suite** — 26 scenarios (`tests/test_room_requests.py`) covering the request flow, the private room gate, and concurrent accepts.

### Changed

- **Private room creation gated** — `POST /api/v1/chat/rooms` for private chat now requires an accepted room request; concurrent room creations are serialized with an advisory lock.
- **User list replaced with search** — `src/user/list.rs` removed, `src/user/search.rs` added; the user list endpoint is replaced by a search endpoint.
- **Error semantics for missing resources** — `POST /api/v1/chat/rooms` with a nonexistent target username, `POST /api/v1/chat/rooms/{room_id}/members` with a nonexistent username, and `DELETE /api/v1/chat/rooms/{room_id}/members/{user_id}` on a nonexistent room now return `404 NOT_FOUND_ERROR` instead of `400 BAD_REQUEST_ERROR`.
- **Encrypted session state errors** — state-machine errors in encrypted chat changed from `400 BadRequest` to `409 Conflict` so clients can distinguish semantic errors from transient session-state conditions.
- **Database schema** — `rooms.created_by` and `messages.sender_id` drop `NOT NULL` and use `ON DELETE SET NULL`; `users` gains `bio`, `avatar`, and `token_version BIGINT NOT NULL DEFAULT 0` columns. Databases created with previous migration checksums must be recreated.
- **Migrations consolidated** — five migration files merged into two (`001_create_users_table.sql`, `002_create_chat_tables.sql`); `003_create_room_requests_table.sql` added.
- **Shutdown logic** — shutdown coordination refactored into `main.rs` via a `tokio::sync::oneshot` channel; graceful shutdown signals every live WebSocket connection to close so the server does not stall waiting for clients to disconnect. A `shutting_down` atomic flag on `ServerState` triggers 503 responses during shutdown.
- **Configuration** — hardcoded tunables moved into profile config; config structs renamed (`AppConfigure` → `ServerConfiguration`, `ServerConfigure` → `WebConfiguration`, etc.); Dockerfile no longer hardcodes a static `config.toml` (the server auto-generates config via `load_or_create_profile()` on first startup); default bind address changed to `0.0.0.0` for container compatibility.
- **Rate limiter refactor** — rate limiters are no longer `LazyLock` static singletons; they are `SlidingWindowRateLimiter` instances on `ServerState`, constructed with configurable `max_requests` and `window_secs` parameters. IP eviction is now performed during the allow check.
- **Type and method cleanup** — types and methods renamed for consistency; `src/common/success.rs` removed (dead code); `ApiResponse` trait removed; `StandardResponse` now implements `IntoResponse` directly.
- **`sender_id` / `created_by` nullable** — `chat/message.rs`, `chat/room.rs`, and `chat/mod.rs` read `sender_id` / `created_by` / last-sender username as nullable; `list_rooms` uses `LEFT JOIN users` so rooms and message previews survive an account deletion.
- **UUID username rejection** — registration rejects usernames that parse as a UUID so the `/user/{user}` lookup stays unambiguous.
- **WebSocket validation** — message validation in `src/websocket/handler.rs` deduplicated onto `chat::validate_message_content`.
- **Middleware state** — rate limit, validation, and error middleware now use `from_fn_with_state` to access `ServerState`, replacing static state with dependency injection.
- **Test infrastructure** — `tests/run_tests.py` drains server stdout on a background thread so a full pipe cannot block the server; Python test suites aligned with the new search endpoint and error codes.
- **145 tests pass** — new tests: `TestRegisterUuidUsernameRejected`, `TestPublicProfile`, `TestUpdateProfile`, `TestChangePassword`, `TestLogout`, `TestDeleteAccount`, `TestProfileBioAvatar`, `TestAvatarUpload`, `TestDeletedAccountPreservesChat`.

### Fixed

- **Rate limiter eviction** — quiet IPs are now evicted from the sliding window rate limiter to prevent stale entries from accumulating. A periodic sweep retains only entries within the current window.
- **Missing resource errors** — requests referencing nonexistent users or rooms now correctly return `404 NOT_FOUND_ERROR` instead of `400 BAD_REQUEST_ERROR`.
- **Encrypted session state conflicts** — state-machine errors in encrypted chat now return `409 CONFLICT_ERROR` instead of `400 BadRequest`.
- **Dockerfile startup failure** — removed hardcoded `config.toml` with wrong section names (`[server]` instead of `[web]`) and missing required fields that caused startup failure.
- **Graceful shutdown** — server no longer stalls waiting for WebSocket clients to disconnect on their own during shutdown; all live connections are signaled to close immediately.

## [0.1.3] - 2026-07-26

### Added

- **End-to-end encrypted private chat** — private rooms can now be promoted to encrypted sessions. A full handshake protocol (`encrypt_request` / `encrypt_accept` / `encrypt_ready`) exchanges X25519 ephemeral public keys over the WebSocket; messages are encrypted with AES-256-GCM and stored as `encrypted_content BYTEA` in the database. The server never touches plaintext — it relays public-key material and ciphertext only.
- **Encrypted session lifecycle** — session states (`pending_states`, `ready_states`, `active_sessions`) are tracked in `ConnectionManager` memory. Both users must send `encrypt_ready` before the session becomes active.
- **30-second grace period** — when either user disconnects, a 30-second timeout starts. If the user reconnects within that window, the session resumes; otherwise messages are purged and the session is terminated.
- **Grace period reconnect flow** — on reconnect, `cancel_grace_periods_for_user` cancels pending timeouts and `check_expired_session_on_connect` detects existing encrypted rooms to offer session resumption.
- **`encrypt_session_ended` / `encrypt_session_expired` server events** — clients are notified when a session ends (partner offline) or expires (both online but no active session).
- **`base64` crate** — added as a dependency for ciphertext encoding.
- **Encrypted room E2E test suite** — 16 tests (E1–E16) covering handshake, message relay, grace period recovery, timeout cleanup, reconnect flow, and coexistence with non-encrypted rooms.

### Changed

- **`CreateRoomRequest`** — added optional `is_encrypted` field to create encrypted private rooms.
- **Room creation query** — `create_private_room` now filters `is_encrypted = false` to avoid returning existing encrypted rooms as regular rooms.
- **Room list response** — last-message preview is omitted for encrypted rooms (`content` is always `null`).
- **Message history response** — encrypted rooms return `ciphertext` (base64-encoded) instead of `content` in `GET /api/v1/chat/rooms/{room_id}/messages`.
- **Broadcast dispatch** — encrypted messages are broadcast as `new_encrypted_message` and are never decrypted or inspected server-side.

## [0.1.2] - 2026-07-22

### Added

- **WebSocket message sending** — `send_message` client message type persisted and broadcast as `new_message`; `message_sent` acknowledgement sent to sender.
- **WebSocket rate limiting** — 30 application messages per 10 seconds per connection with `error` response on exceed.
- **WebSocket token re-validation** — periodic JWT and account-active check every 10 minutes; expired or deactivated sessions are disconnected.
- **Message content validation** — control character stripping (except newlines), empty rejection, 5000-byte maximum.
- **`NOT_FOUND_ERROR` error code** — `404` returned for room-not-found scenarios (replaces `400` in room detail; new in message listing).

### Changed

- **WebSocket authentication** — moved from query parameter (`?token=`) to `Authorization: Bearer <token>` header, consistent with the HTTP API.
- **Room detail endpoint** — `GET /api/v1/chat/rooms/{room_id}` now returns `404 NOT_FOUND_ERROR` instead of `400 BAD_REQUEST_ERROR` when the room does not exist.
- **Message listing endpoint** — `GET /api/v1/chat/rooms/{room_id}/messages` now validates room existence before checking membership, returning `404` for unknown rooms.
- **Broadcast channel capacity** — increased from 256 to 1024 to reduce lag under heavy load.
- **Typing indicator routing** — a user's own typing events are no longer echoed back to them.
- **Connection cleanup** — room subscriptions are explicitly cancelled on disconnect instead of relying on implicit drop.

### Fixed

- **Broadcast lag handling** — `RecvError::Lagged` is now logged and handled gracefully without breaking the forward task.

## [0.1.1] - 2026-07-14

### Added

- **Real-time messaging via WebSocket** — `GET /websocket` with JWT auth, auto-subscribe to rooms, `new_message` push on send.
- **Presence system** — `user_online` / `user_offline` events, multi-device connection counting.
- **Typing indicators** — `typing` event relayed to all room members.
- **Heartbeat** — protocol-level PING every 30s, dead connection detection.

## [0.1.0] - 2026-06-30

### Added

- **User registration and login** — create accounts with username/email/password (bcrypt hashed), authenticate via JWT (HS256, 24h expiry).
- **Private chat** — idempotent two-person room creation, send and retrieve messages with cursor-based pagination.
- **Group chat** — multi-person rooms with admin/member role model, member add/kick/leave with auto-promotion of last admin and auto-deletion of empty rooms.
- **Rate limiting (auth endpoints)** — sliding-window per-IP rate limiting on login (60/min) and register (30/min) with `X-Forwarded-For` / `X-Real-IP` detection; prevents brute-force and account creation abuse.
- **Request validation middleware** — body size limits (1 MB production, 10 MB development), Content-Type enforcement, JSON parsing validation, field-level checks for registration and login.
- **JWT authentication middleware** — Bearer token extraction, validation, expiry check, user-lookup guard for all chat and protected endpoints; tokens never logged in production.
- **Global error handling** — panic recovery, 404 catch-all, structured JSON error responses with UUID v7 `response_id`; internal error details hidden in production.
- **Request tracing middleware** — structured logging for every request.
- **Standard API response envelope** — uniform `{ response_id, error_code, message, data }` format across all endpoints.
- **Health check endpoint** — `GET /health` with PostgreSQL connectivity verification via `SELECT 1`.
- **Interactive console** — rustyline-based CLI (commands: `stop`, `help`) for server lifecycle management.
- **Dual-mode configuration** — development (human-readable logs, seed admin user, verbose errors) vs production (JSON logs, disabled console, generic error messages); config via `.env` with sensible defaults, auto-generation of `~/.baihua/config.toml`.
- **Docker deployment** — production and development Docker Compose profiles, database health check gating, Docker HEALTHCHECK.
- **CI workflows** — GitHub Actions for code quality checks (`cargo fmt`, `clippy`) and Docker-based integration tests.
- **Integration test suite** — Python pytest-based HTTP tests covering user, chat, and health endpoints.
