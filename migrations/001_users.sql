CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE TABLE users (
    id UUID PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL,
    password TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    is_enabled BOOLEAN NOT NULL DEFAULT true,
    email_verified_at TIMESTAMPTZ,
    token_version BIGINT NOT NULL DEFAULT 0,
    username_changed_at TIMESTAMPTZ,
    CONSTRAINT users_username_format CHECK (
        username ~ '^[a-z0-9]+(-[a-z0-9]+)*$'
        AND length(username) BETWEEN 1 AND 39
        AND username NOT IN ('admin', 'administrator', 'system', 'support', 'root', 'baihua', 'me', 'search', 'register', 'login', 'logout', 'verify-email', 'resend-verification', 'confirm-password-change')
    )
);

CREATE TABLE user_profiles (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    nickname TEXT,
    avatar TEXT,
    cover_image TEXT,
    bio TEXT,
    about TEXT,
    preferred_form_of_address TEXT,
    pronouns TEXT,
    gender TEXT,
    birthday_month SMALLINT,
    birthday_day SMALLINT,
    location TEXT,
    time_zone TEXT,
    occupation TEXT,
    organization TEXT,
    status_message TEXT,
    status_expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK ((birthday_month IS NULL) = (birthday_day IS NULL)),
    CHECK (birthday_month BETWEEN 1 AND 12 AND birthday_day BETWEEN 1 AND
        CASE birthday_month WHEN 2 THEN 29 WHEN 4 THEN 30 WHEN 6 THEN 30
            WHEN 9 THEN 30 WHEN 11 THEN 30 ELSE 31 END),
    CHECK (status_expires_at IS NULL OR status_message IS NOT NULL)
);

CREATE UNIQUE INDEX user_profiles_uploaded_avatar ON user_profiles (avatar)
    WHERE avatar LIKE '/static/avatars/%';

CREATE TYPE profile_visibility AS ENUM ('private', 'authenticated');

CREATE TABLE user_profile_visibility (
    user_id UUID NOT NULL REFERENCES user_profiles(user_id) ON DELETE CASCADE,
    field TEXT NOT NULL CHECK (field IN (
        'nickname', 'avatar', 'cover_image', 'bio', 'about', 'preferred_form_of_address',
        'pronouns', 'gender', 'birthday', 'location', 'time_zone', 'occupation',
        'organization', 'status_message'
    )),
    visibility profile_visibility NOT NULL,
    PRIMARY KEY (user_id, field)
);

CREATE FUNCTION create_user_profile() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO user_profiles (user_id, created_at, updated_at)
        VALUES (NEW.id, NEW.created_at, NEW.created_at);
    INSERT INTO user_profile_visibility (user_id, field, visibility) VALUES
        (NEW.id, 'nickname', 'authenticated'),
        (NEW.id, 'avatar', 'authenticated'),
        (NEW.id, 'cover_image', 'authenticated'),
        (NEW.id, 'bio', 'authenticated'),
        (NEW.id, 'about', 'authenticated'),
        (NEW.id, 'preferred_form_of_address', 'private'),
        (NEW.id, 'pronouns', 'private'),
        (NEW.id, 'gender', 'private'),
        (NEW.id, 'birthday', 'private'),
        (NEW.id, 'location', 'private'),
        (NEW.id, 'time_zone', 'private'),
        (NEW.id, 'occupation', 'private'),
        (NEW.id, 'organization', 'private'),
        (NEW.id, 'status_message', 'authenticated');
    RETURN NEW;
END;
$$;

CREATE TRIGGER create_user_profile AFTER INSERT ON users
    FOR EACH ROW EXECUTE FUNCTION create_user_profile();

CREATE VIEW user_profile_settings AS
    SELECT user_id, jsonb_object_agg(field, visibility) AS visibility
    FROM user_profile_visibility GROUP BY user_id;

CREATE TABLE user_social_links (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES user_profiles(user_id) ON DELETE CASCADE,
    platform TEXT NOT NULL,
    url TEXT NOT NULL,
    position INTEGER NOT NULL DEFAULT 0 CHECK (position >= 0),
    visibility profile_visibility NOT NULL DEFAULT 'private'
);

CREATE INDEX user_social_links_order ON user_social_links (user_id, position, id);

CREATE TABLE user_contact_methods (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES user_profiles(user_id) ON DELETE CASCADE,
    type TEXT NOT NULL CHECK (type IN ('phone', 'email', 'instant_messaging')),
    label TEXT NOT NULL,
    value TEXT NOT NULL,
    position INTEGER NOT NULL DEFAULT 0 CHECK (position >= 0),
    visibility profile_visibility NOT NULL DEFAULT 'private'
);

CREATE INDEX user_contact_methods_order ON user_contact_methods (user_id, position, id);

CREATE TABLE user_profile_languages (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES user_profiles(user_id) ON DELETE CASCADE,
    language TEXT NOT NULL,
    position INTEGER NOT NULL DEFAULT 0 CHECK (position >= 0),
    visibility profile_visibility NOT NULL DEFAULT 'private'
);

CREATE INDEX user_profile_languages_order ON user_profile_languages (user_id, position, id);

CREATE TABLE user_profile_interests (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES user_profiles(user_id) ON DELETE CASCADE,
    interest TEXT NOT NULL,
    position INTEGER NOT NULL DEFAULT 0 CHECK (position >= 0),
    visibility profile_visibility NOT NULL DEFAULT 'private'
);

CREATE INDEX user_profile_interests_order ON user_profile_interests (user_id, position, id);

CREATE VIEW user_profile_entries AS
    SELECT user_id, 'social_links' AS collection, position, id, visibility,
        to_jsonb(entry) - 'user_id' AS details FROM user_social_links AS entry
    UNION ALL
    SELECT user_id, 'contact_methods' AS collection, position, id, visibility,
        to_jsonb(entry) - 'user_id' AS details FROM user_contact_methods AS entry
    UNION ALL
    SELECT user_id, 'languages' AS collection, position, id, visibility,
        to_jsonb(entry) - 'user_id' AS details FROM user_profile_languages AS entry
    UNION ALL
    SELECT user_id, 'interests' AS collection, position, id, visibility,
        to_jsonb(entry) - 'user_id' AS details FROM user_profile_interests AS entry;

-- User list queries filter on is_enabled = true and sort by created_at DESC
-- (src/user/list.rs). A partial index matches that exact access pattern.
CREATE INDEX idx_enabled_users_created_at
    ON users (created_at DESC) WHERE is_enabled = true;

CREATE INDEX idx_enabled_users_username_trigram
    ON users USING gin (username gin_trgm_ops)
    WHERE is_enabled = true;

CREATE INDEX users_normalized_email_index ON users (lower(email));

-- Deleted identities keep their username reserved: user_id becomes NULL but
-- the primary key still blocks the name from being claimed again.
CREATE TABLE usernames (
    username TEXT PRIMARY KEY,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL
);

CREATE FUNCTION reserve_username() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO usernames (username, user_id) VALUES (NEW.username, NEW.id);
    RETURN NEW;
END;
$$;

CREATE TRIGGER reserve_inserted_username AFTER INSERT ON users
    FOR EACH ROW EXECUTE FUNCTION reserve_username();
CREATE TRIGGER reserve_changed_username AFTER UPDATE OF username ON users
    FOR EACH ROW WHEN (OLD.username IS DISTINCT FROM NEW.username)
    EXECUTE FUNCTION reserve_username();

CREATE TABLE email_verification_tokens (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    token_hash BYTEA NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE email_verification_sends (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    sent_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ,
    delivered BOOLEAN,
    CHECK ((completed_at IS NULL) = (delivered IS NULL))
);

CREATE INDEX email_verification_sends_recent
    ON email_verification_sends (user_id, sent_at DESC);

CREATE INDEX email_verification_sends_expiration ON email_verification_sends (sent_at);

CREATE TABLE login_devices (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    display_name TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    UNIQUE (id, user_id),
    CHECK (display_name IS NULL OR (
        char_length(display_name) BETWEEN 1 AND 100
        AND display_name !~ '^[[:space:]]*$'
        AND display_name !~ '[[:cntrl:]]'
    )),
    CHECK (last_seen_at >= created_at),
    CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);

CREATE INDEX login_devices_account
    ON login_devices (user_id, created_at DESC, id DESC);

CREATE TABLE user_sessions (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id UUID NOT NULL,
    token_version BIGINT NOT NULL CHECK (token_version >= 0),
    credential_transport TEXT NOT NULL CHECK (credential_transport IN ('native', 'browser')),
    created_at TIMESTAMPTZ NOT NULL,
    last_used_at TIMESTAMPTZ NOT NULL,
    idle_expires_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    revocation_reason TEXT CHECK (revocation_reason IN (
        'logout_current', 'session_revoked', 'device_revoked',
        'account_revoked', 'replaced', 'refresh_reused', 'expired'
    )),
    FOREIGN KEY (device_id, user_id)
        REFERENCES login_devices(id, user_id) ON DELETE CASCADE,
    CHECK (expires_at > created_at),
    CHECK (last_used_at >= created_at AND last_used_at < expires_at),
    CHECK (idle_expires_at > last_used_at AND idle_expires_at <= expires_at),
    CHECK ((revoked_at IS NULL) = (revocation_reason IS NULL)),
    CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);

CREATE UNIQUE INDEX user_sessions_open_device
    ON user_sessions (device_id) WHERE revoked_at IS NULL;
CREATE INDEX user_sessions_account
    ON user_sessions (user_id, created_at DESC, id DESC);
CREATE INDEX user_sessions_expiration ON user_sessions (expires_at);
CREATE INDEX user_sessions_idle_expiration
    ON user_sessions (idle_expires_at) WHERE revoked_at IS NULL;

CREATE TABLE session_access_tokens (
    id UUID PRIMARY KEY,
    session_id UUID NOT NULL REFERENCES user_sessions(id) ON DELETE CASCADE,
    token_digest BYTEA NOT NULL UNIQUE CHECK (octet_length(token_digest) = 32),
    generation BIGINT NOT NULL CHECK (generation >= 0),
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    UNIQUE (session_id, generation),
    CHECK (expires_at > created_at),
    CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);

CREATE INDEX session_access_tokens_session ON session_access_tokens (session_id);
CREATE INDEX session_access_tokens_expiration ON session_access_tokens (expires_at);

CREATE TABLE session_refresh_tokens (
    id UUID PRIMARY KEY,
    session_id UUID NOT NULL REFERENCES user_sessions(id) ON DELETE CASCADE,
    token_digest BYTEA NOT NULL UNIQUE CHECK (octet_length(token_digest) = 32),
    generation BIGINT NOT NULL CHECK (generation >= 0),
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    consumed_request_identifier UUID,
    revoked_at TIMESTAMPTZ,
    successor_id UUID UNIQUE,
    successor_generation BIGINT GENERATED ALWAYS AS (generation + 1) STORED,
    UNIQUE (session_id, generation),
    UNIQUE (session_id, id, generation),
    UNIQUE (session_id, id),
    UNIQUE (session_id, consumed_request_identifier),
    FOREIGN KEY (session_id, successor_id, successor_generation)
        REFERENCES session_refresh_tokens(session_id, id, generation)
        DEFERRABLE INITIALLY DEFERRED,
    CHECK (expires_at > created_at),
    CHECK (consumed_at IS NULL OR consumed_at >= created_at),
    CHECK (revoked_at IS NULL OR revoked_at >= created_at),
    CHECK ((consumed_at IS NULL) = (successor_id IS NULL)),
    CHECK ((consumed_at IS NULL) = (consumed_request_identifier IS NULL)),
    CHECK (successor_id IS NULL OR successor_id <> id)
);

CREATE UNIQUE INDEX session_refresh_tokens_current
    ON session_refresh_tokens (session_id)
    WHERE consumed_at IS NULL AND revoked_at IS NULL;
CREATE INDEX session_refresh_tokens_session ON session_refresh_tokens (session_id);

CREATE TABLE session_refresh_retries (
    session_id UUID NOT NULL,
    refresh_token_id UUID NOT NULL UNIQUE,
    request_identifier UUID NOT NULL,
    encryption_key_identifier TEXT NOT NULL,
    nonce BYTEA NOT NULL CHECK (octet_length(nonce) = 12),
    response_ciphertext BYTEA NOT NULL CHECK (octet_length(response_ciphertext) > 16),
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (session_id, request_identifier),
    UNIQUE (encryption_key_identifier, nonce),
    FOREIGN KEY (session_id, refresh_token_id)
        REFERENCES session_refresh_tokens(session_id, id) ON DELETE CASCADE
);

CREATE INDEX session_refresh_retries_expiration
    ON session_refresh_retries (expires_at);

CREATE TABLE password_change_requests (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    token_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    new_password_hash TEXT NOT NULL,
    session_id UUID NOT NULL REFERENCES user_sessions(id) ON DELETE CASCADE,
    token_version BIGINT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX password_change_requests_expiration ON password_change_requests (expires_at);

CREATE FUNCTION revoke_session_credentials() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE session_access_tokens SET revoked_at = GREATEST(NEW.revoked_at, created_at) WHERE session_id = NEW.id AND revoked_at IS NULL;
    UPDATE session_refresh_tokens SET revoked_at = GREATEST(NEW.revoked_at, created_at) WHERE session_id = NEW.id AND revoked_at IS NULL;
    DELETE FROM session_refresh_retries WHERE session_id = NEW.id;
    DELETE FROM password_change_requests WHERE session_id = NEW.id;
    RETURN NEW;
END;
$$;

CREATE TRIGGER revoke_session_credentials AFTER UPDATE OF revoked_at ON user_sessions
    FOR EACH ROW WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL)
    EXECUTE FUNCTION revoke_session_credentials();

CREATE FUNCTION invalidate_account_sessions() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE user_sessions SET revoked_at = GREATEST(clock_timestamp(), created_at, last_used_at), revocation_reason = 'account_revoked' WHERE user_id = NEW.id AND revoked_at IS NULL;
    DELETE FROM password_change_requests WHERE user_id = NEW.id;
    RETURN NEW;
END;
$$;

CREATE TRIGGER invalidate_account_sessions AFTER UPDATE OF token_version, is_enabled ON users
    FOR EACH ROW WHEN (OLD.token_version IS DISTINCT FROM NEW.token_version OR (OLD.is_enabled AND NOT NEW.is_enabled))
    EXECUTE FUNCTION invalidate_account_sessions();

CREATE SEQUENCE encryption_device_directory_version;

CREATE TABLE encryption_devices (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_digest BYTEA NOT NULL CHECK (octet_length(credential_digest) = 32),
    protocol TEXT NOT NULL,
    public_identity BYTEA NOT NULL CHECK (octet_length(public_identity) BETWEEN 1 AND 8192),
    registered_version BIGINT NOT NULL DEFAULT nextval('encryption_device_directory_version'),
    revoked_version BIGINT,
    revoked_at TIMESTAMPTZ,
    next_delivery_sequence BIGINT NOT NULL DEFAULT 1 CHECK (next_delivery_sequence > 0),
    CHECK ((revoked_version IS NULL) = (revoked_at IS NULL)),
    CHECK (revoked_version IS NULL OR revoked_version > registered_version)
);

CREATE INDEX encryption_devices_account ON encryption_devices (user_id, id);

CREATE TABLE encryption_prekeys (
    device_id UUID NOT NULL REFERENCES encryption_devices(id) ON DELETE CASCADE,
    id UUID NOT NULL,
    protocol TEXT NOT NULL,
    material BYTEA NOT NULL CHECK (octet_length(material) BETWEEN 1 AND 8192),
    claimant_device_id UUID,
    claim_transaction_id UUID,
    PRIMARY KEY (device_id, id),
    UNIQUE (device_id, claimant_device_id, claim_transaction_id),
    CHECK ((claimant_device_id IS NULL) = (claim_transaction_id IS NULL))
);
