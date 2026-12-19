CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE TABLE users (
    id UUID PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL,
    password TEXT NOT NULL,
    nickname TEXT,
    phone_number TEXT,
    bio TEXT,
    avatar TEXT,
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

CREATE TABLE user_sessions (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_name TEXT CHECK (device_name IS NULL OR char_length(device_name) BETWEEN 1 AND 100),
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    CHECK (expires_at > created_at)
);

CREATE INDEX user_sessions_account ON user_sessions (user_id, created_at DESC, id DESC);
CREATE INDEX user_sessions_expiration ON user_sessions (expires_at);

CREATE TABLE password_change_requests (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    token_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    new_password_hash TEXT NOT NULL,
    session_id UUID NOT NULL REFERENCES user_sessions(id) ON DELETE CASCADE,
    token_version BIGINT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX password_change_requests_expiration ON password_change_requests (expires_at);

CREATE FUNCTION invalidate_account_sessions() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM user_sessions WHERE user_id = NEW.id;
    DELETE FROM password_change_requests WHERE user_id = NEW.id;
    RETURN NEW;
END;
$$;

CREATE TRIGGER invalidate_account_sessions AFTER UPDATE OF token_version ON users
    FOR EACH ROW WHEN (OLD.token_version IS DISTINCT FROM NEW.token_version)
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
