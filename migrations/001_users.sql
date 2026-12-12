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
        AND username NOT IN ('admin', 'administrator', 'system', 'support', 'root', 'baihua', 'me', 'search', 'register', 'login', 'logout', 'verify-email', 'resend-verification')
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
    sent_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX email_verification_sends_recent
    ON email_verification_sends (user_id, sent_at DESC);
