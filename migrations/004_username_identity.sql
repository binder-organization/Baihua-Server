ALTER TABLE users ADD COLUMN username_changed_at TIMESTAMPTZ;

ALTER TABLE users ADD CONSTRAINT users_username_format CHECK (
    username ~ '^[a-z0-9]+(-[a-z0-9]+)*$'
    AND length(username) BETWEEN 1 AND 39
    AND username NOT IN ('admin', 'administrator', 'system', 'support', 'root', 'baihua', 'me', 'search', 'register', 'login', 'logout', 'verify-email', 'resend-verification')
);

CREATE TABLE usernames (
    username TEXT PRIMARY KEY,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL
);

INSERT INTO usernames (username, user_id) SELECT username, id FROM users;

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
