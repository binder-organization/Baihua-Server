-- Messages and file attachments. Messages store plaintext content and an
-- optional encrypted payload; file_attachments deduplicates bytes through
-- stored_files and maintains reference_count with a trigger.

CREATE TABLE messages (
    id UUID PRIMARY KEY,
    room_id UUID NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
    sender_id UUID REFERENCES users(id) ON DELETE SET NULL,
    room_sequence BIGINT NOT NULL CHECK (room_sequence > 0),
    managed_payload BYTEA,
    content TEXT,
    encrypted_content BYTEA,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    edited_at TIMESTAMPTZ,
    deleted_at TIMESTAMPTZ,
    deleted_by UUID REFERENCES users(id) ON DELETE SET NULL,
    deleted_by_username TEXT,
    revision BIGINT NOT NULL DEFAULT 0 CHECK (revision >= 0),
    last_change_sequence BIGINT,
    system_event JSONB,
    quote JSONB,
    sticker_kind TEXT CHECK (sticker_kind IN ('sticker', 'emoticon')),
    sticker_emoji TEXT CHECK (sticker_emoji IS NULL OR
        (sticker_kind IS NOT DISTINCT FROM 'sticker' AND octet_length(sticker_emoji) BETWEEN 1 AND 64)),
    sticker_target_id UUID REFERENCES messages(id) ON DELETE CASCADE,
    sticker_position JSONB,
    UNIQUE (room_id, room_sequence),
    CHECK (deleted_at IS NOT NULL
        OR (sticker_target_id IS NULL AND sticker_position IS NULL)
        OR (sticker_kind IS NOT DISTINCT FROM 'sticker'
            AND sticker_target_id IS NOT NULL AND (sticker_position IS NOT NULL OR managed_payload IS NOT NULL)))
);

CREATE FUNCTION assign_room_message_sequence()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    UPDATE rooms SET next_event_sequence = next_event_sequence + 1 WHERE id = NEW.room_id
    RETURNING next_event_sequence - 1 INTO NEW.room_sequence;
    RETURN NEW;
END;
$$;

CREATE TRIGGER messages_room_sequence
BEFORE INSERT ON messages
FOR EACH ROW EXECUTE FUNCTION assign_room_message_sequence();

-- Messages use keyset pagination: WHERE room_id = $1
-- ORDER BY created_at DESC, id DESC. Index matches the (room_id, created_at, id)
-- access pattern used by src/chat/message.rs.
CREATE INDEX idx_messages_room_created
    ON messages (room_id, created_at DESC, id DESC);

CREATE INDEX messages_sticker_target_index ON messages (sticker_target_id)
    WHERE sticker_target_id IS NOT NULL;

CREATE INDEX messages_room_change_sequence_index
    ON messages (room_id, (COALESCE(last_change_sequence, room_sequence)));

CREATE TABLE message_revisions (
    message_id UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    revision BIGINT NOT NULL CHECK (revision >= 0),
    content TEXT,
    managed_payload BYTEA,
    editor_id UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (message_id, revision),
    CHECK ((content IS NULL) <> (managed_payload IS NULL))
);

CREATE TABLE message_reactions (
    message_id UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    emoji TEXT NOT NULL CHECK (octet_length(emoji) BETWEEN 1 AND 64),
    PRIMARY KEY (message_id, emoji, user_id)
);

CREATE INDEX message_reactions_user_index ON message_reactions (user_id);

CREATE TABLE file_storage_identity (
    singleton BOOLEAN PRIMARY KEY CHECK (singleton),
    identifier UUID NOT NULL DEFAULT gen_random_uuid()
);

INSERT INTO file_storage_identity (singleton) VALUES (true);

CREATE TABLE stored_files (
    content_hash CHAR(64) PRIMARY KEY,
    byte_size BIGINT NOT NULL CHECK (byte_size > 0),
    reference_count BIGINT NOT NULL DEFAULT 0 CHECK (reference_count >= 0)
);

CREATE TABLE file_attachments (
    message_id UUID PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    content_hash CHAR(64) NOT NULL REFERENCES stored_files(content_hash),
    original_name TEXT NOT NULL,
    media_type TEXT NOT NULL,
    byte_size BIGINT NOT NULL CHECK (byte_size > 0),
    encrypted BOOLEAN NOT NULL,
    encrypted_metadata TEXT
);

CREATE INDEX file_attachments_content_hash_index ON file_attachments (content_hash);

CREATE TABLE sticker_packs (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
    UNIQUE (user_id, name),
    UNIQUE (user_id, id)
);

CREATE TABLE saved_stickers (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    content_hash CHAR(64) REFERENCES stored_files(content_hash),
    emoji TEXT CHECK (octet_length(emoji) BETWEEN 1 AND 64),
    width INTEGER CHECK (width BETWEEN 1 AND 512),
    height INTEGER CHECK (height BETWEEN 1 AND 512),
    pack_id UUID,
    CHECK ((content_hash IS NOT NULL AND emoji IS NULL AND width IS NOT NULL AND height IS NOT NULL)
        OR (emoji IS NOT NULL AND content_hash IS NULL AND width IS NULL AND height IS NULL)),
    UNIQUE (user_id, content_hash),
    UNIQUE (user_id, emoji),
    FOREIGN KEY (user_id, pack_id) REFERENCES sticker_packs(user_id, id) ON DELETE SET NULL (pack_id)
);

CREATE FUNCTION update_stored_file_reference_count()
RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.content_hash IS NULL THEN
            RETURN NEW;
        END IF;
        UPDATE stored_files
        SET reference_count = reference_count + 1
        WHERE content_hash = NEW.content_hash;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'Stored file does not exist for hash %', NEW.content_hash;
        END IF;
        RETURN NEW;
    END IF;

    IF OLD.content_hash IS NULL THEN
        RETURN OLD;
    END IF;
    UPDATE stored_files
    SET reference_count = reference_count - 1
    WHERE content_hash = OLD.content_hash AND reference_count > 0;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Stored file reference count is invalid for hash %', OLD.content_hash;
    END IF;
    RETURN OLD;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER file_attachments_reference_count_trigger
AFTER INSERT OR DELETE ON file_attachments
FOR EACH ROW EXECUTE FUNCTION update_stored_file_reference_count();

CREATE TRIGGER saved_stickers_reference_count_trigger
AFTER INSERT OR DELETE ON saved_stickers
FOR EACH ROW EXECUTE FUNCTION update_stored_file_reference_count();

CREATE TABLE end_to_end_events (
    id UUID PRIMARY KEY,
    room_id UUID NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
    sequence BIGINT NOT NULL CHECK (sequence > 0),
    sender_account_id UUID NOT NULL,
    sender_device_id UUID NOT NULL,
    transaction_id UUID NOT NULL,
    protocol TEXT NOT NULL,
    payload_digest BYTEA NOT NULL CHECK (octet_length(payload_digest) = 32),
    directory_version BIGINT NOT NULL CHECK (directory_version > 0),
    payload_bytes BIGINT NOT NULL CHECK (payload_bytes > 0),
    event_kind TEXT NOT NULL CHECK (event_kind IN ('message', 'attachment')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (room_id, sequence),
    UNIQUE (room_id, sender_device_id, transaction_id)
);

CREATE INDEX end_to_end_events_account_time ON end_to_end_events (sender_account_id, created_at);

CREATE TABLE end_to_end_deliveries (
    device_id UUID NOT NULL REFERENCES encryption_devices(id) ON DELETE CASCADE,
    sequence BIGINT NOT NULL CHECK (sequence > 0),
    event_id UUID NOT NULL REFERENCES end_to_end_events(id) ON DELETE CASCADE,
    ciphertext BYTEA NOT NULL CHECK (octet_length(ciphertext) BETWEEN 1 AND 1048576),
    acknowledged_at TIMESTAMPTZ,
    PRIMARY KEY (device_id, sequence),
    UNIQUE (device_id, event_id)
);

CREATE INDEX end_to_end_deliveries_event ON end_to_end_deliveries (event_id);

ALTER TABLE messages ADD CHECK (
    managed_payload IS NULL OR (
        content IS NULL AND system_event IS NULL AND sticker_emoji IS NULL AND sticker_position IS NULL
        AND encrypted_content IS NULL AND (quote IS NULL OR quote - 'message_id' = '{}'::JSONB)
    )
);

ALTER TABLE message_reactions ADD COLUMN managed_emoji BYTEA;

ALTER TABLE file_attachments ADD COLUMN managed_metadata BYTEA;
ALTER TABLE file_attachments ALTER COLUMN original_name DROP NOT NULL;
ALTER TABLE file_attachments ALTER COLUMN media_type DROP NOT NULL;
ALTER TABLE file_attachments ADD CHECK (
    (managed_metadata IS NULL AND original_name IS NOT NULL AND media_type IS NOT NULL)
    OR (managed_metadata IS NOT NULL AND original_name IS NULL AND media_type IS NULL
        AND NOT encrypted AND encrypted_metadata IS NULL)
);

ALTER TABLE messages ADD CHECK (sticker_emoji IS NULL OR managed_payload IS NULL);

CREATE FUNCTION protect_managed_room_message()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF (SELECT managed_writes FROM rooms WHERE id = NEW.room_id)
       AND NEW.managed_payload IS NULL THEN
        RAISE EXCEPTION 'Managed room messages require a protected payload' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER messages_protect_managed
BEFORE INSERT ON messages FOR EACH ROW EXECUTE FUNCTION protect_managed_room_message();

ALTER TABLE saved_stickers ADD COLUMN managed_metadata BYTEA;
ALTER TABLE saved_stickers ADD COLUMN managed_index TEXT;
ALTER TABLE saved_stickers ADD COLUMN plaintext_bytes BIGINT CHECK (plaintext_bytes > 0);
ALTER TABLE saved_stickers ADD CHECK ((plaintext_bytes IS NOT NULL) = (managed_metadata IS NOT NULL AND content_hash IS NOT NULL));
ALTER TABLE saved_stickers ADD CONSTRAINT saved_stickers_managed_index UNIQUE (user_id, managed_index);
ALTER TABLE saved_stickers ADD CHECK ((managed_metadata IS NULL) = (managed_index IS NULL));
ALTER TABLE saved_stickers DROP CONSTRAINT saved_stickers_check;
ALTER TABLE saved_stickers ADD CHECK (
    (content_hash IS NOT NULL AND emoji IS NULL AND width IS NOT NULL AND height IS NOT NULL)
    OR (content_hash IS NULL AND width IS NULL AND height IS NULL
        AND ((emoji IS NULL) <> (managed_metadata IS NULL)))
);

CREATE TABLE sticker_library_keys (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    wrapped_key JSONB NOT NULL
);

-- Account deployment ownership. Connections that opt in through the
-- baihua.deployment_owner setting may modify public tables only while their
-- token matches the row below. The row lock holds a takeover until every
-- write transaction that already passed the check has ended.
CREATE TABLE deployment_ownership (
    singleton BOOLEAN PRIMARY KEY DEFAULT true CHECK (singleton),
    owner_token UUID NOT NULL,
    acquired_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

INSERT INTO deployment_ownership (singleton, owner_token)
VALUES (true, gen_random_uuid());

CREATE FUNCTION baihua_assert_deployment_ownership()
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    expected TEXT := current_setting('baihua.deployment_owner', true);
    actual TEXT;
BEGIN
    IF expected IS NULL OR expected = '' THEN
        RETURN;
    END IF;
    SELECT owner_token::text INTO actual
        FROM deployment_ownership WHERE singleton FOR SHARE;
    IF actual IS NULL OR actual <> expected THEN
        RAISE EXCEPTION 'The account database deployment ownership changed.'
            USING ERRCODE = 'P0001';
    END IF;
END;
$$;

CREATE FUNCTION baihua_enforce_deployment_ownership()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM baihua_assert_deployment_ownership();
    RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END;
$$;

DO $$
DECLARE
    table_record RECORD;
BEGIN
    FOR table_record IN
        SELECT tablename FROM pg_tables
        WHERE schemaname = 'public'
          AND tablename NOT IN ('deployment_ownership', '_sqlx_migrations')
    LOOP
        EXECUTE format(
            'CREATE TRIGGER baihua_deployment_ownership BEFORE INSERT OR UPDATE OR DELETE ON public.%I FOR EACH ROW EXECUTE FUNCTION baihua_enforce_deployment_ownership()',
            table_record.tablename
        );
    END LOOP;
END;
$$;

-- Anonymous relay baseline begins here.
CREATE SCHEMA anonymous_relay;

CREATE TABLE anonymous_relay.baseline_version (
    singleton BOOLEAN PRIMARY KEY CHECK (singleton),
    checksum BYTEA NOT NULL CHECK (octet_length(checksum) = 32)
);

CREATE TABLE anonymous_relay.policy_version (
    singleton BOOLEAN PRIMARY KEY CHECK (singleton),
    revision BIGINT NOT NULL CHECK (revision > 0),
    digest BYTEA NOT NULL CHECK (octet_length(digest) = 32)
);

CREATE TABLE anonymous_relay.queues (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    send_address TEXT NOT NULL UNIQUE CHECK (length(send_address) = 43),
    receive_address TEXT NOT NULL UNIQUE CHECK (length(receive_address) = 43),
    manage_address TEXT NOT NULL UNIQUE CHECK (length(manage_address) = 43),
    send_digest BYTEA NOT NULL CHECK (octet_length(send_digest) = 32),
    receive_digest BYTEA NOT NULL CHECK (octet_length(receive_digest) = 32),
    manage_digest BYTEA NOT NULL CHECK (octet_length(manage_digest) = 32),
    next_sequence BIGINT NOT NULL DEFAULT 1 CHECK (next_sequence > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    CHECK (send_address <> receive_address AND send_address <> manage_address AND receive_address <> manage_address)
);

CREATE INDEX relay_queues_expiry ON anonymous_relay.queues (expires_at);

CREATE TABLE anonymous_relay.objects (
    queue_id BIGINT NOT NULL REFERENCES anonymous_relay.queues(id) ON DELETE CASCADE,
    sequence BIGINT NOT NULL CHECK (sequence > 0),
    transaction_identifier TEXT NOT NULL CHECK (length(transaction_identifier) = 43),
    protocol_version INTEGER NOT NULL CHECK (protocol_version > 0),
    suite TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('message', 'attachment')),
    ciphertext BYTEA,
    ciphertext_digest BYTEA NOT NULL CHECK (octet_length(ciphertext_digest) = 32),
    request_digest BYTEA NOT NULL CHECK (octet_length(request_digest) = 32),
    deletion_digest BYTEA NOT NULL CHECK (octet_length(deletion_digest) = 32),
    byte_size INTEGER NOT NULL CHECK (byte_size BETWEEN 28 AND 8388608),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'received', 'withdrawn', 'expired', 'queue_revoked')),
    received_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL,
    purge_at TIMESTAMPTZ,
    PRIMARY KEY (queue_id, sequence),
    UNIQUE (queue_id, transaction_identifier),
    CHECK ((status = 'pending') = (ciphertext IS NOT NULL)),
    CHECK ((status = 'pending') = (purge_at IS NULL))
);

CREATE INDEX relay_objects_queue_time ON anonymous_relay.objects (queue_id, received_at);
CREATE INDEX relay_objects_expiry ON anonymous_relay.objects (expires_at) WHERE status = 'pending';
CREATE INDEX relay_objects_purge ON anonymous_relay.objects (purge_at) WHERE purge_at IS NOT NULL;

CREATE TABLE anonymous_relay.invitations (
    address TEXT PRIMARY KEY CHECK (length(address) = 43),
    queue_id BIGINT NOT NULL REFERENCES anonymous_relay.queues(id) ON DELETE CASCADE,
    invitation_digest BYTEA NOT NULL CHECK (octet_length(invitation_digest) = 32),
    claim_digest BYTEA CHECK (octet_length(claim_digest) = 32),
    public_bundle JSONB NOT NULL,
    protocol_version INTEGER NOT NULL CHECK (protocol_version > 0),
    suite TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX relay_invitations_expiry ON anonymous_relay.invitations (expires_at);
