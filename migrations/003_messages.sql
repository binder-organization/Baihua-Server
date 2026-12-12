-- Messages and file attachments. Messages store plaintext content and an
-- optional encrypted payload; file_attachments deduplicates bytes through
-- stored_files and maintains reference_count with a trigger.

CREATE TABLE messages (
    id UUID PRIMARY KEY,
    room_id UUID NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
    sender_id UUID REFERENCES users(id) ON DELETE SET NULL,
    content TEXT,
    encrypted_content BYTEA,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    system_event JSONB,
    quote JSONB,
    sticker_kind TEXT CHECK (sticker_kind IN ('sticker', 'emoticon')),
    sticker_emoji TEXT CHECK (sticker_emoji IS NULL OR
        (sticker_kind IS NOT DISTINCT FROM 'sticker' AND octet_length(sticker_emoji) BETWEEN 1 AND 64)),
    sticker_target_id UUID REFERENCES messages(id) ON DELETE CASCADE,
    sticker_position JSONB,
    CHECK ((sticker_target_id IS NULL AND sticker_position IS NULL)
        OR (sticker_kind IS NOT DISTINCT FROM 'sticker'
            AND sticker_target_id IS NOT NULL AND sticker_position IS NOT NULL))
);

-- Messages use keyset pagination: WHERE room_id = $1
-- ORDER BY created_at DESC, id DESC. Index matches the (room_id, created_at, id)
-- access pattern used by src/chat/message.rs.
CREATE INDEX idx_messages_room_created
    ON messages (room_id, created_at DESC, id DESC);

CREATE INDEX messages_sticker_target_index ON messages (sticker_target_id)
    WHERE sticker_target_id IS NOT NULL;

CREATE TABLE message_reactions (
    message_id UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    emoji TEXT NOT NULL CHECK (octet_length(emoji) BETWEEN 1 AND 64),
    PRIMARY KEY (message_id, emoji, user_id)
);

CREATE INDEX message_reactions_user_index ON message_reactions (user_id);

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
