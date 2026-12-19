-- Rooms, membership, direct-chat requests, and group invitations.

CREATE TABLE rooms (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL,
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    legacy_direct BOOLEAN NOT NULL DEFAULT false,
    encryption_mode TEXT NOT NULL DEFAULT 'ordinary'
        CHECK (encryption_mode IN ('ordinary', 'server_managed', 'end_to_end')),
    archived BOOLEAN NOT NULL DEFAULT false,
    fixed_first_account UUID,
    fixed_second_account UUID,
    next_event_sequence BIGINT NOT NULL DEFAULT 1 CHECK (next_event_sequence > 0),
    history_visibility TEXT NOT NULL DEFAULT 'all'
        CHECK (history_visibility IN ('all', 'since_join')),
    CONSTRAINT rooms_name_not_blank CHECK (btrim(name) <> ''),
    CHECK (fixed_second_account IS NULL OR fixed_first_account < fixed_second_account),
    CHECK (
        (encryption_mode = 'end_to_end' AND (archived OR fixed_first_account IS NOT NULL))
        OR (encryption_mode <> 'end_to_end' AND NOT archived
            AND fixed_first_account IS NULL AND fixed_second_account IS NULL)
    )
);

CREATE UNIQUE INDEX rooms_end_to_end_accounts
    ON rooms (fixed_first_account, fixed_second_account) NULLS NOT DISTINCT
    WHERE encryption_mode = 'end_to_end' AND NOT archived;

CREATE TABLE room_members (
    room_id UUID NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    joined_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    role TEXT NOT NULL DEFAULT 'member',
    PRIMARY KEY (room_id, user_id),
    CONSTRAINT chk_room_member_role CHECK (role IN ('admin', 'member'))
);

-- Rooms of a user: list_rooms joins room_members on user_id (src/chat/room.rs).
CREATE INDEX idx_room_members_user ON room_members (user_id);

CREATE FUNCTION enforce_fixed_room_accounts()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
    room rooms%ROWTYPE;
BEGIN
    SELECT * INTO room FROM rooms WHERE id = NEW.room_id FOR UPDATE;
    IF room.encryption_mode = 'end_to_end' AND
       (room.archived OR (NEW.user_id IS DISTINCT FROM room.fixed_first_account
                          AND NEW.user_id IS DISTINCT FROM room.fixed_second_account)) THEN
        RAISE EXCEPTION 'End-to-end room membership is fixed' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER room_members_fixed_accounts
BEFORE INSERT OR UPDATE OF room_id, user_id ON room_members
FOR EACH ROW EXECUTE FUNCTION enforce_fixed_room_accounts();

-- Room lists are sorted by created_at DESC (src/chat/room.rs).
CREATE INDEX idx_rooms_created_at ON rooms (created_at DESC);

-- A pending request records consent before creating a private room.
CREATE TABLE room_requests (
    id           UUID PRIMARY KEY,
    sender_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    receiver_id  UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    message      TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending'
                 CHECK (status IN ('pending', 'accepted', 'declined', 'expired', 'cancelled')),
    is_encrypted BOOLEAN NOT NULL DEFAULT false,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    responded_at TIMESTAMPTZ,
    accepted_room_id UUID REFERENCES rooms(id) ON DELETE SET NULL
);

CREATE UNIQUE INDEX uq_room_requests_pending_pair
    ON room_requests (sender_id, receiver_id) WHERE status = 'pending';

CREATE INDEX idx_room_requests_receiver_status
    ON room_requests (receiver_id, status);

CREATE INDEX idx_room_requests_sender_status
    ON room_requests (sender_id, status, created_at);

-- Invitations add members to existing rooms and expire on their own.
CREATE TABLE room_invitations (
    id UUID PRIMARY KEY,
    room_id UUID NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
    sender_id UUID REFERENCES users(id) ON DELETE SET NULL,
    receiver_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    message TEXT,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'accepted', 'declined', 'expired', 'cancelled')),
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    CHECK (sender_id <> receiver_id)
);

CREATE UNIQUE INDEX room_invitations_pending_member
    ON room_invitations (room_id, receiver_id) WHERE status = 'pending';
CREATE INDEX room_invitations_receiver
    ON room_invitations (receiver_id, created_at DESC, id DESC);
CREATE INDEX room_invitations_sender
    ON room_invitations (sender_id, created_at DESC);

CREATE TABLE room_encryption_upgrades (
    room_id UUID PRIMARY KEY REFERENCES rooms(id) ON DELETE CASCADE,
    id UUID NOT NULL UNIQUE,
    requested_by UUID REFERENCES users(id) ON DELETE SET NULL,
    direction TEXT NOT NULL DEFAULT 'upgrade' CHECK (direction IN ('upgrade', 'downgrade')),
    status TEXT NOT NULL CHECK (status IN ('awaiting_confirmation', 'running', 'failed', 'completed')),
    confirmation_expires_at TIMESTAMPTZ,
    member_snapshot JSONB,
    remaining_confirmations UUID[] NOT NULL DEFAULT '{}',
    notice_id UUID,
    converted_objects BIGINT NOT NULL DEFAULT 0 CHECK (converted_objects >= 0),
    switched_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    retry_at TIMESTAMPTZ,
    failure_reason TEXT,
    CHECK ((status = 'completed') = (completed_at IS NOT NULL)),
    CHECK ((status = 'awaiting_confirmation') = (switched_at IS NULL))
);

ALTER TABLE rooms ADD COLUMN managed_writes BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE rooms ADD COLUMN managed_name BYTEA;
ALTER TABLE rooms ADD COLUMN managed_reaction_key JSONB;
ALTER TABLE rooms ALTER COLUMN name DROP NOT NULL;
ALTER TABLE rooms ADD CHECK ((name IS NULL) <> (managed_name IS NULL));
ALTER TABLE rooms ADD CHECK (NOT managed_writes OR (encryption_mode <> 'end_to_end' AND managed_reaction_key IS NOT NULL));
ALTER TABLE rooms ADD CHECK (encryption_mode <> 'server_managed' OR managed_reaction_key IS NOT NULL);
ALTER TABLE room_invitations ADD COLUMN managed_message BYTEA;
ALTER TABLE room_invitations ADD CHECK (message IS NULL OR managed_message IS NULL);

ALTER TABLE room_requests ADD COLUMN managed_message BYTEA;
ALTER TABLE room_requests ALTER COLUMN message DROP NOT NULL;
ALTER TABLE room_requests ADD CHECK ((message IS NULL) <> (managed_message IS NULL));
ALTER TABLE room_requests ADD COLUMN requested_mode TEXT
    CHECK (requested_mode IN ('ordinary', 'server_managed', 'end_to_end'));
