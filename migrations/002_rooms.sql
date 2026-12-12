-- Rooms, membership, direct-chat requests, and group invitations.

CREATE TABLE rooms (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL,
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    legacy_direct BOOLEAN NOT NULL DEFAULT false,
    is_encrypted BOOLEAN NOT NULL DEFAULT false,
    history_visibility TEXT NOT NULL DEFAULT 'all'
        CHECK (history_visibility IN ('all', 'since_join')),
    CONSTRAINT rooms_name_not_blank CHECK (btrim(name) <> '')
);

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
