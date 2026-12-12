ALTER TABLE rooms ADD COLUMN history_visibility TEXT NOT NULL DEFAULT 'all'
    CHECK (history_visibility IN ('all', 'since_join'));

UPDATE rooms
SET name = COALESCE(
    (SELECT left(string_agg(users.username, ', ' ORDER BY users.username), 120)
     FROM room_members JOIN users ON users.id = room_members.user_id
     WHERE room_members.room_id = rooms.id),
    'Room ' || rooms.id::text
)
WHERE name IS NULL OR btrim(name) = '';

ALTER TABLE rooms ALTER COLUMN name SET NOT NULL;
ALTER TABLE rooms ADD CONSTRAINT rooms_name_not_blank CHECK (btrim(name) <> '');

WITH administrator_candidates AS (
    SELECT DISTINCT ON (room_members.room_id) room_members.room_id, room_members.user_id
    FROM room_members JOIN rooms ON rooms.id = room_members.room_id
    WHERE NOT EXISTS (
        SELECT 1 FROM room_members AS administrator
        WHERE administrator.room_id = rooms.id AND administrator.role = 'admin'
    )
    ORDER BY room_members.room_id, (room_members.user_id = rooms.created_by) DESC NULLS LAST,
             room_members.joined_at, room_members.user_id
)
UPDATE room_members
SET role = 'admin'
FROM administrator_candidates
WHERE room_members.room_id = administrator_candidates.room_id
  AND room_members.user_id = administrator_candidates.user_id;

ALTER TABLE messages ADD COLUMN system_event JSONB;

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

ALTER TABLE rooms RENAME COLUMN is_group TO legacy_direct;
UPDATE rooms SET legacy_direct = NOT legacy_direct;

ALTER TABLE room_requests ADD COLUMN accepted_room_id UUID REFERENCES rooms(id) ON DELETE SET NULL;
