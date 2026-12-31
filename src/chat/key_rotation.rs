use super::managed::{ObjectContext, VaultTransit, WrappedDataKey};
use super::{file, invitation, managed, message, reaction, request, sticker};
use crate::ServerState;
use crate::common::error::ErrorResponse;
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

// A maintenance pass can resume at any point because already wrapped versions are skipped.
pub(crate) async fn rewrap(state: &ServerState, version: u32) -> Result<(), ErrorResponse> {
    let vault = managed::vault(state)?;
    let rooms: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM rooms ORDER BY id")
        .fetch_all(&state.pool)
        .await?;
    for room_id in rooms {
        let mut transaction = state.pool.begin().await?;
        let room = sqlx::query(
            "SELECT managed_name, managed_reaction_key FROM rooms WHERE id=$1 FOR UPDATE",
        )
        .bind(room_id)
        .fetch_optional(&mut *transaction)
        .await?;
        let Some(room) = room else {
            continue;
        };
        if let Some(name) = room.get::<Option<Vec<u8>>, _>("managed_name")
            && let Some(rewrapped) = vault
                .rewrap_envelope(managed::room_name_context(room_id), &name, version)
                .await?
        {
            sqlx::query("UPDATE rooms SET managed_name=$2 WHERE id=$1")
                .bind(room_id)
                .bind(rewrapped)
                .execute(&mut *transaction)
                .await?;
        }
        if let Some(wrapped) =
            room.get::<Option<sqlx::types::Json<WrappedDataKey>>, _>("managed_reaction_key")
            && let Some(rewrapped) = vault
                .rewrap_key(managed::reaction_key_context(room_id), &wrapped.0, version)
                .await?
        {
            sqlx::query("UPDATE rooms SET managed_reaction_key=$2 WHERE id=$1")
                .bind(room_id)
                .bind(sqlx::types::Json(rewrapped))
                .execute(&mut *transaction)
                .await?;
        }
        transaction.commit().await?;
        rewrap_room_objects(state, vault, room_id, version).await?;
    }
    let users: Vec<Uuid> =
        sqlx::query_scalar("SELECT user_id FROM sticker_library_keys ORDER BY user_id")
            .fetch_all(&state.pool)
            .await?;
    for user_id in users {
        let mut transaction = state.pool.begin().await?;
        let user_exists =
            sqlx::query_scalar::<_, Uuid>("SELECT id FROM users WHERE id=$1 FOR NO KEY UPDATE")
                .bind(user_id)
                .fetch_optional(&mut *transaction)
                .await?
                .is_some();
        if !user_exists {
            continue;
        }
        let wrapped: sqlx::types::Json<WrappedDataKey> =
            sqlx::query_scalar("SELECT wrapped_key FROM sticker_library_keys WHERE user_id=$1")
                .bind(user_id)
                .fetch_one(&mut *transaction)
                .await?;
        if let Some(rewrapped) = vault
            .rewrap_key(
                sticker::library_context(user_id, user_id, "sticker_library_index"),
                &wrapped.0,
                version,
            )
            .await?
        {
            sqlx::query("UPDATE sticker_library_keys SET wrapped_key=$2 WHERE user_id=$1")
                .bind(user_id)
                .bind(sqlx::types::Json(rewrapped))
                .execute(&mut *transaction)
                .await?;
        }
        transaction.commit().await?;
    }
    let saved: Vec<(Uuid,Uuid)> = sqlx::query_as("SELECT user_id,id FROM saved_stickers WHERE managed_metadata IS NOT NULL ORDER BY user_id,id")
        .fetch_all(&state.pool).await?;
    for (user_id, object_id) in saved {
        let mut transaction = state.pool.begin().await?;
        let row = sqlx::query("SELECT managed_metadata, content_hash IS NOT NULL AS image FROM saved_stickers
                               WHERE user_id=$1 AND id=$2 AND managed_metadata IS NOT NULL FOR UPDATE")
            .bind(user_id).bind(object_id).fetch_optional(&mut *transaction).await?;
        let Some(row) = row else {
            continue;
        };
        let stored: Vec<u8> = row.get("managed_metadata");
        let new = if row.get::<bool, _>("image") {
            rewrap_attachment(vault, user_id, object_id, &stored, version).await?
        } else {
            vault
                .rewrap_envelope(
                    sticker::library_context(user_id, object_id, "saved_emoji"),
                    &stored,
                    version,
                )
                .await?
        };
        if let Some(new) = new {
            sqlx::query("UPDATE saved_stickers SET managed_metadata=$2 WHERE id=$1")
                .bind(object_id)
                .bind(new)
                .execute(&mut *transaction)
                .await?;
        }
        transaction.commit().await?;
    }
    // Requests before acceptance also carry independently protected content.
    let requests: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM room_requests WHERE managed_message IS NOT NULL ORDER BY id",
    )
    .fetch_all(&state.pool)
    .await?;
    for request_id in requests {
        let mut transaction = state.pool.begin().await?;
        rewrap_field(
            vault,
            &mut transaction,
            version,
            request::request_context(request_id),
            "SELECT managed_message FROM room_requests WHERE id=$1 FOR UPDATE",
            "UPDATE room_requests SET managed_message=$2 WHERE id=$1",
        )
        .await?;
        transaction.commit().await?;
    }
    tracing::info!(version, "Managed key rewrap pass completed.");
    Ok(())
}

async fn rewrap_room_objects(
    state: &ServerState,
    vault: &VaultTransit,
    room_id: Uuid,
    version: u32,
) -> Result<(), ErrorResponse> {
    let messages: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM messages WHERE room_id=$1 AND managed_payload IS NOT NULL ORDER BY id",
    )
    .bind(room_id)
    .fetch_all(&state.pool)
    .await?;
    for id in messages {
        let mut transaction = state.pool.begin().await?;
        rewrap_field(
            vault,
            &mut transaction,
            version,
            message::message_context(room_id, id),
            "SELECT managed_payload FROM messages WHERE id=$1 FOR UPDATE",
            "UPDATE messages SET managed_payload=$2 WHERE id=$1",
        )
        .await?;
        transaction.commit().await?;
    }
    let revisions: Vec<(Uuid, i64)> = sqlx::query_as(
        "SELECT message_revisions.message_id, message_revisions.revision
         FROM message_revisions
         JOIN messages ON messages.id = message_revisions.message_id
         WHERE messages.room_id = $1 AND message_revisions.managed_payload IS NOT NULL
         ORDER BY message_revisions.message_id, message_revisions.revision",
    )
    .bind(room_id)
    .fetch_all(&state.pool)
    .await?;
    for (message_id, revision) in revisions {
        let mut transaction = state.pool.begin().await?;
        let stored: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT managed_payload FROM message_revisions
             WHERE message_id = $1 AND revision = $2 AND managed_payload IS NOT NULL FOR UPDATE",
        )
        .bind(message_id)
        .bind(revision)
        .fetch_optional(&mut *transaction)
        .await?;
        if let Some(stored) = stored
            && let Some(updated) = vault
                .rewrap_envelope(
                    message::message_context(room_id, message_id),
                    &stored,
                    version,
                )
                .await?
        {
            sqlx::query(
                "UPDATE message_revisions SET managed_payload = $3
                 WHERE message_id = $1 AND revision = $2",
            )
            .bind(message_id)
            .bind(revision)
            .bind(updated)
            .execute(&mut *transaction)
            .await?;
        }
        transaction.commit().await?;
    }
    let invitations: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM room_invitations WHERE room_id=$1 AND managed_message IS NOT NULL ORDER BY id")
        .bind(room_id).fetch_all(&state.pool).await?;
    for id in invitations {
        let mut transaction = state.pool.begin().await?;
        rewrap_field(
            vault,
            &mut transaction,
            version,
            invitation::invitation_context(room_id, id),
            "SELECT managed_message FROM room_invitations WHERE id=$1 FOR UPDATE",
            "UPDATE room_invitations SET managed_message=$2 WHERE id=$1",
        )
        .await?;
        transaction.commit().await?;
    }
    let reactions: Vec<(Uuid,Uuid,String)> = sqlx::query_as(
        "SELECT reaction.message_id, reaction.user_id, reaction.emoji FROM message_reactions reaction
         JOIN messages ON messages.id=reaction.message_id WHERE messages.room_id=$1 AND managed_emoji IS NOT NULL",
    ).bind(room_id).fetch_all(&state.pool).await?;
    for (message_id, user_id, index) in reactions {
        let mut transaction = state.pool.begin().await?;
        let stored: Option<Vec<u8>> = sqlx::query_scalar("SELECT managed_emoji FROM message_reactions WHERE message_id=$1 AND user_id=$2 AND emoji=$3 AND managed_emoji IS NOT NULL FOR UPDATE")
            .bind(message_id).bind(user_id).bind(&index).fetch_optional(&mut *transaction).await?;
        if let Some(stored) = stored
            && let Some(updated) = vault
                .rewrap_envelope(
                    reaction::reaction_context(room_id, message_id, user_id, &index),
                    &stored,
                    version,
                )
                .await?
        {
            sqlx::query("UPDATE message_reactions SET managed_emoji=$4 WHERE message_id=$1 AND user_id=$2 AND emoji=$3")
                .bind(message_id).bind(user_id).bind(index).bind(updated).execute(&mut *transaction).await?;
        }
        transaction.commit().await?;
    }
    let attachments: Vec<Uuid> = sqlx::query_scalar(
        "SELECT attachment.message_id FROM file_attachments attachment JOIN messages ON messages.id=attachment.message_id
         WHERE messages.room_id=$1 AND attachment.managed_metadata IS NOT NULL",
    ).bind(room_id).fetch_all(&state.pool).await?;
    for id in attachments {
        let mut transaction = state.pool.begin().await?;
        let stored: Option<Vec<u8>> = sqlx::query_scalar("SELECT managed_metadata FROM file_attachments WHERE message_id=$1 AND managed_metadata IS NOT NULL FOR UPDATE")
            .bind(id).fetch_optional(&mut *transaction).await?;
        if let Some(stored) = stored
            && let Some(updated) = rewrap_attachment(vault, room_id, id, &stored, version).await?
        {
            sqlx::query("UPDATE file_attachments SET managed_metadata=$2 WHERE message_id=$1")
                .bind(id)
                .bind(updated)
                .execute(&mut *transaction)
                .await?;
        }
        transaction.commit().await?;
    }
    Ok(())
}

async fn rewrap_field(
    vault: &VaultTransit,
    transaction: &mut Transaction<'_, Postgres>,
    version: u32,
    context: ObjectContext,
    select: &str,
    update: &str,
) -> Result<(), ErrorResponse> {
    let stored: Option<Option<Vec<u8>>> = sqlx::query_scalar(select)
        .bind(context.object)
        .fetch_optional(&mut **transaction)
        .await?;
    if let Some(Some(stored)) = stored
        && let Some(updated) = vault.rewrap_envelope(context, &stored, version).await?
    {
        sqlx::query(update)
            .bind(context.object)
            .bind(updated)
            .execute(&mut **transaction)
            .await?;
    }
    Ok(())
}

async fn rewrap_attachment(
    vault: &VaultTransit,
    scope: Uuid,
    object: Uuid,
    stored: &[u8],
    version: u32,
) -> Result<Option<Vec<u8>>, ErrorResponse> {
    let context = file::file_metadata_context(scope, object);
    let mut metadata: file::ProtectedAttachment = vault.open(context, stored).await?;
    if let Some(updated) = vault
        .rewrap_key(
            file::file_context(scope, object),
            &metadata.wrapped_key,
            version,
        )
        .await?
    {
        metadata.wrapped_key = updated;
        let new = vault.seal(context, &metadata).await?;
        // Ensure the newly written metadata wrapper is also at least the requested version.
        let rewrapped = vault.rewrap_envelope(context, &new, version).await?;
        return Ok(Some(rewrapped.unwrap_or(new)));
    }
    vault.rewrap_envelope(context, stored, version).await
}
