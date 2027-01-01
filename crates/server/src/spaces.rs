//! Spaces: hash-chained logs of signed, encrypted entries.
//!
//! The server checks only what it can see (DESIGN section 6): the entry
//! decodes canonically, its signature verifies, its author is the signed-in
//! account, and it follows the current head. Then it orders the entry, adds
//! a leaf to the transparency log, and keeps its own access list in step
//! with any membership change sent alongside.

use axum::extract::{Path, Query, State};
use sealstone_core::api::{self, AclChange, LogLeaf};
use sealstone_core::space::{self, SignedEntry, SpaceHead};
use serde::Deserialize;

use crate::acl::{self, Role, can_write, parse_role, role_str};
use crate::body::Pc;
use crate::config::limits;
use crate::error::{ApiError, ApiResult};
use crate::events::{self, Event};
use crate::limits::check;
use crate::logmap::LogWriter;
use crate::session::{Device, Session};
use crate::state::AppState;

/// Inserts an entry the caller has checked, appends its log leaf, and
/// moves the space head. Returns the leaf index. The caller holds the
/// space row lock (or created the space) and the log writer.
#[allow(clippy::too_many_arguments)]
pub async fn store_entry(
    tx: &mut sqlx::PgConnection,
    log: &mut LogWriter<'_>,
    space: &[u8; 32],
    seq: u64,
    epoch: u64,
    bytes: &[u8],
    hash: &[u8; 32],
    author: i64,
) -> ApiResult<u64> {
    let index = log.append(&mut *tx, &LogLeaf::Entry { space: *space, seq, entry_hash: *hash, epoch }).await?;
    sqlx::query("INSERT INTO entries (space_id, seq, entry, entry_hash, log_index, author) VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(&space[..])
        .bind(seq as i64)
        .bind(bytes)
        .bind(&hash[..])
        .bind(index as i64)
        .bind(author)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE spaces SET next_seq = $2 + 1, head_hash = $3, entry_bytes = entry_bytes + $4 WHERE id = $1")
        .bind(&space[..])
        .bind(seq as i64)
        .bind(&hash[..])
        .bind(bytes.len() as i64)
        .execute(&mut *tx)
        .await?;
    events::notify(&mut *tx, &Event::Entry { space: *space, next_seq: seq + 1 }).await?;
    Ok(index)
}

pub async fn list(State(state): State<AppState>, Device(s): Device) -> ApiResult<Pc<api::SpaceList>> {
    let rows: Vec<(Vec<u8>, String, i64)> = sqlx::query_as(
        "SELECT sp.id, m.role, sp.next_seq FROM space_members m JOIN spaces sp ON sp.id = m.space_id
          WHERE m.account_id = $1 ORDER BY sp.created_at, sp.id",
    )
    .bind(s.account_id)
    .fetch_all(&state.db)
    .await?;
    let spaces = rows
        .into_iter()
        .filter_map(|(id, role, next)| Some(api::SpaceSummary { id: id.try_into().ok()?, role: parse_role(&role)?, next_seq: next as u64 }))
        .collect();
    Ok(Pc(api::SpaceList { spaces }))
}

pub async fn info(State(state): State<AppState>, Device(s): Device, Path(space_hex): Path<String>) -> ApiResult<Pc<api::SpaceSummary>> {
    let space = acl::parse_id(&space_hex)?;
    let role = acl::role(&state.db, &space, s.account_id).await?;
    let (next,): (i64,) = sqlx::query_as("SELECT next_seq FROM spaces WHERE id = $1").bind(&space[..]).fetch_one(&state.db).await?;
    Ok(Pc(api::SpaceSummary { id: space, role, next_seq: next as u64 }))
}

#[derive(Deserialize)]
pub struct EntriesQuery {
    #[serde(default)]
    from: u64,
    limit: Option<u64>,
}

pub async fn entries(
    State(state): State<AppState>,
    Device(s): Device,
    Path(space_hex): Path<String>,
    Query(q): Query<EntriesQuery>,
) -> ApiResult<Pc<api::EntryBatch>> {
    let space = acl::parse_id(&space_hex)?;
    acl::role(&state.db, &space, s.account_id).await?;
    let from = i64::try_from(q.from).map_err(|_| ApiError::BadRequest("from"))?;
    let limit = q.limit.unwrap_or(limits::MAX_ENTRIES_PAGE as u64).clamp(1, limits::MAX_ENTRIES_PAGE as u64) as i64;
    // Pages are capped by bytes too, so one page can't hold 1,000 × 4 MiB
    // (REV-10). The first entry is always returned; the client asks again
    // from where the page ended.
    let rows: Vec<(Vec<u8>, i64)> = sqlx::query_as(
        "SELECT entry, log_index FROM (
            SELECT seq, entry, log_index, sum(octet_length(entry)) OVER (ORDER BY seq) - octet_length(entry) AS before
              FROM entries WHERE space_id = $1 AND seq >= $2 ORDER BY seq LIMIT $3) page
          WHERE before < $4 ORDER BY seq",
    )
    .bind(&space[..])
    .bind(from)
    .bind(limit)
    .bind(limits::MAX_ENTRIES_PAGE_BYTES)
    .fetch_all(&state.db)
    .await?;
    let (next,): (i64,) = sqlx::query_as("SELECT next_seq FROM spaces WHERE id = $1").bind(&space[..]).fetch_one(&state.db).await?;
    Ok(Pc(api::EntryBatch { entries: rows.into_iter().map(|(bytes, idx)| api::StoredEntry { bytes, log_index: idx as u64 }).collect(), next_seq: next as u64 }))
}

/// POST /spaces/{id}/entries. A seq-0 entry creates the space.
pub async fn append(
    State(state): State<AppState>,
    Device(s): Device,
    Path(space_hex): Path<String>,
    Pc(req): Pc<api::AppendEntry>,
) -> ApiResult<Pc<api::AppendResult>> {
    let space = acl::parse_id(&space_hex)?;
    check(&state.limits.writes_per_account, &s.account_id)?;
    // Decode once up front to route and to answer 409 precisely; check_append re-checks everything.
    let entry = SignedEntry::decode(&req.entry)?;
    if entry.header.space != space {
        return Err(ApiError::BadRequest("entry is for another space"));
    }
    if entry.header.seq == 0 {
        return create(&state, &s, space, &req).await;
    }

    let mut tx = state.db.begin().await?;
    let head: Option<(i64, Vec<u8>)> =
        sqlx::query_as("SELECT next_seq, head_hash FROM spaces WHERE id = $1 FOR UPDATE").bind(&space[..]).fetch_optional(&mut *tx).await?;
    let (next_seq, head_hash) = head.ok_or(ApiError::NotFound)?;
    let role = acl::role(&mut *tx, &space, s.account_id).await?;
    if !can_write(role) {
        return Err(ApiError::Forbidden);
    }
    let head = SpaceHead { space, next_seq: next_seq as u64, head: head_hash.try_into().map_err(|_| ApiError::Internal(anyhow::anyhow!("head hash")))? };
    if entry.header.seq != head.next_seq || entry.header.prev != head.head {
        return Err(ApiError::Conflict("not_head"));
    }
    let (_, hash) = space::check_append(&head, &req.entry, &s.sign_pk)?;

    let mut membership_change = None;
    if let Some(change) = &req.acl {
        if role != Role::Owner {
            return Err(ApiError::Forbidden);
        }
        membership_change = Some(apply_acl(&mut tx, &space, s.account_id, change).await?);
    }

    // Before the log lock: identity changes lock the account row first.
    charge_entry(&mut tx, &space, req.entry.len()).await?;
    let mut log = state.log.lock(&mut tx).await?;
    let index = store_entry(&mut tx, &mut log, &space, head.next_seq, entry.header.epoch, &req.entry, &hash, s.account_id).await?;
    if let Some(who) = membership_change {
        events::notify(&mut tx, &Event::Membership { space, account: who }).await?;
    }
    tx.commit().await?;
    log.committed();
    confirmed(&state, index).await?;
    Ok(Pc(api::AppendResult { seq: head.next_seq, log_index: index }))
}

async fn create(state: &AppState, s: &Session, space: [u8; 32], req: &api::AppendEntry) -> ApiResult<Pc<api::AppendResult>> {
    if req.acl.is_some() {
        return Err(ApiError::BadRequest("a new space starts with its creator as the only owner"));
    }
    let head = SpaceHead { space, next_seq: 0, head: [0; 32] };
    let (_, hash) = space::check_append(&head, &req.entry, &s.sign_pk)?;
    let mut tx = state.db.begin().await?;
    let (count,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM space_members WHERE account_id = $1 AND role = 'owner'").bind(s.account_id).fetch_one(&mut *tx).await?;
    if count >= limits::MAX_SPACES_PER_ACCOUNT {
        return Err(ApiError::Forbidden);
    }
    let inserted = sqlx::query("INSERT INTO spaces (id, billing_account, head_hash) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING")
        .bind(&space[..])
        .bind(s.account_id)
        .bind(&[0u8; 32][..])
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if inserted == 0 {
        return Err(ApiError::Conflict("not_head"));
    }
    sqlx::query("INSERT INTO space_members (space_id, account_id, role) VALUES ($1,$2,'owner')").bind(&space[..]).bind(s.account_id).execute(&mut *tx).await?;
    let epoch = SignedEntry::decode(&req.entry)?.header.epoch;
    charge_entry(&mut tx, &space, req.entry.len()).await?;
    let mut log = state.log.lock(&mut tx).await?;
    let index = store_entry(&mut tx, &mut log, &space, 0, epoch, &req.entry, &hash, s.account_id).await?;
    events::notify(&mut tx, &Event::Membership { space, account: s.account_id }).await?;
    tx.commit().await?;
    log.committed();
    confirmed(state, index).await?;
    Ok(Pc(api::AppendResult { seq: 0, log_index: index }))
}

/// Counts an entry against the quota of the account that pays for the
/// space, like a blob (REV-10). Entries are never deleted (they are in the
/// log), so the charge stays.
pub async fn charge_entry(tx: &mut sqlx::PgConnection, space: &[u8; 32], len: usize) -> ApiResult<()> {
    let n = sqlx::query(
        "UPDATE accounts SET storage_used = storage_used + $2
          WHERE id = (SELECT billing_account FROM spaces WHERE id = $1) AND storage_used + $2 <= storage_quota",
    )
    .bind(&space[..])
    .bind(len as i64)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(ApiError::QuotaExceeded);
    }
    Ok(())
}

/// How long a write waits for witnesses before answering 503. The entry
/// stays stored either way; devices use it once a checkpoint covers it.
const CONFIRM_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// Waits until a served (witnessed) checkpoint covers leaf `index`: devices
/// use only confirmed entries, so answering earlier would make the
/// writer's next sync miss its own change.
pub async fn confirmed(state: &AppState, index: u64) -> ApiResult<()> {
    state.log_grew.notify_one();
    let mut rx = state.served.subscribe();
    match tokio::time::timeout(CONFIRM_WAIT, rx.wait_for(|size| *size > index)).await {
        Ok(Ok(_)) => Ok(()),
        _ => Err(ApiError::Unavailable("the witnesses have not confirmed this change yet; sync again shortly")),
    }
}

/// Applies a membership change to the server's ACL. Returns the account affected.
async fn apply_acl(tx: &mut sqlx::PgConnection, space: &[u8; 32], actor: i64, change: &AclChange) -> ApiResult<i64> {
    let username = match change {
        AclChange::Add { username, .. } | AclChange::SetRole { username, .. } | AclChange::Remove { username } => username,
    };
    let target: Option<(i64,)> = sqlx::query_as("SELECT id FROM accounts WHERE username = $1").bind(username).fetch_optional(&mut *tx).await?;
    let (target,) = target.ok_or(ApiError::BadRequest("no such account"))?;
    let personal: (bool,) = sqlx::query_as("SELECT personal FROM spaces WHERE id = $1").bind(&space[..]).fetch_one(&mut *tx).await?;
    if personal.0 && target != actor {
        return Err(ApiError::BadRequest("a personal space can't be shared; make a shared space"));
    }
    match change {
        AclChange::Add { role, .. } => {
            let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM space_members WHERE space_id = $1").bind(&space[..]).fetch_one(&mut *tx).await?;
            if n >= limits::MAX_MEMBERS_PER_SPACE {
                return Err(ApiError::BadRequest("too many members"));
            }
            let added = sqlx::query("INSERT INTO space_members (space_id, account_id, role) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING")
                .bind(&space[..])
                .bind(target)
                .bind(role_str(*role))
                .execute(&mut *tx)
                .await?
                .rows_affected();
            if added == 0 {
                return Err(ApiError::Conflict("already_member"));
            }
        }
        AclChange::SetRole { role, .. } => {
            let n = sqlx::query("UPDATE space_members SET role = $3 WHERE space_id = $1 AND account_id = $2")
                .bind(&space[..])
                .bind(target)
                .bind(role_str(*role))
                .execute(&mut *tx)
                .await?
                .rows_affected();
            if n == 0 {
                return Err(ApiError::BadRequest("not a member"));
            }
        }
        AclChange::Remove { .. } => {
            let n = sqlx::query("DELETE FROM space_members WHERE space_id = $1 AND account_id = $2")
                .bind(&space[..])
                .bind(target)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            if n == 0 {
                return Err(ApiError::BadRequest("not a member"));
            }
        }
    }
    // The policy's own invariant, mirrored: a space always keeps an owner.
    let (owners,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM space_members WHERE space_id = $1 AND role = 'owner'").bind(&space[..]).fetch_one(&mut *tx).await?;
    if owners == 0 {
        return Err(ApiError::BadRequest("a space must keep at least one owner"));
    }
    Ok(target)
}
