//! Signs checkpoints of the transparency log and collects witness
//! cosignatures (C2SP tlog-checkpoint, tlog-cosignature, tlog-witness).
//!
//! A checkpoint is only served once `witness_quorum` witnesses have cosigned
//! it, so devices never see a tree state no witness has. If a witness says it
//! has seen a larger tree than ours, our database was rolled back or forked:
//! we stop publishing and raise an alarm rather than "fix" it.

use std::time::{Duration, Instant};

use sealstone_core::crypto::Hash;
use sealstone_core::note::{self, AddCheckpoint, Checkpoint, NoteSig, NoteVerifier, SignedNote, VerifierKind};

use crate::events::{self, Event};
use crate::state::AppState;
use crate::tlog::{self, PgNodes};

/// Re-submit an unchanged tree this often so witness timestamps stay fresh
/// (devices use them to notice a server that froze their view).
const REFRESH: Duration = Duration::from_secs(60);

pub struct Witness {
    pub verifier: NoteVerifier,
    pub url: String,
}

pub fn parse_witnesses(specs: &[String]) -> anyhow::Result<Vec<Witness>> {
    let mut out: Vec<Witness> = Vec::new();
    for spec in specs.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let (vkey, url) = spec.split_once('=').ok_or_else(|| anyhow::anyhow!("witness {spec:?}: expected vkey=URL"))?;
        let verifier = NoteVerifier::from_vkey(vkey).map_err(|e| anyhow::anyhow!("witness vkey {vkey:?}: {e}"))?;
        if verifier.kind != VerifierKind::Cosignature {
            anyhow::bail!("witness {:?} must have a cosignature/v1 key", verifier.name);
        }
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            anyhow::bail!("witness {:?}: URL must be http(s)", verifier.name);
        }
        if out.iter().any(|w| w.verifier.name == verifier.name) {
            anyhow::bail!("witness {:?} listed twice", verifier.name);
        }
        out.push(Witness { verifier, url: url.trim_end_matches('/').to_string() });
    }
    Ok(out)
}

#[derive(Debug)]
enum Submit {
    Cosigned(Vec<NoteSig>),
    /// The witness knows a different size; retry from it.
    Conflict(u64),
    Failed(String),
}

async fn submit(http: &reqwest::Client, w: &Witness, req: &AddCheckpoint, text: &str) -> Submit {
    let resp = match http.post(format!("{}/add-checkpoint", w.url)).body(req.to_body()).send().await {
        Ok(r) => r,
        Err(e) => return Submit::Failed(e.to_string()),
    };
    let status = resp.status();
    let body = match resp.text().await {
        Ok(b) if b.len() <= 64 * 1024 => b,
        Ok(_) => return Submit::Failed("response too large".into()),
        Err(e) => return Submit::Failed(e.to_string()),
    };
    if status == reqwest::StatusCode::CONFLICT {
        return match body.trim().parse::<u64>() {
            Ok(n) => Submit::Conflict(n),
            Err(_) => Submit::Failed("409 without a size".into()),
        };
    }
    if !status.is_success() {
        return Submit::Failed(format!("HTTP {status}"));
    }
    // Keep only lines that verify against this witness's key.
    let sigs: Vec<NoteSig> = body
        .lines()
        .filter(|l| !l.is_empty())
        .filter_map(|l| NoteSig::parse_line(l).ok())
        .filter(|s| note::verify_sig(text, s, &w.verifier).is_ok())
        .collect();
    if sigs.is_empty() { Submit::Failed("no valid cosignature in response".into()) } else { Submit::Cosigned(sigs) }
}

async fn witness_size(state: &AppState, name: &str) -> anyhow::Result<u64> {
    let r: Option<(i64,)> = sqlx::query_as("SELECT size FROM tlog_witness_state WHERE witness = $1").bind(name).fetch_optional(&state.db).await?;
    Ok(r.map(|(s,)| s as u64).unwrap_or(0))
}

async fn set_witness_size(state: &AppState, name: &str, size: u64) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO tlog_witness_state (witness, size) VALUES ($1,$2)
         ON CONFLICT (witness) DO UPDATE SET size = EXCLUDED.size, updated_at = now()",
    )
    .bind(name)
    .bind(size as i64)
    .execute(&state.db)
    .await?;
    Ok(())
}

/// Gets one witness's cosignature on the checkpoint of `size`. Returns Err
/// with `halt = true` if the witness proves our log went backwards.
async fn cosign_with(state: &AppState, http: &reqwest::Client, w: &Witness, size: u64, text: &str, note_str: &str) -> Result<Vec<NoteSig>, (bool, String)> {
    let mut old = witness_size(state, &w.verifier.name).await.map_err(|e| (false, e.to_string()))?;
    for _ in 0..2 {
        if old > size {
            return Err((true, format!("witness {} has seen size {old}, our log is at {size}", w.verifier.name)));
        }
        let mut conn = state.db.acquire().await.map_err(|e| (false, e.to_string()))?;
        let proof = tlog::consistency_proof(&mut PgNodes(&mut conn), old, size).await.map_err(|e| (false, e.to_string()))?;
        drop(conn);
        let req = AddCheckpoint { old_size: old, proof, checkpoint: note_str.to_string() };
        match submit(http, w, &req, text).await {
            Submit::Cosigned(sigs) => {
                set_witness_size(state, &w.verifier.name, size).await.map_err(|e| (false, e.to_string()))?;
                return Ok(sigs);
            }
            Submit::Conflict(n) => {
                if n > size {
                    return Err((true, format!("witness {} has seen size {n}, our log is at {size}", w.verifier.name)));
                }
                set_witness_size(state, &w.verifier.name, n).await.map_err(|e| (false, e.to_string()))?;
                old = n;
            }
            Submit::Failed(e) => return Err((false, e)),
        }
    }
    Err((false, "witness kept reporting a different size".into()))
}

/// One round: sign the current tree, gather cosignatures, store. Returns
/// false if publishing must stop.
pub async fn publish_once(state: &AppState, http: &reqwest::Client, witnesses: &[Witness], force: bool) -> anyhow::Result<bool> {
    let (size, root): (i64, Vec<u8>) = sqlx::query_as("SELECT size, root FROM tlog_head WHERE id = 1").fetch_one(&state.db).await?;
    let size = size as u64;
    let root: Hash = root.as_slice().try_into()?;
    let latest: Option<(i64, Vec<u8>)> = sqlx::query_as("SELECT size, root FROM tlog_checkpoints ORDER BY size DESC LIMIT 1").fetch_optional(&state.db).await?;
    if let Some((ls, lr)) = &latest {
        let ls = *ls as u64;
        if ls > size || (ls == size && lr.as_slice() != root) {
            tracing::error!(signed = ls, current = size, "ALARM: the transparency log is behind or differs from a checkpoint we already signed; refusing to publish");
            return Ok(false);
        }
        if ls == size && !force {
            return Ok(true);
        }
    }
    if size == 0 {
        return Ok(true);
    }
    let cp = Checkpoint { origin: state.cfg.log_origin.clone(), size, root };
    let signed = note::sign_checkpoint(&cp, &state.keys.log_verifier.name, &state.keys.log_key)?;
    let note_str = signed.to_string();
    let mut sigs = signed.sigs.clone();
    let mut cosigners = 0i32;
    for w in witnesses {
        match cosign_with(state, http, w, size, &signed.text, &note_str).await {
            Ok(mut s) => {
                cosigners += 1;
                sigs.append(&mut s);
            }
            Err((true, msg)) => {
                tracing::error!(%msg, "ALARM: a witness proves this log was rolled back or forked; refusing to publish");
                return Ok(false);
            }
            Err((false, msg)) => tracing::warn!(witness = %w.verifier.name, %msg, "witness did not cosign"),
        }
    }
    let note = SignedNote { text: signed.text, sigs }.to_string();
    let quorum = state.cfg.witness_quorum as i32;
    let mut tx = state.db.begin().await?;
    // Never replace a stored note with one that has fewer cosignatures.
    let r = sqlx::query(
        "INSERT INTO tlog_checkpoints (size, root, note, cosigners) VALUES ($1,$2,$3,$4)
         ON CONFLICT (size) DO UPDATE SET note = EXCLUDED.note, cosigners = EXCLUDED.cosigners, created_at = now()
           WHERE EXCLUDED.cosigners >= tlog_checkpoints.cosigners",
    )
    .bind(size as i64)
    .bind(&root[..])
    .bind(&note)
    .bind(cosigners)
    .execute(&mut *tx)
    .await?;
    if r.rows_affected() > 0 && cosigners >= quorum {
        events::notify(&mut tx, &Event::Checkpoint { size }).await?;
    }
    // Keep the newest few hundred notes; older ones aren't served.
    sqlx::query("DELETE FROM tlog_checkpoints WHERE size < (SELECT size FROM tlog_checkpoints WHERE cosigners >= $1 ORDER BY size DESC OFFSET 500 LIMIT 1)")
        .bind(quorum)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    if cosigners < quorum {
        tracing::warn!(size, cosigners, quorum, "checkpoint lacks witness quorum; still serving the previous one");
    }
    Ok(true)
}

pub async fn run(state: AppState) {
    let witnesses = match parse_witnesses(&state.cfg.witnesses) {
        Ok(w) => w,
        Err(e) => {
            tracing::error!(error = %e, "bad witness configuration; checkpoints disabled");
            return;
        }
    };
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("sealstone-server/", env!("CARGO_PKG_VERSION")))
        .build()
        .expect("http client");
    let interval = Duration::from_millis(state.cfg.checkpoint_interval_ms.max(200));
    let mut last_full = Instant::now() - REFRESH;
    loop {
        let force = last_full.elapsed() >= REFRESH;
        match publish_once(&state, &http, &witnesses, force).await {
            Ok(true) => {
                if force {
                    last_full = Instant::now();
                }
            }
            Ok(false) => {
                // Halted: keep serving what we have, retry rarely so an operator sees repeated alarms.
                tokio::time::sleep(Duration::from_secs(300)).await;
                continue;
            }
            Err(e) => tracing::warn!(error = %e, "checkpoint round failed"),
        }
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = state.log_grew.notified() => { tokio::time::sleep(Duration::from_millis(200)).await; }
        }
    }
}
