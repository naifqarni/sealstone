//! Signs checkpoints of the transparency log and collects witness
//! cosignatures, using `sealstone_tlog::publish` (C2SP tlog-checkpoint,
//! tlog-cosignature, tlog-witness).
//!
//! A checkpoint is served only once it meets the same trust policy devices
//! use, so devices never see a tree state the witnesses haven't. If a
//! witness proves our log went backwards or forked, publishing stops and an
//! alarm is logged for an operator; retrying could only hide it.

use std::time::{Duration, Instant};

use sealstone_core::crypto::Hash;
use sealstone_core::note::{self, Checkpoint, NoteVerifier, TrustPolicy, VerifierKind};
use sealstone_tlog::publish::{self, HttpTransport, Publisher, WitnessConfig, WitnessState};
use sqlx::PgPool;

use crate::events::{self, Event};
use crate::state::AppState;
use crate::tlog::PgNodes;

/// Each spec is `vkey[ vkey...]=URL`: a witness's cosignature keys (its
/// Ed25519 key and, recommended, its ML-DSA-44 key; same name), then its
/// tlog-witness URL. Base64 keys may end in `=`, so the URL is found by its
/// scheme.
pub fn parse_witnesses(specs: &[String]) -> anyhow::Result<Vec<WitnessConfig>> {
    let mut out: Vec<WitnessConfig> = Vec::new();
    for spec in specs.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let at = spec.rfind("=http").ok_or_else(|| anyhow::anyhow!("witness {spec:?}: expected vkey=URL"))?;
        let (keys, url) = (&spec[..at], &spec[at + 1..]);
        let mut verifiers = Vec::new();
        for vkey in keys.split_whitespace() {
            let v = NoteVerifier::from_vkey(vkey).map_err(|e| anyhow::anyhow!("witness vkey {vkey:?}: {e}"))?;
            if !matches!(v.kind, VerifierKind::Cosignature | VerifierKind::MlDsa44Cosignature) {
                anyhow::bail!("witness {:?} must have cosignature keys", v.name);
            }
            verifiers.push(v);
        }
        let name = verifiers.first().map(|v| v.name.clone()).ok_or_else(|| anyhow::anyhow!("witness {spec:?}: no key"))?;
        if verifiers.iter().any(|v| v.name != name) || !verifiers.iter().any(|v| v.kind == VerifierKind::Cosignature) {
            anyhow::bail!("witness {name:?}: its keys must share one name and include an Ed25519 cosignature key");
        }
        if out.iter().any(|w| w.name == name) {
            anyhow::bail!("witness {name:?} listed twice");
        }
        out.push(WitnessConfig { name, verifiers, url: url.trim_end_matches('/').to_string() });
    }
    Ok(out)
}

/// The trust policy devices must be built with for this deployment.
pub fn trust_policy(state: &AppState, witnesses: &[WitnessConfig]) -> anyhow::Result<TrustPolicy> {
    TrustPolicy::new(
        &state.cfg.log_origin,
        state.keys.log_verifier.clone(),
        witnesses.iter().flat_map(|w| w.verifiers.iter().cloned()).collect(),
        state.cfg.witness_quorum,
        state.cfg.witness_max_age_secs,
    )
    .and_then(|p| p.with_auditors(clean(&state.cfg.auditors), state.cfg.audit_quorum))
    .map_err(|e| anyhow::anyhow!("trust policy: {e}"))
}

fn clean(names: &[String]) -> Vec<String> {
    names.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}

/// The policy as the web build reads it (lines: origin, log, witness..., quorum, max-age).
pub fn trust_policy_file(
    log: &NoteVerifier,
    origin: &str,
    witness_specs: &[String],
    quorum: usize,
    max_age: u64,
    auditors: &[String],
    audit_quorum: usize,
) -> anyhow::Result<String> {
    let witnesses = parse_witnesses(witness_specs)?;
    if quorum == 0 || quorum > witnesses.len() {
        anyhow::bail!("configure at least SEALSTONE_WITNESS_QUORUM (>= 1) witnesses in SEALSTONE_WITNESSES first");
    }
    if max_age <= publish::REFRESH_SECS {
        anyhow::bail!("SEALSTONE_WITNESS_MAX_AGE_SECS must be above {}", publish::REFRESH_SECS);
    }
    // Same checks devices run.
    let auditors = clean(auditors);
    TrustPolicy::new(origin, log.clone(), witnesses.iter().flat_map(|w| w.verifiers.iter().cloned()).collect(), quorum, max_age)
        .and_then(|p| p.with_auditors(auditors.clone(), audit_quorum))
        .map_err(|e| anyhow::anyhow!("trust policy: {e}"))?;
    let mut out = format!("origin {origin}\nlog {}\n", log.to_vkey());
    for v in witnesses.iter().flat_map(|w| &w.verifiers) {
        out.push_str(&format!("witness {}\n", v.to_vkey()));
    }
    for a in &auditors {
        out.push_str(&format!("auditor {a}\n"));
    }
    out.push_str(&format!("quorum {quorum}\naudit-quorum {audit_quorum}\nmax-age {max_age}\n"));
    Ok(out)
}

struct PgWitnessState<'a>(&'a PgPool);

impl WitnessState for PgWitnessState<'_> {
    async fn witness_size(&mut self, id: &str) -> Result<Option<u64>, sealstone_tlog::Error> {
        let r: Option<(i64,)> = sqlx::query_as("SELECT size FROM tlog_witness_state WHERE witness = $1")
            .bind(id)
            .fetch_optional(self.0)
            .await
            .map_err(|e| sealstone_tlog::Error::Storage(e.to_string()))?;
        Ok(r.map(|(s,)| s as u64))
    }

    async fn set_witness_size(&mut self, id: &str, size: u64) -> Result<(), sealstone_tlog::Error> {
        sqlx::query(
            "INSERT INTO tlog_witness_state (witness, size) VALUES ($1,$2)
             ON CONFLICT (witness) DO UPDATE SET size = EXCLUDED.size, updated_at = now()",
        )
        .bind(id)
        .bind(size as i64)
        .execute(self.0)
        .await
        .map_err(|e| sealstone_tlog::Error::Storage(e.to_string()))?;
        Ok(())
    }
}

/// Closes the current batch with a MapRoot leaf (if anything was added
/// since the last one) and returns the log head: every checkpoint ends on
/// a MapRoot.
async fn close_batch(state: &AppState) -> anyhow::Result<(u64, Hash)> {
    let mut tx = state.db.begin().await?;
    let mut log = state.log.lock(&mut tx).await.map_err(|e| anyhow::anyhow!("{e:?}"))?;
    if !log.closed() {
        log.close_batch(&mut tx).await.map_err(|e| anyhow::anyhow!("{e:?}"))?;
    }
    let (size, root): (i64, Vec<u8>) = sqlx::query_as("SELECT size, root FROM tlog_head WHERE id = 1").fetch_one(&mut *tx).await?;
    tx.commit().await?;
    log.committed();
    Ok((size as u64, root.as_slice().try_into()?))
}

/// Devices are now served the checkpoint of `size`: wake writers waiting
/// for confirmation and keep the map snapshot for it.
pub async fn mark_served(state: &AppState, size: u64) {
    state.served.send_if_modified(|v| {
        let grew = size > *v;
        if grew {
            *v = size;
        }
        grew
    });
    state.log.served(size).await;
}

/// Stores a servable note and tells devices.
async fn store(state: &AppState, size: u64, root: &Hash, note: &str) -> anyhow::Result<()> {
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "INSERT INTO tlog_checkpoints (size, root, note, cosigners) VALUES ($1,$2,$3,$4)
         ON CONFLICT (size) DO UPDATE SET note = EXCLUDED.note, created_at = now()",
    )
    .bind(size as i64)
    .bind(&root[..])
    .bind(note)
    .bind(state.cfg.witness_quorum as i32)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM tlog_checkpoints WHERE size NOT IN (SELECT size FROM tlog_checkpoints ORDER BY size DESC LIMIT 100)").execute(&mut *tx).await?;
    events::notify(&mut tx, &Event::Checkpoint { size }).await?;
    tx.commit().await?;
    mark_served(state, size).await;
    Ok(())
}

/// Refuses to sign a tree smaller than, or different from, one we already served.
async fn rolled_back(state: &AppState, size: u64, root: &Hash) -> anyhow::Result<bool> {
    let latest: Option<(i64, Vec<u8>)> = sqlx::query_as("SELECT size, root FROM tlog_checkpoints ORDER BY size DESC LIMIT 1").fetch_optional(&state.db).await?;
    Ok(match latest {
        Some((ls, lr)) => (ls as u64) > size || ((ls as u64) == size && lr.as_slice() != root),
        None => false,
    })
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub async fn run(state: AppState) {
    if let Err(e) = run_inner(state).await {
        tracing::error!(error = %e, "checkpoint publishing stopped");
    }
}

async fn run_inner(state: AppState) -> anyhow::Result<()> {
    let witnesses = parse_witnesses(&state.cfg.witnesses)?;
    let publisher = if state.cfg.witness_quorum == 0 {
        tracing::warn!("SEALSTONE_WITNESS_QUORUM=0: checkpoints carry only the log's own signature; devices with a real trust policy will refuse them");
        None
    } else {
        let policy = trust_policy(&state, &witnesses)?;
        if policy.single_point_of_trust() {
            tracing::warn!(
                "single point of trust: one witness working with this server could hide changes from devices. For real use, run at least 3 auditing witnesses with SEALSTONE_AUDIT_QUORUM=2 or more (docs/SERVER.md)"
            );
        }
        let transport = HttpTransport::new(Duration::from_secs(10)).map_err(|e| anyhow::anyhow!(e))?;
        Some(
            Publisher::new(&state.cfg.log_origin, state.keys.log_key.clone(), witnesses, policy, transport)
                .map_err(|e| anyhow::anyhow!("witness configuration: {e}"))?,
        )
    };
    let interval = Duration::from_millis(state.cfg.checkpoint_interval_ms.max(200));
    let refresh = Duration::from_secs(publish::REFRESH_SECS);
    let mut last: Option<(u64, Instant)> = None;
    loop {
        match close_batch(&state).await {
            Ok((size, root)) if size > 0 => {
                let due = match last {
                    None => true,
                    Some((s, at)) => s != size || at.elapsed() >= refresh,
                };
                if due {
                    if rolled_back(&state, size, &root).await? {
                        tracing::error!(
                            size,
                            "ALARM: the transparency log is behind, or differs from, a checkpoint already served. Publishing stopped; an operator must investigate."
                        );
                        return Ok(());
                    }
                    match &publisher {
                        None => {
                            let cp = Checkpoint { origin: state.cfg.log_origin.clone(), size, root };
                            let n = note::sign_checkpoint(&cp, &state.keys.log_verifier.name, &state.keys.log_key)?;
                            store(&state, size, &root, &n.to_string()).await?;
                            last = Some((size, Instant::now()));
                        }
                        Some(p) => {
                            let mut conn = state.db.acquire().await?;
                            let report = p.publish(&mut PgNodes(&mut conn), &mut PgWitnessState(&state.db), size, root, now()).await;
                            drop(conn);
                            match report {
                                Ok(r) => {
                                    let alarms: Vec<_> = r.alarms().map(|(w, m)| format!("{w}: {m}")).collect();
                                    if !alarms.is_empty() {
                                        tracing::error!(
                                            ?alarms,
                                            "ALARM: a witness has evidence this log was rolled back or forked. Publishing stopped; an operator must investigate."
                                        );
                                        return Ok(());
                                    }
                                    for (w, o) in &r.outcomes {
                                        if let publish::Outcome::Failed(m) = o {
                                            tracing::warn!(witness = %w, error = %m, "witness did not cosign");
                                        }
                                    }
                                    match r.note {
                                        Some(n) => {
                                            store(&state, size, &root, &n).await?;
                                            last = Some((size, Instant::now()));
                                        }
                                        None => tracing::warn!(size, "checkpoint lacks witness quorum; still serving the previous one"),
                                    }
                                }
                                Err(e) => tracing::warn!(error = %e, "checkpoint round failed"),
                            }
                        }
                    }
                }
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "reading the log head failed"),
        }
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            // Batch writes that arrive together into one checkpoint.
            _ = state.log_grew.notified() => tokio::time::sleep(Duration::from_millis(150)).await,
        }
    }
}
