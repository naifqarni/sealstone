//! Signing checkpoints and collecting witness cosignatures
//! (c2sp.org/tlog-witness `add-checkpoint`).
//!
//! The server calls [`Publisher::publish`] every few seconds when the tree
//! grew, and at least every [`REFRESH_SECS`] even if it didn't, so devices
//! can tell a live log from a frozen one by the witnesses' timestamps. Only
//! a checkpoint that meets the client trust policy is returned for serving;
//! until then the server keeps serving the previous one.
//!
//! Security rules this module enforces:
//! * Every cosignature line a witness returns is verified against that
//!   witness's configured key before it is kept. Lines from unknown keys
//!   are dropped; a bad line under a known key discards that response.
//! * A witness that has cosigned a *larger* tree than ours (409 with a
//!   bigger size), or that rejects our consistency proof from its own last
//!   size (422), has seen a different history from this log. That means the
//!   database was rolled back or forked. [`Outcome::Alarm`] is raised and
//!   the caller must stop publishing and page an operator; retrying cannot
//!   fix it and could only hide it.

use base64::Engine;
use futures_util::future::join_all;
use sealstone_core::crypto::{Hash, SigningKey};
use sealstone_core::note::{
    Checkpoint, NoteSig, NoteVerifier, SignedNote, TrustPolicy, VerifierKind, verify_sig,
};

use crate::{Error, NodeStore, consistency_proof};

/// Re-witness an unchanged tree at least this often (seconds).
pub const REFRESH_SECS: u64 = 60;
/// Reject cosignatures timestamped further than this in the future.
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;
/// Largest witness response body read.
pub const MAX_RESPONSE: usize = 64 * 1024;

#[derive(Clone, Debug)]
pub struct WitnessConfig {
    /// The witness's name (its cosigner name).
    pub name: String,
    /// Its cosignature keys: an Ed25519 one, and an ML-DSA-44 one if it has
    /// it. A response counts only if every one of these keys signed.
    pub verifiers: Vec<NoteVerifier>,
    /// Submission prefix; `add-checkpoint` is appended.
    pub url: String,
}

impl WitnessConfig {
    /// Stable id for per-witness state: the witness's name.
    pub fn id(&self) -> String {
        self.name.clone()
    }
}

/// An HTTP response, as far as the protocol cares.
#[derive(Clone, Debug)]
pub struct Response {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

#[allow(async_fn_in_trait)]
pub trait WitnessTransport {
    /// POST `body` to `url`. Implementations should time out, keep
    /// connections alive, and read at most [`MAX_RESPONSE`] bytes.
    async fn post(&self, url: &str, body: String) -> Result<Response, String>;
}

/// Per-witness memory: the tree size each witness last cosigned for us.
#[allow(async_fn_in_trait)]
pub trait WitnessState {
    async fn witness_size(&mut self, witness_id: &str) -> Result<Option<u64>, Error>;
    async fn set_witness_size(&mut self, witness_id: &str, size: u64) -> Result<(), Error>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The witness cosigned; its verified lines were merged.
    Cosigned { lines: usize },
    /// The witness could not be reached or answered something unusable.
    /// Not evidence of misbehaviour by the log; try again next round.
    Failed(String),
    /// Evidence that this log showed the witness a different history.
    Alarm(String),
}

#[derive(Clone, Debug)]
pub struct Report {
    /// Full note (log signature plus every verified cosignature), present
    /// only if it satisfies the trust policy. Serve this one.
    pub note: Option<String>,
    /// The note with whatever cosignatures were collected, for logs.
    pub partial: String,
    pub outcomes: Vec<(String, Outcome)>,
}

impl Report {
    pub fn alarms(&self) -> impl Iterator<Item = (&str, &str)> {
        self.outcomes.iter().filter_map(|(w, o)| match o {
            Outcome::Alarm(m) => Some((w.as_str(), m.as_str())),
            _ => None,
        })
    }
}

pub struct Publisher<T> {
    origin: String,
    log_key: SigningKey,
    witnesses: Vec<WitnessConfig>,
    policy: TrustPolicy,
    transport: T,
}

impl<T: WitnessTransport> Publisher<T> {
    /// `policy` must be the policy devices use; the publisher checks it
    /// names this log and that every policy witness is configured here, so
    /// the server can't think it is publishing while devices reject it.
    pub fn new(
        origin: &str,
        log_key: SigningKey,
        witnesses: Vec<WitnessConfig>,
        policy: TrustPolicy,
        transport: T,
    ) -> Result<Self, Error> {
        let bad = |m| Err(Error::Core(sealstone_core::Error::Invalid(m)));
        if policy.origin != origin
            || policy.log.name != origin
            || policy.log.key != log_key.public()
            || policy.log.kind != VerifierKind::Ed25519
        {
            return bad("trust policy does not match the log key and origin");
        }
        // Re-run core's checks (quorum counts distinct witnesses, no key
        // counted twice), in case the policy was built field by field.
        TrustPolicy::new(
            &policy.origin,
            policy.log.clone(),
            policy.witnesses.clone(),
            policy.quorum,
            policy.max_age_secs,
        )?;
        for w in &witnesses {
            if w.verifiers.is_empty() || w.verifiers.len() > 2 {
                return bad("a witness has one or two keys");
            }
            for (i, v) in w.verifiers.iter().enumerate() {
                if v.name != w.name || v.kind == VerifierKind::Ed25519 {
                    return bad("witness keys must be cosignature keys under the witness's name");
                }
                if w.verifiers[..i].iter().any(|o| o.kind == v.kind) {
                    return bad("a witness has two keys of the same kind");
                }
            }
            if !w.url.starts_with("https://") && !w.url.starts_with("http://") {
                return bad("witness URL must be http(s)");
            }
        }
        let mut ids: Vec<String> = witnesses.iter().map(|w| w.name.clone()).collect();
        ids.sort();
        ids.dedup();
        if ids.len() != witnesses.len() {
            return bad("two witnesses share a name");
        }
        for pw in &policy.witnesses {
            if !witnesses.iter().any(|w| w.verifiers.contains(pw)) {
                return bad("a policy witness has no URL configured");
            }
        }
        for w in &witnesses {
            for v in &w.verifiers {
                if !policy.witnesses.contains(v) {
                    return bad("a configured witness key is not in the trust policy");
                }
            }
        }
        Ok(Publisher {
            origin: origin.to_string(),
            log_key,
            witnesses,
            policy,
            transport,
        })
    }

    /// Signs the checkpoint for (`size`, `root`) and asks every witness to
    /// cosign it. `nodes` must reflect at least `size` leaves; `now` is the
    /// current POSIX time.
    pub async fn publish<N: NodeStore, S: WitnessState>(
        &self,
        nodes: &mut N,
        state: &mut S,
        size: u64,
        root: Hash,
        now: u64,
    ) -> Result<Report, Error> {
        let cp = Checkpoint {
            origin: self.origin.clone(),
            size,
            root,
        };
        let signed = sealstone_core::note::sign_checkpoint(&cp, &self.origin, &self.log_key)?;
        let note = signed.to_string();

        // Round 1: from the size each witness last cosigned (as we remember it).
        let mut olds = Vec::with_capacity(self.witnesses.len());
        let mut outcomes: Vec<Option<Outcome>> = vec![None; self.witnesses.len()];
        for (i, w) in self.witnesses.iter().enumerate() {
            let old = state.witness_size(&w.id()).await?.unwrap_or(0);
            if old > size {
                outcomes[i] = Some(Outcome::Alarm(format!(
                    "we recorded that this witness cosigned size {old}, larger than our tree ({size})"
                )));
            }
            olds.push(old);
        }
        let mut sigs: Vec<Vec<NoteSig>> = vec![Vec::new(); self.witnesses.len()];
        let mut retry = Vec::new();
        let bodies = self.bodies(nodes, &olds, &outcomes, size, &note).await?;
        let results = join_all(bodies.into_iter().map(|(i, body)| async move {
            (
                i,
                self.transport
                    .post(&add_url(&self.witnesses[i].url), body)
                    .await,
            )
        }))
        .await;
        for (i, res) in results {
            match self.judge(i, olds[i], size, &signed, res, now, true) {
                Judged::Done(o, s) => {
                    outcomes[i] = Some(o);
                    sigs[i] = s;
                }
                Judged::Retry(witness_size) => {
                    state
                        .set_witness_size(&self.witnesses[i].id(), witness_size)
                        .await?;
                    olds[i] = witness_size;
                    retry.push(i);
                }
            }
        }

        // Round 2: witnesses that told us their real size (409).
        if !retry.is_empty() {
            let mut skip = outcomes.clone();
            for (i, o) in skip.iter_mut().enumerate() {
                if !retry.contains(&i) {
                    *o = Some(Outcome::Failed(String::new()));
                }
            }
            let bodies = self.bodies(nodes, &olds, &skip, size, &note).await?;
            let results = join_all(bodies.into_iter().map(|(i, body)| async move {
                (
                    i,
                    self.transport
                        .post(&add_url(&self.witnesses[i].url), body)
                        .await,
                )
            }))
            .await;
            for (i, res) in results {
                let (o, s) = match self.judge(i, olds[i], size, &signed, res, now, false) {
                    Judged::Done(o, s) => (o, s),
                    Judged::Retry(_) => (
                        Outcome::Failed("witness changed its size twice in one round".into()),
                        Vec::new(),
                    ),
                };
                outcomes[i] = Some(o);
                sigs[i] = s;
            }
        }

        let mut merged = signed.clone();
        for (i, o) in outcomes.iter().enumerate() {
            if let Some(Outcome::Cosigned { .. }) = o {
                state
                    .set_witness_size(&self.witnesses[i].id(), size)
                    .await?;
                merged.sigs.extend(sigs[i].iter().cloned());
            }
        }
        let partial = merged.to_string();
        let note = match self.policy.verify(&partial, now) {
            Ok(_) => Some(partial.clone()),
            Err(_) => None,
        };
        let outcomes = self
            .witnesses
            .iter()
            .zip(outcomes)
            .map(|(w, o)| {
                (
                    w.name.clone(),
                    o.unwrap_or(Outcome::Failed("not attempted".into())),
                )
            })
            .collect();
        Ok(Report {
            note,
            partial,
            outcomes,
        })
    }

    async fn bodies<N: NodeStore>(
        &self,
        nodes: &mut N,
        olds: &[u64],
        skip: &[Option<Outcome>],
        size: u64,
        note: &str,
    ) -> Result<Vec<(usize, String)>, Error> {
        let mut out = Vec::new();
        for (i, old) in olds.iter().enumerate() {
            if skip[i].is_some() {
                continue;
            }
            let proof = consistency_proof(nodes, *old, size).await?;
            out.push((
                i,
                sealstone_core::note::AddCheckpoint {
                    old_size: *old,
                    proof,
                    checkpoint: note.to_string(),
                }
                .to_body(),
            ));
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn judge(
        &self,
        i: usize,
        old: u64,
        size: u64,
        signed: &SignedNote,
        res: Result<Response, String>,
        now: u64,
        may_retry: bool,
    ) -> Judged {
        let w = &self.witnesses[i];
        let r = match res {
            Ok(r) => r,
            Err(e) => {
                return Judged::Done(Outcome::Failed(format!("request failed: {e}")), Vec::new());
            }
        };
        if r.body.len() > MAX_RESPONSE {
            return Judged::Done(Outcome::Failed("response too large".into()), Vec::new());
        }
        match r.status {
            200 => match verify_cosignatures(&r.body, &signed.text, &w.verifiers, now) {
                Ok(lines) => Judged::Done(Outcome::Cosigned { lines: lines.len() }, lines),
                Err(e) => Judged::Done(Outcome::Failed(e), Vec::new()),
            },
            409 => {
                let ct_ok = r
                    .content_type
                    .as_deref()
                    .map(|c| {
                        c.split(';')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .eq_ignore_ascii_case("text/x.tlog.size")
                    })
                    .unwrap_or(false);
                let s = std::str::from_utf8(&r.body)
                    .ok()
                    .and_then(|b| b.strip_suffix('\n'))
                    .and_then(parse_decimal);
                match (ct_ok, s) {
                    (true, Some(s)) if s > size => Judged::Done(
                        Outcome::Alarm(format!(
                            "witness has cosigned size {s}, but our tree has only {size} leaves: this log was rolled back or forked"
                        )),
                        Vec::new(),
                    ),
                    (true, Some(s)) if s == old => Judged::Done(
                        Outcome::Failed("witness answered 409 with the size we sent".into()),
                        Vec::new(),
                    ),
                    (true, Some(s)) if may_retry => Judged::Retry(s),
                    (true, Some(_)) => Judged::Done(
                        Outcome::Failed("witness changed its size twice in one round".into()),
                        Vec::new(),
                    ),
                    _ => Judged::Done(Outcome::Failed("malformed 409 response".into()), Vec::new()),
                }
            }
            422 if old > 0 => Judged::Done(
                Outcome::Alarm(format!(
                    "witness rejected our consistency proof from size {old}: it holds a different history of this log"
                )),
                Vec::new(),
            ),
            403 => Judged::Done(
                Outcome::Failed("witness does not accept our log key (403)".into()),
                Vec::new(),
            ),
            404 => Judged::Done(
                Outcome::Failed("witness does not know this log's origin (404)".into()),
                Vec::new(),
            ),
            s => Judged::Done(Outcome::Failed(format!("HTTP {s}")), Vec::new()),
        }
    }
}

enum Judged {
    Done(Outcome, Vec<NoteSig>),
    Retry(u64),
}

fn add_url(prefix: &str) -> String {
    format!("{}/add-checkpoint", prefix.trim_end_matches('/'))
}

fn parse_decimal(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

/// Checks a witness's `add-checkpoint` response: one or more signature
/// lines; lines from other keys are ignored, every line under this
/// witness's key must verify over `text`, and at least one must.
pub fn verify_cosignatures(
    body: &[u8],
    text: &str,
    vs: &[NoteVerifier],
    now: u64,
) -> Result<Vec<NoteSig>, String> {
    let body = std::str::from_utf8(body).map_err(|_| "response is not UTF-8".to_string())?;
    let body = body
        .strip_suffix('\n')
        .ok_or("response must end with a newline")?;
    let mut keep = Vec::new();
    let mut signed_by = vec![false; vs.len()];
    for line in body.split('\n') {
        let sig =
            NoteSig::parse_line(line).map_err(|e| format!("malformed signature line: {e}"))?;
        let Some(k) = vs
            .iter()
            .position(|v| sig.name == v.name && sig.key_id == v.key_id())
        else {
            continue;
        };
        let ts = verify_sig(text, &sig, &vs[k])
            .map_err(|_| "a cosignature under the witness's key does not verify".to_string())?;
        if ts > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err(format!("cosignature timestamp {ts} is in the future"));
        }
        signed_by[k] = true;
        if !keep.contains(&sig) {
            keep.push(sig);
        }
    }
    if !signed_by.iter().all(|b| *b) {
        return Err("the witness did not sign with every key it is configured with".into());
    }
    Ok(keep)
}

#[cfg(feature = "http")]
pub use http::HttpTransport;

#[cfg(feature = "http")]
mod http {
    use super::*;
    use std::time::Duration;

    /// Witness transport over reqwest + rustls, with keep-alive, a timeout,
    /// no redirects and a response size cap.
    #[derive(Clone)]
    pub struct HttpTransport {
        client: reqwest::Client,
    }

    impl HttpTransport {
        pub fn new(timeout: Duration) -> Result<Self, String> {
            let client = reqwest::Client::builder()
                .timeout(timeout)
                .connect_timeout(timeout)
                .redirect(reqwest::redirect::Policy::none())
                .user_agent(concat!("sealstone-tlog/", env!("CARGO_PKG_VERSION")))
                .build()
                .map_err(|e| e.to_string())?;
            Ok(HttpTransport { client })
        }
    }

    impl WitnessTransport for HttpTransport {
        async fn post(&self, url: &str, body: String) -> Result<Response, String> {
            let mut r = self
                .client
                .post(url)
                .body(body)
                .send()
                .await
                .map_err(|e| e.to_string())?;
            let status = r.status().as_u16();
            let content_type = r
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let mut body = Vec::new();
            while let Some(chunk) = r.chunk().await.map_err(|e| e.to_string())? {
                if body.len() + chunk.len() > MAX_RESPONSE {
                    return Err("response too large".into());
                }
                body.extend_from_slice(&chunk);
            }
            Ok(Response {
                status,
                content_type,
                body,
            })
        }
    }
}

/// Decodes a base64 root from a checkpoint body line; exposed for tools.
pub fn decode_hash(s: &str) -> Option<Hash> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .ok()?
        .try_into()
        .ok()
}

#[cfg(test)]
mod tests;
