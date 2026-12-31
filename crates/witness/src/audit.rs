//! Auditing mode: besides checking that the log only grows, the witness
//! replays every leaf and checks Sealstone's own rules with
//! `sealstone_core::map::Auditor` (one identity per username, every space's
//! entries in order with no gaps or forks, and a correct map root at the end
//! of every checkpoint). A server that hides a space's newest entry (say, a
//! member's removal) or serves a second identity for a username can then
//! not get this witness's cosignature.
//!
//! Safety: auditing runs only after the Verus-verified rule has already
//! decided to cosign, and can only turn that into a refusal. Leaves are
//! fetched from the log's server (not trusted), kept aside, and used only
//! once they hash to the root the log signed. A log caught breaking the
//! rules is refused for good, with the evidence kept.

use std::time::{Duration, Instant};

use sealstone_core::api::{LeafBatch, LogLeaf};
use sealstone_core::crypto::{Hash, sha256};
use sealstone_core::map::Auditor;
use sealstone_core::merkle::{leaf_hash, node_hash};

/// Where an auditing witness gets a log's leaves.
pub trait LeafSource: Send + Sync {
    /// Encoded leaves `[start, end)`. May return fewer than asked (servers
    /// cap batches) but must return at least one when `start < end`.
    fn fetch(&self, start: u64, end: u64) -> Result<Vec<Vec<u8>>, String>;
}

/// `GET <url>?start=&end=`, answered with postcard `api::LeafBatch`.
pub struct HttpLeafSource {
    url: String,
    /// `Authorization` header value, when the server requires a token.
    auth: Option<zeroize::Zeroizing<String>>,
    agent: ureq::Agent,
}

/// Hosts that are not reachable over the public internet: loopback,
/// private and link-local addresses, and single-label names (a container
/// network's service name, such as `server`).
fn private_host(authority: &str) -> bool {
    let host = match authority.strip_prefix('[') {
        Some(r) => r.split(']').next().unwrap_or(""),
        None => authority.rsplit_once(':').map_or(authority, |(h, _)| h),
    };
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v) => v.is_loopback() || v.is_private() || v.is_link_local(),
            std::net::IpAddr::V6(v) => v.is_loopback() || v.is_unique_local() || v.is_unicast_link_local(),
        };
    }
    host == "localhost" || (!host.is_empty() && !host.contains('.') && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

/// Largest leaf batch response read.
const MAX_BATCH_BYTES: u64 = 32 * 1024 * 1024;
/// Batch size asked for (the server caps it at 1000).
const BATCH: u64 = 1000;

impl HttpLeafSource {
    pub fn new(url: &str, token: Option<zeroize::Zeroizing<String>>) -> Result<Self, String> {
        if url.contains('?') || url.contains('#') {
            return Err("leaves URL must not have a query or fragment".into());
        }
        let (https, rest) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
            (Some(r), _) => (true, r),
            (None, Some(r)) => (false, r),
            _ => return Err("leaves URL must be https://".into()),
        };
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return Err("leaves URL must name a host, without user info".into());
        }
        if !https && !private_host(authority) {
            // Leaves are authenticated against the signed root, but the token
            // must not cross the internet in the clear.
            return Err("leaves URL must be https:// (plain http only on this machine or a private network)".into());
        }
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .max_redirects(0)
            .user_agent(concat!("sealstone-witness/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        let auth = token.map(|t| zeroize::Zeroizing::new(format!("Bearer {}", t.as_str())));
        Ok(HttpLeafSource { url: url.to_string(), auth, agent })
    }
}

impl LeafSource for HttpLeafSource {
    fn fetch(&self, start: u64, end: u64) -> Result<Vec<Vec<u8>>, String> {
        let end = end.min(start.saturating_add(BATCH));
        let mut req = self.agent.get(&self.url).query("start", start.to_string()).query("end", end.to_string());
        if let Some(a) = &self.auth {
            req = req.header("Authorization", a.as_str());
        }
        let mut resp = req.call().map_err(|e| e.to_string())?;
        let body = resp.body_mut().with_config().limit(MAX_BATCH_BYTES).read_to_vec().map_err(|e| e.to_string())?;
        let batch: LeafBatch = sealstone_core::fixed::decode(&body).map_err(|e| e.to_string())?;
        Ok(batch.leaves.into_iter().map(|l| l.0).collect())
    }
}

/// The right edge of an RFC 9162 tree: the complete subtrees of its binary
/// decomposition, largest first. Enough to append and compute the root.
#[derive(Clone, Debug, Default)]
pub struct Frontier {
    nodes: Vec<Hash>,
    size: u64,
}

impl Frontier {
    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn push(&mut self, leaf: Hash) {
        let mut h = leaf;
        let mut s = self.size;
        while s & 1 == 1 {
            let left = self.nodes.pop().expect("one node per set bit");
            h = node_hash(&left, &h);
            s >>= 1;
        }
        self.nodes.push(h);
        self.size += 1;
    }
    pub fn root(&self) -> Hash {
        let mut it = self.nodes.iter().rev();
        let Some(last) = it.next() else { return sha256(&[]) };
        it.fold(*last, |acc, left| node_hash(left, &acc))
    }
}

/// One audited log's in-memory state, rebuilt from the verified leaves at
/// start.
pub struct AuditState {
    pub auditor: Auditor,
    pub frontier: Frontier,
}

impl AuditState {
    /// Replays verified leaves. Fails if they break the rules (they were
    /// checked when stored, so that means the database was changed).
    pub fn replay(leaves: &[Vec<u8>]) -> Result<Self, String> {
        let mut s = AuditState { auditor: Auditor::default(), frontier: Frontier::default() };
        for b in leaves {
            s.auditor.push(b).map_err(|m| format!("stored leaves break the log's rules: {m:?}"))?;
            s.frontier.push(leaf_hash(b));
        }
        Ok(s)
    }
    pub fn len(&self) -> u64 {
        self.frontier.size()
    }
}

pub enum Audited {
    /// The new leaves are authentic and follow the rules: cosign.
    Ok,
    /// Not done yet (still downloading, or the server served wrong leaves).
    /// Not evidence of anything; try again later.
    NotYet(String),
    /// The log broke Sealstone's rules in a checkpoint it signed.
    Misbehaved(String),
}

/// Time spent downloading leaves per request before answering "not yet".
pub const FETCH_BUDGET: Duration = Duration::from_secs(20);

/// Most bytes of not-yet-verified leaves kept for one log. Whoever holds the
/// log key can sign a checkpoint of any size and serve junk leaves for it;
/// without a cap that fills the witness's memory and disk, which hurts every
/// other log it serves. An honest log grows by far less between checkpoints.
pub const MAX_STAGED_BYTES: usize = 512 * 1024 * 1024;

/// Fetches what's missing of `[state.len(), size)`, keeps it in `staged`,
/// and once complete checks it hashes to `root` (and, when the witness had
/// cosigned `prev` before auditing started, that the first `prev.0` leaves
/// hash to `prev.1`), then replays it through the auditor.
#[allow(clippy::too_many_arguments)]
pub fn audit(
    state: &mut AuditState,
    source: &dyn LeafSource,
    staged: &mut Vec<Vec<u8>>,
    stage: &mut dyn FnMut(u64, &[Vec<u8>]) -> Result<(), String>,
    prev: Option<(u64, Hash)>,
    size: u64,
    root: Hash,
) -> Audited {
    let have = state.len();
    if size < have {
        // We only ever verify leaves for checkpoints at or past our state.
        return Audited::NotYet(format!("checkpoint size {size} is below the audited size {have}"));
    }
    let started = Instant::now();
    let mut staged_bytes: usize = staged.iter().map(Vec::len).sum();
    while have + (staged.len() as u64) < size {
        if staged_bytes > MAX_STAGED_BYTES {
            return Audited::NotYet(format!("checkpoint size {size} needs more than {MAX_STAGED_BYTES} bytes of unverified leaves"));
        }
        if started.elapsed() > FETCH_BUDGET {
            return Audited::NotYet(format!("catching up: {} of {size} leaves", have + staged.len() as u64));
        }
        let from = have + staged.len() as u64;
        let got = match source.fetch(from, size) {
            Ok(g) if !g.is_empty() && g.len() as u64 <= size - from => g,
            Ok(_) => return Audited::NotYet("the log served an empty or oversized batch of leaves".into()),
            Err(e) => return Audited::NotYet(format!("could not fetch leaves: {e}")),
        };
        if let Err(e) = stage(from, &got) {
            return Audited::NotYet(format!("could not store leaves: {e}"));
        }
        staged_bytes = staged_bytes.saturating_add(got.iter().map(Vec::len).sum());
        staged.extend(got);
    }
    // Leaves past `size` (staged for a larger checkpoint earlier) stay
    // staged for later; only the first `size - have` count here.
    let n = (size - have) as usize;

    // Authenticate before use: the staged leaves must complete our tree to
    // exactly the signed root.
    let mut f = state.frontier.clone();
    let mut bad = None;
    for b in &staged[..n] {
        f.push(leaf_hash(b));
        if let Some((ps, pr)) = prev
            && f.size() == ps
            && f.root() != pr
        {
            bad = Some("the leaves served don't match the checkpoint we cosigned before");
            break;
        }
    }
    if bad.is_none() && f.root() != root {
        bad = Some("the leaves served don't match the signed checkpoint");
    }
    if let Some(why) = bad {
        // The server served wrong leaves (or the log is forked, which the
        // consistency proof already rules out): drop them and fetch again.
        staged.clear();
        return Audited::NotYet(why.into());
    }
    if n == 0 {
        return Audited::Ok;
    }

    // Authentic leaves: now any rule they break is the log's doing.
    for b in &staged[..n] {
        if let Err(m) = state.auditor.push(b) {
            return Audited::Misbehaved(format!("{m:?}"));
        }
        state.frontier.push(leaf_hash(b));
    }
    let last: Result<LogLeaf, _> = sealstone_core::fixed::decode(&staged[n - 1]);
    match last {
        Ok(l) if state.auditor.may_checkpoint(size, &l) => Audited::Ok,
        _ => Audited::Misbehaved(format!("checkpoint of size {size} does not end with the map root")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sealstone_core::merkle;

    #[test]
    fn frontier_matches_core_root() {
        let mut f = Frontier::default();
        let mut l = Vec::new();
        assert_eq!(f.root(), merkle::root(&[]));
        for i in 0..300u64 {
            let h = leaf_hash(&i.to_be_bytes());
            l.push(h);
            f.push(h);
            assert_eq!(f.root(), merkle::root(&l), "size {}", i + 1);
        }
    }
}
