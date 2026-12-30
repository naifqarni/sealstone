//! The witness's decision rule, machine-checked with Verus.
//!
//! [`decide`] is the exact function `sealstone-witness` runs for every
//! `add-checkpoint` request once the request has parsed and its log
//! signature has verified. It is proven, for every possible stored state,
//! request and clock value, to:
//!
//! 1. follow c2sp.org/tlog-witness: 400 if the old size is beyond the new
//!    size, 409 (with our size) if the old size isn't the size we last
//!    cosigned, 422 for a bad empty-tree root, a proof from size zero, or a
//!    consistency proof that doesn't verify, and cosign otherwise
//!    ([`decide_spec`]);
//! 2. never cosign a fork: across *any* sequence of requests, the trees the
//!    witness cosigns form a single chain in which each one's leaves start
//!    with all the leaves of every earlier one ([`lemma_cosign_keeps_chain`],
//!    [`chain`]);
//!    In auditing mode it also never cosigns unless the audit passed.
//! 3. never let cosigned sizes or timestamps go backwards, and never sign a
//!    timestamp more than [`MAX_CLOCK_SKEW_SECS`] ahead of the clock (if the
//!    clock fell behind the last signed time, it refuses instead).
//!
//! What (2) assumes, stated as [`proof_sound`]: when the RFC 9162
//! consistency proof check (`sealstone_core::merkle::verify_consistency`)
//! accepts, the old tree really is a prefix of the new one. That holds
//! unless someone finds a SHA-256 collision; it is the standard assumption
//! for Certificate Transparency. The check itself is tested, not proven
//! (see docs/PROOFS.md). The other assumption is that the stored state
//! isn't rolled back behind the witness's back; the SQLite store makes that
//! hard (see crates/witness/src/store.rs) but can't prevent an operator
//! restoring an old disk image.

#![no_std]
#![allow(unused_imports)]

use vstd::prelude::*;

verus! {

/// What the witness last cosigned for a log.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Head {
    pub size: u64,
    pub root: [u8; 32],
    pub timestamp: u64,
}

/// An `add-checkpoint` request, reduced to what the rule needs. The
/// booleans are computed by the caller with `sealstone_core`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Request {
    pub old_size: u64,
    pub size: u64,
    pub root: [u8; 32],
    /// The request carried at least one consistency proof hash.
    pub has_proof: bool,
    /// `root` is SHA-256 of the empty string.
    pub root_is_empty_tree: bool,
    /// `verify_consistency(stored.size, size, stored.root, root, proof)`
    /// accepted. Only meaningful when something is stored.
    pub proof_verifies: bool,
    /// Auditing mode: the new leaves hash to `root` and follow Sealstone's
    /// rules (`sealstone_core::map::Auditor`). Always true for logs the
    /// witness doesn't audit.
    pub audit_ok: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Decision {
    /// 200: cosign with this timestamp and store the new head.
    Cosign { timestamp: u64 },
    /// 400 Bad Request.
    BadRequest,
    /// 409 Conflict, answering with the size we last cosigned.
    Conflict { size: u64 },
    /// 422 Unprocessable Entity.
    Unprocessable,
    /// The checkpoint is consistent, but auditing didn't pass (yet): the
    /// caller answers 503 (still checking) or 422 (the log broke a rule).
    AuditFailed,
    /// 503: our clock is far behind the last timestamp we signed. Signing
    /// would put a future time on the cosignature (which devices reject),
    /// so refuse until the clock is fixed.
    ClockBehind,
}

/// How far behind our last signed timestamp the clock may be before the
/// witness stops signing (matches the devices' future-skew allowance).
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;

// ---------------------------------------------------------------------------
// The protocol rule, as a specification
// ---------------------------------------------------------------------------

pub open spec fn stored_size(stored: Option<Head>) -> u64 {
    match stored {
        Some(h) => h.size,
        None => 0,
    }
}

pub open spec fn stored_ts(stored: Option<Head>) -> u64 {
    match stored {
        Some(h) => h.timestamp,
        None => 0,
    }
}

pub open spec fn max(a: u64, b: u64) -> u64 {
    if a >= b { a } else { b }
}

/// c2sp.org/tlog-witness `add-checkpoint`, in the order the spec lists the
/// checks (after parsing, origin and signature checks).
pub open spec fn decide_spec(stored: Option<Head>, req: Request, now: u64) -> Decision {
    if req.old_size > req.size {
        Decision::BadRequest
    } else if req.old_size != stored_size(stored) {
        Decision::Conflict { size: stored_size(stored) }
    } else if req.size == 0 && !req.root_is_empty_tree {
        Decision::Unprocessable
    } else if stored_ts(stored) > now + MAX_CLOCK_SKEW_SECS || now > u64::MAX - MAX_CLOCK_SKEW_SECS {
        Decision::ClockBehind
    } else {
        match stored {
            None => if req.has_proof {
                Decision::Unprocessable
            } else if !req.audit_ok {
                Decision::AuditFailed
            } else {
                Decision::Cosign { timestamp: now }
            },
            Some(h) => if !req.proof_verifies {
                Decision::Unprocessable
            } else if !req.audit_ok {
                Decision::AuditFailed
            } else {
                Decision::Cosign { timestamp: max(now, h.timestamp) }
            },
        }
    }
}

/// The executable rule. Proven equal to [`decide_spec`].
pub fn decide(stored: Option<Head>, req: Request, now: u64) -> (d: Decision)
    ensures
        d == decide_spec(stored, req, now),
        // Corollaries spelled out for readers:
        d is Cosign ==> req.old_size == stored_size(stored) && req.old_size <= req.size,
        d is Cosign ==> (stored is Some ==> req.proof_verifies),
        d is Cosign ==> req.audit_ok,
        d is Cosign ==> d->timestamp >= stored_ts(stored),
        d is Cosign ==> stored_size(stored) <= req.size,
        d is Cosign ==> d->timestamp <= now + MAX_CLOCK_SKEW_SECS,
{
    if req.old_size > req.size {
        return Decision::BadRequest;
    }
    let cur = match stored {
        Some(h) => h.size,
        None => 0,
    };
    if req.old_size != cur {
        return Decision::Conflict { size: cur };
    }
    if req.size == 0 && !req.root_is_empty_tree {
        return Decision::Unprocessable;
    }
    let last_ts = match stored {
        Some(h) => h.timestamp,
        None => 0,
    };
    // (A clock near u64::MAX can't be right either.)
    if now > u64::MAX - MAX_CLOCK_SKEW_SECS || last_ts > now + MAX_CLOCK_SKEW_SECS {
        return Decision::ClockBehind;
    }
    match stored {
        None => {
            if req.has_proof {
                Decision::Unprocessable
            } else if !req.audit_ok {
                Decision::AuditFailed
            } else {
                Decision::Cosign { timestamp: now }
            }
        },
        Some(h) => {
            if !req.proof_verifies {
                Decision::Unprocessable
            } else if !req.audit_ok {
                Decision::AuditFailed
            } else {
                let ts = if now >= h.timestamp { now } else { h.timestamp };
                Decision::Cosign { timestamp: ts }
            }
        },
    }
}

/// The head stored after a decision (unchanged unless it cosigned).
pub fn next_head(stored: Option<Head>, req: Request, d: Decision) -> (n: Option<Head>)
    ensures
        match d {
            Decision::Cosign { timestamp } => n == Some(Head { size: req.size, root: req.root, timestamp }),
            _ => n == stored,
        },
{
    match d {
        Decision::Cosign { timestamp } => Some(Head { size: req.size, root: req.root, timestamp }),
        _ => stored,
    }
}

// ---------------------------------------------------------------------------
// Fork safety
// ---------------------------------------------------------------------------

/// The leaves of the tree a checkpoint (size, root) commits to. Left
/// abstract: the proof works for any history function.
pub uninterp spec fn hist(size: u64, root: Seq<u8>) -> Seq<int>;

pub open spec fn is_prefix(a: Seq<int>, b: Seq<int>) -> bool {
    a.len() <= b.len() && b.subrange(0, a.len() as int) =~= a
}

/// Every pair of cosigned trees: the earlier one is a prefix of the later.
pub open spec fn chain(signed: Seq<(u64, Seq<u8>)>) -> bool {
    forall|i: int, j: int| 0 <= i < j < signed.len() ==> is_prefix(hist(signed[i].0, signed[i].1), hist(signed[j].0, signed[j].1))
}

/// Cosigned sizes never decrease.
pub open spec fn sizes_monotone(signed: Seq<(u64, Seq<u8>)>) -> bool {
    forall|i: int, j: int| 0 <= i < j < signed.len() ==> signed[i].0 <= signed[j].0
}

/// The stored head is the last thing cosigned (or nothing was).
pub open spec fn matches(stored: Option<Head>, signed: Seq<(u64, Seq<u8>)>) -> bool {
    match stored {
        None => signed.len() == 0,
        Some(h) => signed.len() > 0 && signed.last() == (h.size, h.root@),
    }
}

/// The cryptographic assumption: an accepted consistency proof means the
/// stored tree is a prefix of the new one (RFC 9162 + SHA-256 collision
/// resistance).
pub open spec fn proof_sound(stored: Option<Head>, req: Request) -> bool {
    match stored {
        Some(h) => req.proof_verifies ==> is_prefix(hist(h.size, h.root@), hist(req.size, req.root@)),
        None => true,
    }
}

proof fn lemma_prefix_trans(a: Seq<int>, b: Seq<int>, c: Seq<int>)
    requires
        is_prefix(a, b),
        is_prefix(b, c),
    ensures
        is_prefix(a, c),
{
    assert(c.subrange(0, a.len() as int) =~= c.subrange(0, b.len() as int).subrange(0, a.len() as int));
}

/// The witness's safety theorem, one step at a time: starting from any
/// history of cosignatures that forms a chain, handling any request keeps
/// it a chain, keeps sizes monotone, and keeps the stored head in step.
/// By induction over requests (from the empty history), an honest witness
/// never cosigns two checkpoints that aren't prefixes of one another.
pub proof fn lemma_cosign_keeps_chain(signed: Seq<(u64, Seq<u8>)>, stored: Option<Head>, req: Request, now: u64)
    requires
        chain(signed),
        sizes_monotone(signed),
        matches(stored, signed),
        proof_sound(stored, req),
    ensures
        ({
            let d = decide_spec(stored, req, now);
            let signed2 = if d is Cosign { signed.push((req.size, req.root@)) } else { signed };
            let stored2 = match d {
                Decision::Cosign { timestamp } => Some(Head { size: req.size, root: req.root, timestamp }),
                _ => stored,
            };
            &&& chain(signed2)
            &&& sizes_monotone(signed2)
            &&& matches(stored2, signed2)
        }),
{
    let d = decide_spec(stored, req, now);
    if d is Cosign {
        let new = (req.size, req.root@);
        let signed2 = signed.push(new);
        match stored {
            None => {
                assert(signed.len() == 0);
                assert(signed2.len() == 1);
            },
            Some(h) => {
                let last = signed.len() - 1;
                assert(signed[last] == (h.size, h.root@));
                assert(is_prefix(hist(h.size, h.root@), hist(req.size, req.root@)));
                assert forall|i: int, j: int| 0 <= i < j < signed2.len() implies is_prefix(
                    hist(signed2[i].0, signed2[i].1),
                    hist(signed2[j].0, signed2[j].1),
                ) by {
                    if j == signed.len() {
                        assert(signed2[j] == new);
                        if i < last {
                            assert(is_prefix(hist(signed[i].0, signed[i].1), hist(signed[last].0, signed[last].1)));
                            lemma_prefix_trans(hist(signed[i].0, signed[i].1), hist(h.size, h.root@), hist(req.size, req.root@));
                        }
                    } else {
                        assert(signed2[i] == signed[i] && signed2[j] == signed[j]);
                    }
                }
                assert forall|i: int, j: int| 0 <= i < j < signed2.len() implies signed2[i].0 <= signed2[j].0 by {
                    if j == signed.len() {
                        if i < last {
                            assert(signed[i].0 <= signed[last].0);
                        }
                    } else {
                        assert(signed2[i] == signed[i] && signed2[j] == signed[j]);
                    }
                }
            },
        }
    }
}

/// The run-time witness state can carry a ghost history that the theorem
/// applies to: from nothing stored, the empty history is a chain.
pub proof fn lemma_start()
    ensures
        chain(Seq::<(u64, Seq<u8>)>::empty()),
        sizes_monotone(Seq::<(u64, Seq<u8>)>::empty()),
        matches(None, Seq::<(u64, Seq<u8>)>::empty()),
{
}

} // verus!
