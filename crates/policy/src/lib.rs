//! Sealstone space policy: who may do what inside a space, and how its keys move.
//!
//! This crate is the single source of truth for membership, roles and key
//! epochs. Every device replays a space's signed log through [`genesis`] and
//! [`apply`]; an entry that these functions reject is never shown.
//!
//! The functions are written in Verus. `cargo build` erases the proofs and
//! compiles plain Rust; `cargo verus verify` (see `docs/PROOFS.md`) checks
//! that the code meets the `ensures` clauses below for every possible input.
//!
//! Identities are interned to `u64` ids by the caller (one id per distinct
//! signing key); the interning table is a plain injective map.

#![no_std]
#![allow(unused_imports)]

extern crate alloc;

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// A member's role in a space.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Role {
    /// Manages members and keys, and writes content.
    Owner,
    /// Writes content.
    Editor,
    /// Reads only.
    Viewer,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Member {
    pub id: u64,
    pub role: Role,
}

/// What a log entry asks for, reduced to what the rules need.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Action {
    /// First entry: the author becomes the only owner, at epoch 0.
    Create,
    /// Add `member` with `role`; the current keyring is wrapped to `recipients`.
    AddMember { member: u64, role: Role, recipients: Vec<u64> },
    /// Change an existing member's role.
    SetRole { member: u64, role: Role },
    /// Remove `member`; a new epoch key is wrapped to `recipients`.
    RemoveMember { member: u64, new_epoch: u64, recipients: Vec<u64> },
    /// Rotate to a new epoch key, wrapped to `recipients`.
    Rekey { new_epoch: u64, recipients: Vec<u64> },
    /// A member's account keys were replaced: `new` takes `old`'s place and
    /// role, and a new epoch key goes to `recipients`. Authored by the new
    /// keys themselves, or by an owner.
    ///
    /// Two facts come from the caller, which checks the signed chain of
    /// identity versions (`identity::check_successor` in sealstone-core):
    /// `successor` (the chain from `old` to `new` is valid; without it the
    /// step is refused) and `recovered` (some step was signed with the
    /// recovery code; then the new keys may replace themselves only where
    /// `old` was an owner, SEAL-42). The proof covers everything given
    /// these facts (SEAL-43); computing them is tested, not proven.
    ReplaceMember { old: u64, new: u64, new_epoch: u64, recipients: Vec<u64>, successor: bool, recovered: bool },
    /// Change files or folders, encrypted under `epoch`.
    Content { epoch: u64 },
    /// Change the space's own settings (its name), encrypted under `epoch`.
    Settings { epoch: u64 },
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Step {
    pub seq: u64,
    pub author: u64,
    pub action: Action,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SpaceState {
    pub members: Vec<Member>,
    pub epoch: u64,
    pub next_seq: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reject {
    NotGenesis,
    BadSeq,
    NotMember,
    NotOwner,
    NotWriter,
    MemberExists,
    NoSuchMember,
    LastOwner,
    SelfRemoval,
    BadEpoch,
    BadRecipients,
    Overflow,
    /// ReplaceMember without a valid chain of identity versions.
    NotSuccessor,
}

// ---------------------------------------------------------------------------
// Specifications
// ---------------------------------------------------------------------------

pub open spec fn has_id(ms: Seq<Member>, id: u64) -> bool {
    exists|i: int| 0 <= i < ms.len() && ms[i].id == id
}

pub open spec fn role_of(ms: Seq<Member>, id: u64, r: Role) -> bool {
    exists|i: int| 0 <= i < ms.len() && ms[i].id == id && ms[i].role == r
}

pub open spec fn is_writer(ms: Seq<Member>, id: u64) -> bool {
    role_of(ms, id, Role::Owner) || role_of(ms, id, Role::Editor)
}

pub open spec fn has_owner(ms: Seq<Member>) -> bool {
    exists|i: int| 0 <= i < ms.len() && ms[i].role == Role::Owner
}

pub open spec fn unique_ids(ms: Seq<Member>) -> bool {
    forall|i: int, j: int| 0 <= i < ms.len() && 0 <= j < ms.len() && i != j ==> ms[i].id != ms[j].id
}

pub open spec fn unique_u64(s: Seq<u64>) -> bool {
    forall|i: int, j: int| 0 <= i < s.len() && 0 <= j < s.len() && i != j ==> s[i] != s[j]
}

/// `recipients` names every member exactly once and nobody else.
pub open spec fn exactly_members(recipients: Seq<u64>, ms: Seq<Member>) -> bool {
    &&& recipients.len() == ms.len()
    &&& unique_u64(recipients)
    &&& forall|k: int| 0 <= k < recipients.len() ==> has_id(ms, #[trigger] recipients[k])
    &&& forall|i: int| 0 <= i < ms.len() ==> recipients.contains(#[trigger] ms[i].id)
}

/// The invariant every accepted state satisfies.
pub open spec fn wf(s: SpaceState) -> bool {
    &&& unique_ids(s.members@)
    &&& has_owner(s.members@)
}

pub open spec fn same_members(a: Seq<Member>, b: Seq<Member>) -> bool {
    a =~= b
}

/// The step replaces a member's keys with a valid successor and is signed
/// by the new keys.
pub open spec fn replaces_self(a: Action, author: u64) -> bool {
    match a {
        Action::ReplaceMember { new, successor, .. } => new == author && successor,
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Executable helpers
// ---------------------------------------------------------------------------

fn find(ms: &Vec<Member>, id: u64) -> (r: Option<usize>)
    ensures
        match r {
            Some(i) => i < ms.len() && ms@[i as int].id == id,
            None => !has_id(ms@, id),
        },
{
    let mut i: usize = 0;
    while i < ms.len()
        invariant
            i <= ms.len(),
            forall|k: int| 0 <= k < i ==> ms@[k].id != id,
        decreases ms.len() - i,
    {
        if ms[i].id == id {
            return Some(i);
        }
        i = i + 1;
    }
    None
}

fn is_owner_role(r: Role) -> (b: bool)
    ensures
        b == (r == Role::Owner),
{
    match r {
        Role::Owner => true,
        _ => false,
    }
}

fn is_writer_role(r: Role) -> (b: bool)
    ensures
        b == (r == Role::Owner || r == Role::Editor),
{
    match r {
        Role::Owner => true,
        Role::Editor => true,
        Role::Viewer => false,
    }
}

fn other_owner(ms: &Vec<Member>, skip: usize) -> (b: bool)
    ensures
        b <==> exists|i: int| 0 <= i < ms.len() && i != skip && ms@[i].role == Role::Owner,
{
    let mut i: usize = 0;
    while i < ms.len()
        invariant
            i <= ms.len(),
            forall|k: int| 0 <= k < i && k != skip ==> ms@[k].role != Role::Owner,
        decreases ms.len() - i,
    {
        if i != skip && is_owner_role(ms[i].role) {
            return true;
        }
        i = i + 1;
    }
    false
}

/// Checks that `recipients` lists exactly the ids in `ms`, each once.
fn check_exactly_members(recipients: &Vec<u64>, ms: &Vec<Member>) -> (ok: bool)
    requires
        unique_ids(ms@),
    ensures
        ok == exactly_members(recipients@, ms@),
{
    if recipients.len() != ms.len() {
        return false;
    }
    // Every recipient is a member, and no recipient repeats.
    let mut k: usize = 0;
    while k < recipients.len()
        invariant
            k <= recipients.len(),
            recipients.len() == ms.len(),
            forall|a: int| 0 <= a < k ==> has_id(ms@, #[trigger] recipients@[a]),
            forall|a: int, b: int| 0 <= a < k && 0 <= b < k && a != b ==> recipients@[a] != recipients@[b],
        decreases recipients.len() - k,
    {
        if find(ms, recipients[k]).is_none() {
            return false;
        }
        let mut j: usize = 0;
        while j < k
            invariant
                j <= k,
                k < recipients.len(),
                forall|b: int| 0 <= b < j ==> recipients@[b] != recipients@[k as int],
            decreases k - j,
        {
            if recipients[j] == recipients[k] {
                return false;
            }
            j = j + 1;
        }
        k = k + 1;
    }
    // And every member is listed. (Implied by the above by counting, but
    // checking it directly keeps the proof short.)
    let mut i: usize = 0;
    while i < ms.len()
        invariant
            i <= ms.len(),
            forall|x: int| 0 <= x < i ==> recipients@.contains(#[trigger] ms@[x].id),
        decreases ms.len() - i,
    {
        let mut k2: usize = 0;
        let mut found = false;
        while k2 < recipients.len()
            invariant
                k2 <= recipients.len(),
                i < ms.len(),
                found ==> recipients@.contains(ms@[i as int].id),
                !found ==> forall|y: int| 0 <= y < k2 ==> recipients@[y] != ms@[i as int].id,
            decreases recipients.len() - k2,
        {
            if recipients[k2] == ms[i].id {
                found = true;
                proof {
                    assert(recipients@[k2 as int] == ms@[i as int].id);
                }
            }
            k2 = k2 + 1;
        }
        if !found {
            proof {
                assert(!recipients@.contains(ms@[i as int].id));
            }
            return false;
        }
        i = i + 1;
    }
    true
}

fn clone_members(ms: &Vec<Member>) -> (out: Vec<Member>)
    ensures
        out@ == ms@,
{
    let mut out: Vec<Member> = Vec::new();
    let mut i: usize = 0;
    while i < ms.len()
        invariant
            i <= ms.len(),
            out@ == ms@.subrange(0, i as int),
        decreases ms.len() - i,
    {
        out.push(ms[i]);
        i = i + 1;
    }
    assert(ms@.subrange(0, ms.len() as int) =~= ms@);
    out
}

// ---------------------------------------------------------------------------
// The rules
// ---------------------------------------------------------------------------

/// Starts a space from its first entry.
pub fn genesis(step: &Step) -> (r: Result<SpaceState, Reject>)
    ensures
        match r {
            Ok(s) => {
                &&& step.seq == 0
                &&& step.action == Action::Create
                &&& s.members@ == seq![Member { id: step.author, role: Role::Owner }]
                &&& s.epoch == 0
                &&& s.next_seq == 1
                &&& wf(s)
            },
            Err(_) => true,
        },
{
    if step.seq != 0 {
        return Err(Reject::BadSeq);
    }
    match &step.action {
        Action::Create => {},
        _ => return Err(Reject::NotGenesis),
    }
    let mut members: Vec<Member> = Vec::new();
    members.push(Member { id: step.author, role: Role::Owner });
    let s = SpaceState { members, epoch: 0, next_seq: 1 };
    assert(s.members@[0].role == Role::Owner);
    Ok(s)
}

/// Applies one entry to an accepted state. The `ensures` clause is the
/// space's security policy; see `docs/PROOFS.md` for it in words.
pub fn apply(s: &SpaceState, step: &Step) -> (r: Result<SpaceState, Reject>)
    requires
        wf(*s),
    ensures
        match r {
            Ok(t) => {
                // The new state is well formed: ids unique, an owner exists.
                &&& wf(t)
                // Entries are numbered one after another.
                &&& step.seq == s.next_seq
                &&& t.next_seq == s.next_seq + 1
                // Only members act (or, for a key replacement, the new keys).
                &&& (has_id(s.members@, step.author) || replaces_self(step.action, step.author))
                // Epochs never go back.
                &&& t.epoch >= s.epoch
                // Membership and keys change only by an owner.
                &&& (!same_members(t.members@, s.members@) || t.epoch != s.epoch)
                    ==> (role_of(s.members@, step.author, Role::Owner) || replaces_self(step.action, step.author))
                // A new epoch key goes to exactly the members after the step.
                &&& t.epoch != s.epoch ==> {
                    &&& t.epoch == s.epoch + 1
                    &&& match step.action {
                        Action::RemoveMember { recipients, .. } => exactly_members(recipients@, t.members@),
                        Action::Rekey { recipients, .. } => exactly_members(recipients@, t.members@),
                        Action::ReplaceMember { recipients, .. } => exactly_members(recipients@, t.members@),
                        _ => false,
                    }
                }
                // Per action.
                &&& match step.action {
                    Action::Create => false,
                    Action::AddMember { member, role, recipients } => {
                        &&& !has_id(s.members@, member)
                        &&& t.members@ == s.members@.push(Member { id: member, role })
                        &&& recipients@ == seq![member]
                        &&& t.epoch == s.epoch
                    },
                    Action::SetRole { member, role } => {
                        // Exactly that member's role changes; everyone else is untouched.
                        &&& exists|i: int| 0 <= i < s.members@.len() && s.members@[i].id == member
                            && t.members@ == s.members@.update(i, Member { id: member, role })
                        &&& t.epoch == s.epoch
                    },
                    Action::RemoveMember { member, new_epoch, recipients } => {
                        &&& member != step.author
                        // Exactly that member leaves; everyone else is untouched.
                        &&& exists|i: int| 0 <= i < s.members@.len() && s.members@[i].id == member
                            && t.members@ == s.members@.remove(i)
                        &&& !has_id(t.members@, member)
                        &&& t.members@.len() + 1 == s.members@.len()
                        &&& (forall|id: u64| id != member ==> (has_id(t.members@, id) <==> has_id(s.members@, id)))
                        &&& new_epoch == s.epoch + 1
                        &&& t.epoch == new_epoch
                        &&& exactly_members(recipients@, t.members@)
                    },
                    Action::Rekey { new_epoch, recipients } => {
                        &&& new_epoch == s.epoch + 1
                        &&& t.epoch == new_epoch
                        &&& same_members(t.members@, s.members@)
                        &&& exactly_members(recipients@, t.members@)
                    },
                    Action::ReplaceMember { old, new, new_epoch, recipients, successor, recovered } => {
                        &&& successor
                        &&& (role_of(s.members@, step.author, Role::Owner)
                            || (step.author == new && (!recovered || role_of(s.members@, old, Role::Owner))))
                        &&& old != new
                        &&& !has_id(s.members@, new)
                        // Exactly that member's id changes; role and everyone else stay.
                        &&& exists|i: int| 0 <= i < s.members@.len() && s.members@[i].id == old
                            && t.members@ == s.members@.update(i, Member { id: new, role: s.members@[i].role })
                        &&& !has_id(t.members@, old)
                        &&& new_epoch == s.epoch + 1
                        &&& t.epoch == new_epoch
                        &&& exactly_members(recipients@, t.members@)
                        &&& (step.author == new || role_of(s.members@, step.author, Role::Owner))
                    },
                    Action::Content { epoch } => {
                        &&& is_writer(s.members@, step.author)
                        &&& epoch == s.epoch
                        &&& same_members(t.members@, s.members@)
                        &&& t.epoch == s.epoch
                    },
                    Action::Settings { epoch } => {
                        &&& role_of(s.members@, step.author, Role::Owner)
                        &&& epoch == s.epoch
                        &&& same_members(t.members@, s.members@)
                        &&& t.epoch == s.epoch
                    },
                }
            },
            Err(_) => true,
        },
{
    if step.seq != s.next_seq {
        return Err(Reject::BadSeq);
    }
    if s.next_seq == u64::MAX {
        return Err(Reject::Overflow);
    }
    if let Action::ReplaceMember { old, new, new_epoch, recipients, successor, recovered } = &step.action {
        return replace_member(s, step, *old, *new, *new_epoch, recipients, *successor, *recovered);
    }
    let a = match find(&s.members, step.author) {
        Some(a) => a,
        None => return Err(Reject::NotMember),
    };
    let author_role = s.members[a].role;
    let is_owner = is_owner_role(author_role);
    let next_seq = s.next_seq + 1;
    proof {
        assert(is_owner ==> role_of(s.members@, step.author, Role::Owner));
        assert(role_of(s.members@, step.author, Role::Owner) ==> is_owner) by {
            if role_of(s.members@, step.author, Role::Owner) {
                let i = choose|i: int| 0 <= i < s.members@.len() && s.members@[i].id == step.author && s.members@[i].role == Role::Owner;
                if i != a as int {
                    assert(s.members@[i].id == s.members@[a as int].id);
                }
            }
        }
    }
    match &step.action {
        Action::Create => Err(Reject::NotGenesis),
        Action::ReplaceMember { .. } => Err(Reject::NotGenesis),
        Action::AddMember { member, role, recipients } => {
            if !is_owner {
                return Err(Reject::NotOwner);
            }
            if find(&s.members, *member).is_some() {
                return Err(Reject::MemberExists);
            }
            if recipients.len() != 1 || recipients[0] != *member {
                return Err(Reject::BadRecipients);
            }
            assert(recipients@ =~= seq![*member]);
            let mut members = clone_members(&s.members);
            members.push(Member { id: *member, role: *role });
            let t = SpaceState { members, epoch: s.epoch, next_seq };
            proof {
                let old = s.members@;
                let new = t.members@;
                assert(new == old.push(Member { id: *member, role: *role }));
                assert(unique_ids(new)) by {
                    assert forall|i: int, j: int| 0 <= i < new.len() && 0 <= j < new.len() && i != j implies new[i].id != new[j].id by {
                        if i < old.len() && j < old.len() {
                        } else if i == old.len() {
                            assert(old[j].id != *member);
                        } else {
                            assert(old[i].id != *member);
                        }
                    }
                }
                let oi = choose|i: int| 0 <= i < old.len() && old[i].role == Role::Owner;
                assert(new[oi].role == Role::Owner);
                assert(!same_members(new, old)) by {
                    assert(new.len() != old.len());
                }
            }
            Ok(t)
        },
        Action::SetRole { member, role } => {
            if !is_owner {
                return Err(Reject::NotOwner);
            }
            let m = match find(&s.members, *member) {
                Some(m) => m,
                None => return Err(Reject::NoSuchMember),
            };
            let current = s.members[m].role;
            if is_owner_role(current) && !is_owner_role(*role) && !other_owner(&s.members, m) {
                return Err(Reject::LastOwner);
            }
            let mut members = clone_members(&s.members);
            members.set(m, Member { id: *member, role: *role });
            let t = SpaceState { members, epoch: s.epoch, next_seq };
            proof {
                let old = s.members@;
                let new = t.members@;
                assert(new == old.update(m as int, Member { id: *member, role: *role }));
                assert(old[m as int].id == *member);
                assert(unique_ids(new)) by {
                    assert forall|i: int, j: int| 0 <= i < new.len() && 0 <= j < new.len() && i != j implies new[i].id != new[j].id by {
                        assert(new[i].id == old[i].id);
                        assert(new[j].id == old[j].id);
                    }
                }
                assert(new[m as int].id == *member && new[m as int].role == *role);
                assert(has_owner(new)) by {
                    if *role == Role::Owner {
                        assert(new[m as int].role == Role::Owner);
                    } else if current != Role::Owner {
                        let oi = choose|i: int| 0 <= i < old.len() && old[i].role == Role::Owner;
                        assert(oi != m as int);
                        assert(new[oi].role == Role::Owner);
                    } else {
                        let oi = choose|i: int| 0 <= i < old.len() && i != m as int && old[i].role == Role::Owner;
                        assert(new[oi].role == Role::Owner);
                    }
                }
            }
            Ok(t)
        },
        Action::RemoveMember { member, new_epoch, recipients } => {
            if !is_owner {
                return Err(Reject::NotOwner);
            }
            if *member == step.author {
                return Err(Reject::SelfRemoval);
            }
            let m = match find(&s.members, *member) {
                Some(m) => m,
                None => return Err(Reject::NoSuchMember),
            };
            if s.epoch == u64::MAX {
                return Err(Reject::Overflow);
            }
            if *new_epoch != s.epoch + 1 {
                return Err(Reject::BadEpoch);
            }
            let mut members = clone_members(&s.members);
            let _removed = members.remove(m);
            proof {
                let old = s.members@;
                let new = members@;
                assert(new =~= old.remove(m as int));
                assert(old[m as int].id == *member);
                assert(unique_ids(new)) by {
                    assert forall|i: int, j: int| 0 <= i < new.len() && 0 <= j < new.len() && i != j implies new[i].id != new[j].id by {
                        let oi = if i < m { i } else { i + 1 };
                        let oj = if j < m { j } else { j + 1 };
                        assert(new[i] == old[oi]);
                        assert(new[j] == old[oj]);
                    }
                }
                assert(!has_id(new, *member)) by {
                    if has_id(new, *member) {
                        let i = choose|i: int| 0 <= i < new.len() && new[i].id == *member;
                        let oi = if i < m { i } else { i + 1 };
                        assert(old[oi].id == *member);
                        assert(old[m as int].id == *member);
                    }
                }
                assert forall|id: u64| id != *member implies (has_id(new, id) <==> has_id(old, id)) by {
                    if has_id(old, id) {
                        let i = choose|i: int| 0 <= i < old.len() && old[i].id == id;
                        assert(i != m as int);
                        let ni = if i < m { i } else { i - 1 };
                        assert(new[ni].id == id);
                    }
                    if has_id(new, id) {
                        let i = choose|i: int| 0 <= i < new.len() && new[i].id == id;
                        let oi = if i < m { i } else { i + 1 };
                        assert(old[oi].id == id);
                    }
                }
                // The author is an owner and stays, so an owner remains.
                let ai = a as int;
                assert(ai != m as int);
                let ni = if ai < m { ai } else { ai - 1 };
                assert(new[ni] == old[ai]);
                assert(new[ni].role == Role::Owner);
            }
            if !check_exactly_members(recipients, &members) {
                return Err(Reject::BadRecipients);
            }
            let t = SpaceState { members, epoch: *new_epoch, next_seq };
            Ok(t)
        },
        Action::Rekey { new_epoch, recipients } => {
            if !is_owner {
                return Err(Reject::NotOwner);
            }
            if s.epoch == u64::MAX {
                return Err(Reject::Overflow);
            }
            if *new_epoch != s.epoch + 1 {
                return Err(Reject::BadEpoch);
            }
            if !check_exactly_members(recipients, &s.members) {
                return Err(Reject::BadRecipients);
            }
            let members = clone_members(&s.members);
            Ok(SpaceState { members, epoch: *new_epoch, next_seq })
        },
        Action::Content { epoch } => {
            if !is_writer_role(author_role) {
                return Err(Reject::NotWriter);
            }
            if *epoch != s.epoch {
                return Err(Reject::BadEpoch);
            }
            proof {
                assert(s.members@[a as int].id == step.author);
            }
            let members = clone_members(&s.members);
            Ok(SpaceState { members, epoch: s.epoch, next_seq })
        },
        Action::Settings { epoch } => {
            if !is_owner {
                return Err(Reject::NotOwner);
            }
            if *epoch != s.epoch {
                return Err(Reject::BadEpoch);
            }
            let members = clone_members(&s.members);
            Ok(SpaceState { members, epoch: s.epoch, next_seq })
        },
    }
}

fn replace_member(
    s: &SpaceState,
    step: &Step,
    old: u64,
    new: u64,
    new_epoch: u64,
    recipients: &Vec<u64>,
    successor: bool,
    recovered: bool,
) -> (r: Result<SpaceState, Reject>)
    requires
        wf(*s),
        step.seq == s.next_seq,
        s.next_seq < u64::MAX,
        step.action == (Action::ReplaceMember { old, new, new_epoch, recipients: *recipients, successor, recovered }),
    ensures
        match r {
            Ok(t) => {
                &&& wf(t)
                &&& t.next_seq == s.next_seq + 1
                &&& successor
                &&& (role_of(s.members@, step.author, Role::Owner)
                    || (step.author == new && (!recovered || role_of(s.members@, old, Role::Owner))))
                &&& old != new
                &&& !has_id(s.members@, new)
                &&& exists|i: int| 0 <= i < s.members@.len() && s.members@[i].id == old
                    && t.members@ == s.members@.update(i, Member { id: new, role: s.members@[i].role })
                &&& !has_id(t.members@, old)
                &&& new_epoch == s.epoch + 1
                &&& t.epoch == new_epoch
                &&& exactly_members(recipients@, t.members@)
                &&& (step.author == new || role_of(s.members@, step.author, Role::Owner))
                &&& !same_members(t.members@, s.members@)
            },
            Err(_) => true,
        },
{
    if !successor {
        return Err(Reject::NotSuccessor);
    }
    if old == new {
        return Err(Reject::MemberExists);
    }
    if find(&s.members, new).is_some() {
        return Err(Reject::MemberExists);
    }
    let m = match find(&s.members, old) {
        Some(m) => m,
        None => return Err(Reject::NoSuchMember),
    };
    if step.author != new {
        let a = match find(&s.members, step.author) {
            Some(a) => a,
            None => return Err(Reject::NotMember),
        };
        if !is_owner_role(s.members[a].role) {
            return Err(Reject::NotOwner);
        }
        proof {
            assert(role_of(s.members@, step.author, Role::Owner)) by {
                assert(s.members@[a as int].id == step.author && s.members@[a as int].role == Role::Owner);
            }
        }
    } else if recovered {
        // Recovered with the code: back in by themselves only where they
        // were an owner (SEAL-42).
        if !is_owner_role(s.members[m].role) {
            return Err(Reject::NotOwner);
        }
        proof {
            assert(role_of(s.members@, old, Role::Owner)) by {
                assert(s.members@[m as int].id == old && s.members@[m as int].role == Role::Owner);
            }
        }
    }
    if s.epoch == u64::MAX {
        return Err(Reject::Overflow);
    }
    if new_epoch != s.epoch + 1 {
        return Err(Reject::BadEpoch);
    }
    let role = s.members[m].role;
    let mut members = clone_members(&s.members);
    members.set(m, Member { id: new, role });
    proof {
        let o = s.members@;
        let n = members@;
        assert(n == o.update(m as int, Member { id: new, role }));
        assert(unique_ids(n)) by {
            assert forall|i: int, j: int| 0 <= i < n.len() && 0 <= j < n.len() && i != j implies n[i].id != n[j].id by {
                if i == m as int {
                    assert(o[j].id != new);
                } else if j == m as int {
                    assert(o[i].id != new);
                } else {
                }
            }
        }
        assert(has_owner(n)) by {
            let oi = choose|i: int| 0 <= i < o.len() && o[i].role == Role::Owner;
            assert(n[oi].role == Role::Owner);
        }
        assert(!has_id(n, old)) by {
            if has_id(n, old) {
                let i = choose|i: int| 0 <= i < n.len() && n[i].id == old;
                assert(i != m as int);
                assert(o[i].id == old && o[m as int].id == old);
            }
        }
        assert(!same_members(n, o)) by {
            assert(n[m as int].id != o[m as int].id);
        }
    }
    if !check_exactly_members(recipients, &members) {
        return Err(Reject::BadRecipients);
    }
    Ok(SpaceState { members, epoch: new_epoch, next_seq: s.next_seq + 1 })
}

/// What happens to an entry the rules refuse: its number is used up and
/// nothing else changes. Every device does the same, so all agree.
pub fn skip(s: &SpaceState) -> (r: Result<SpaceState, Reject>)
    requires
        wf(*s),
    ensures
        match r {
            Ok(t) => wf(t) && t.members@ == s.members@ && t.epoch == s.epoch && t.next_seq == s.next_seq + 1,
            Err(_) => true,
        },
{
    if s.next_seq == u64::MAX {
        return Err(Reject::Overflow);
    }
    let members = clone_members(&s.members);
    Ok(SpaceState { members, epoch: s.epoch, next_seq: s.next_seq + 1 })
}

/// Applies an entry, or skips it if the rules refuse it. Never fails on a
/// member's bad entry; only on running out of sequence numbers.
pub fn apply_or_skip(s: &SpaceState, step: &Step) -> (r: Result<(SpaceState, Option<Reject>), Reject>)
    requires
        wf(*s),
    ensures
        match r {
            Ok((t, None)) => wf(t) && t.next_seq == s.next_seq + 1,
            Ok((t, Some(_))) => wf(t) && t.members@ == s.members@ && t.epoch == s.epoch && t.next_seq == s.next_seq + 1,
            Err(_) => true,
        },
{
    match apply(s, step) {
        Ok(t) => Ok((t, None)),
        Err(e) => match skip(s) {
            Ok(t) => Ok((t, Some(e))),
            Err(o) => Err(o),
        },
    }
}

/// Applies a whole log, starting from its first entry.
pub fn replay(steps: &Vec<Step>) -> (r: Result<SpaceState, (usize, Reject)>)
    ensures
        match r {
            Ok(t) => wf(t) && steps.len() > 0 && t.next_seq == steps.len(),
            Err(_) => true,
        },
{
    if steps.len() == 0 {
        return Err((0, Reject::NotGenesis));
    }
    let mut s = match genesis(&steps[0]) {
        Ok(s) => s,
        Err(e) => return Err((0, e)),
    };
    let mut i: usize = 1;
    while i < steps.len()
        invariant
            1 <= i <= steps.len(),
            wf(s),
            s.next_seq == i,
        decreases steps.len() - i,
    {
        s = match apply(&s, &steps[i]) {
            Ok(t) => t,
            Err(e) => return Err((i, e)),
        };
        i = i + 1;
    }
    Ok(s)
}

} // verus!

#[cfg(test)]
mod tests;
