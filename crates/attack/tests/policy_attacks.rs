//! Attacks on the space rules, run against the plain-Rust build of
//! `sealstone-policy` (the code that really ships, with Verus ghost code
//! erased). These tests are independent of the Verus proofs: if erasure or
//! a spec gap ever lets the shipped code differ from what we think was
//! proven, these catch it.

use proptest::prelude::*;
use sealstone_policy::{Action, Member, Reject, Role, SpaceState, Step, apply, genesis};

const IDS: u64 = 6;

fn role() -> impl Strategy<Value = Role> {
    prop_oneof![Just(Role::Owner), Just(Role::Editor), Just(Role::Viewer)]
}

fn ids(max: usize) -> impl Strategy<Value = Vec<u64>> {
    proptest::collection::vec(1..=IDS, 0..max)
}

/// Any action, with arbitrary (often wrong) parameters: an attacker's view.
fn action() -> impl Strategy<Value = Action> {
    prop_oneof![
        Just(Action::Create),
        (1..=IDS, role(), ids(3)).prop_map(|(member, role, recipients)| Action::AddMember { member, role, recipients }),
        (1..=IDS, role()).prop_map(|(member, role)| Action::SetRole { member, role }),
        (1..=IDS, 0u64..4, ids(7)).prop_map(|(member, new_epoch, recipients)| { Action::RemoveMember { member, new_epoch, recipients } }),
        (0u64..4, ids(7)).prop_map(|(new_epoch, recipients)| Action::Rekey { new_epoch, recipients }),
        (0u64..4).prop_map(|epoch| Action::Content { epoch }),
        (0u64..4).prop_map(|epoch| Action::Settings { epoch }),
        (1..=IDS, 1..=IDS, 0u64..4, ids(7), any::<bool>(), any::<bool>()).prop_map(|(old, new, new_epoch, recipients, successor, recovered)| {
            Action::ReplaceMember { old, new, new_epoch, recipients, successor, recovered }
        }),
    ]
}

fn role_of(s: &SpaceState, id: u64) -> Option<Role> {
    s.members.iter().find(|m| m.id == id).map(|m| m.role)
}

/// Makes a step more likely to be valid by filling in the right seq,
/// epoch and recipients some of the time, so runs get deep.
fn plausible(s: &SpaceState, author: u64, mut a: Action, fix: u8) -> Step {
    if fix & 1 == 1 {
        match &mut a {
            Action::RemoveMember { member, new_epoch, recipients } => {
                *new_epoch = s.epoch + 1;
                *recipients = s.members.iter().map(|m| m.id).filter(|id| id != member).collect();
            }
            Action::Rekey { new_epoch, recipients } => {
                *new_epoch = s.epoch + 1;
                *recipients = s.members.iter().map(|m| m.id).collect();
            }
            Action::AddMember { member, recipients, .. } => *recipients = vec![*member],
            Action::ReplaceMember { old, new, new_epoch, recipients, .. } => {
                *new_epoch = s.epoch + 1;
                *recipients = s.members.iter().map(|m| if m.id == *old { *new } else { m.id }).collect();
            }
            Action::Content { epoch } | Action::Settings { epoch } => *epoch = s.epoch,
            _ => {}
        }
    }
    let seq = if fix & 2 == 2 { s.next_seq } else { s.next_seq.wrapping_add(u64::from(fix >> 2) % 3).wrapping_sub(1) };
    Step { seq, author, action: a }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    /// Every accepted transition obeys the security rules, checked here in
    /// plain Rust, separately from the Verus `ensures` clause.
    #[test]
    fn random_logs_keep_the_rules(steps in proptest::collection::vec((1..=IDS, action(), any::<u8>()), 1..60)) {
        let mut s = genesis(&Step { seq: 0, author: 1, action: Action::Create }).unwrap();
        for (author, a, fix) in steps {
            let step = plausible(&s, author, a, fix);
            let Ok(t) = apply(&s, &step) else { continue };
            let author_role = role_of(&s, author);
            // Only members act, except a member's own new keys replacing them.
            let self_replace = matches!(&step.action, Action::ReplaceMember { new, .. } if *new == author);
            prop_assert!(author_role.is_some() || self_replace);
            // Unique ids and at least one owner.
            let mut seen: Vec<u64> = t.members.iter().map(|m| m.id).collect();
            seen.sort();
            seen.dedup();
            prop_assert_eq!(seen.len(), t.members.len());
            prop_assert!(t.members.iter().any(|m| m.role == Role::Owner));
            prop_assert_eq!(t.next_seq, s.next_seq + 1);
            prop_assert!(t.epoch == s.epoch || t.epoch == s.epoch + 1);
            let membership_changed = t.members != s.members;
            if (membership_changed || t.epoch != s.epoch) && !self_replace {
                prop_assert_eq!(author_role, Some(Role::Owner));
            }
            match &step.action {
                Action::Content { .. } => {
                    prop_assert!(author_role != Some(Role::Viewer));
                    prop_assert_eq!(&t.members, &s.members);
                }
                // Stronger than the Verus spec (finding SEAL-03): SetRole must
                // change exactly one member's role and nothing else.
                Action::SetRole { member, role } => {
                    let mut expect = s.members.clone();
                    for m in expect.iter_mut() {
                        if m.id == *member { m.role = *role; }
                    }
                    prop_assert_eq!(&t.members, &expect);
                }
                // Stronger than the Verus spec: removal keeps everyone else's
                // role and order.
                Action::RemoveMember { member, recipients, .. } => {
                    let expect: Vec<Member> = s.members.iter().copied().filter(|m| m.id != *member).collect();
                    prop_assert_eq!(&t.members, &expect);
                    let mut r = recipients.clone();
                    r.sort();
                    let mut e: Vec<u64> = expect.iter().map(|m| m.id).collect();
                    e.sort();
                    prop_assert_eq!(r, e);
                    prop_assert!(!recipients.contains(member));
                }
                Action::AddMember { member, role, .. } => {
                    let mut expect = s.members.clone();
                    expect.push(Member { id: *member, role: *role });
                    prop_assert_eq!(&t.members, &expect);
                }
                // Independent of the Verus spec: the old keys' place, role
                // and order go to the new keys, which weren't a member; a new
                // epoch goes to exactly the members after the swap.
                Action::ReplaceMember { old, new, new_epoch, recipients, successor, recovered } => {
                    // Only a proven later version of the same account.
                    prop_assert!(*successor);
                    // A recovered non-owner needs an owner to let them back in.
                    if *recovered && role_of(&s, *old) != Some(Role::Owner) {
                        prop_assert_eq!(author_role, Some(Role::Owner));
                    }
                    prop_assert!(role_of(&s, *new).is_none());
                    let expect: Vec<Member> = s.members.iter().map(|m| if m.id == *old { Member { id: *new, role: m.role } } else { *m }).collect();
                    prop_assert!(s.members.iter().any(|m| m.id == *old));
                    prop_assert_eq!(&t.members, &expect);
                    prop_assert_eq!(*new_epoch, s.epoch + 1);
                    prop_assert_eq!(t.epoch, s.epoch + 1);
                    let mut r = recipients.clone();
                    r.sort();
                    let mut e: Vec<u64> = expect.iter().map(|m| m.id).collect();
                    e.sort();
                    prop_assert_eq!(r, e);
                    prop_assert!(*new == author || author_role == Some(Role::Owner));
                }
                Action::Rekey { .. } | Action::Settings { .. } => prop_assert_eq!(&t.members, &s.members),
                Action::Create => prop_assert!(false, "Create accepted after genesis"),
            }
            s = t;
        }
    }

    /// A removed member can never act again, whatever they try, unless an
    /// owner re-adds them.
    #[test]
    fn removed_member_is_locked_out(tries in proptest::collection::vec((action(), any::<u8>()), 1..40)) {
        let s0 = genesis(&Step { seq: 0, author: 1, action: Action::Create }).unwrap();
        let s1 = apply(&s0, &Step { seq: 1, author: 1, action: Action::AddMember { member: 2, role: Role::Owner, recipients: vec![2] } }).unwrap();
        let s2 = apply(&s1, &Step { seq: 2, author: 1, action: Action::RemoveMember { member: 2, new_epoch: 1, recipients: vec![1] } }).unwrap();
        for (a, fix) in tries {
            // ReplaceMember naming the author's own keys is allowed by the
            // policy alone; see seal43 below.
            if matches!(a, Action::ReplaceMember { new: 2, successor: true, .. }) { continue; }
            let step = plausible(&s2, 2, a, fix);
            prop_assert!(apply(&s2, &step).is_err());
        }
    }
}

/// SEAL-43 (proof scope): the Verus-checked policy lets anyone whose keys
/// are `new` author a ReplaceMember of any member, an owner included, even
/// after being removed. What stops a removed member from taking the owner's
/// place is space.rs's identity-chain check (`new` must be a logged later
/// version of `old`'s own account), which is outside the proof.
#[test]
fn seal43_policy_alone_lets_a_removed_member_replace_the_owner() {
    let s0 = genesis(&Step { seq: 0, author: 1, action: Action::Create }).unwrap();
    let s1 = apply(&s0, &Step { seq: 1, author: 1, action: Action::AddMember { member: 2, role: Role::Viewer, recipients: vec![2] } }).unwrap();
    let s2 = apply(&s1, &Step { seq: 2, author: 1, action: Action::RemoveMember { member: 2, new_epoch: 1, recipients: vec![1] } }).unwrap();
    let r = apply(
        &s2,
        &Step { seq: 3, author: 2, action: Action::ReplaceMember { old: 1, new: 2, new_epoch: 2, recipients: vec![2], successor: false, recovered: false } },
    );
    assert!(r.is_err(), "the removed viewer became the owner: {:?}", r.map(|t| t.members));
}

/// DESIGN.md section 6 says an entry that breaks the rules is "skipped
/// deterministically" and later entries still apply. The policy has no
/// skip transition: after a rejected entry, `next_seq` does not advance, so
/// every later entry fails with `BadSeq`. One bad entry (which any member,
/// including a viewer, can append, because the server cannot read bodies)
/// would freeze the space for everyone. Either the policy needs a proven
/// `skip(s) -> s'` that advances `next_seq`, or the design must say a
/// rejected entry stops the space.
#[test]
fn rejected_entry_is_skipped_and_later_entries_apply() {
    let s0 = genesis(&Step { seq: 0, author: 1, action: Action::Create }).unwrap();
    let s1 = apply(&s0, &Step { seq: 1, author: 1, action: Action::AddMember { member: 2, role: Role::Viewer, recipients: vec![2] } }).unwrap();
    // seq 2: the viewer writes content. Rejected.
    assert_eq!(apply(&s1, &Step { seq: 2, author: 2, action: Action::Content { epoch: 0 } }), Err(Reject::NotWriter));
    let (s2, why) = sealstone_policy::apply_or_skip(&s1, &Step { seq: 2, author: 2, action: Action::Content { epoch: 0 } }).unwrap();
    assert_eq!(why, Some(Reject::NotWriter));
    assert_eq!((&s2.members, s2.epoch), (&s1.members, s1.epoch));
    // seq 3: the owner writes content. Under "skip" semantics this applies.
    let r = apply(&s2, &Step { seq: 3, author: 1, action: Action::Content { epoch: 0 } });
    assert!(r.is_ok(), "owner's entry after a skipped one was rejected: {r:?}");
}
