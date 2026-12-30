//! The space rules, driven by arbitrary entries. Checks the invariants on
//! the shipped (Verus-erased) code, independently of the proofs.
#![no_main]
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use sealstone_policy::{Action, Role, Step, apply, genesis};

#[derive(Arbitrary, Debug, Clone, Copy)]
enum R { O, E, V }

#[derive(Arbitrary, Debug)]
enum A {
    Create,
    Add(u8, R, Vec<u8>),
    Set(u8, R),
    Remove(u8, u8, Vec<u8>),
    Rekey(u8, Vec<u8>),
    Content(u8),
    Settings(u8),
}

fn role(r: R) -> Role {
    match r { R::O => Role::Owner, R::E => Role::Editor, R::V => Role::Viewer }
}

fuzz_target!(|steps: Vec<(u8, u8, A)>| {
    let Ok(mut s) = genesis(&Step { seq: 0, author: 1, action: Action::Create }) else { return };
    for (author, seq_off, a) in steps {
        let ids = |v: &Vec<u8>| v.iter().map(|x| u64::from(x % 8)).collect::<Vec<_>>();
        let e = |x: u8| s.epoch.wrapping_add(u64::from(x % 3)).wrapping_sub(1);
        let action = match &a {
            A::Create => Action::Create,
            A::Add(m, r, rc) => Action::AddMember { member: u64::from(m % 8), role: role(*r), recipients: ids(rc) },
            A::Set(m, r) => Action::SetRole { member: u64::from(m % 8), role: role(*r) },
            A::Remove(m, ep, rc) => Action::RemoveMember { member: u64::from(m % 8), new_epoch: e(*ep), recipients: ids(rc) },
            A::Rekey(ep, rc) => Action::Rekey { new_epoch: e(*ep), recipients: ids(rc) },
            A::Content(ep) => Action::Content { epoch: e(*ep) },
            A::Settings(ep) => Action::Settings { epoch: e(*ep) },
        };
        let step = Step { seq: s.next_seq.wrapping_add(u64::from(seq_off % 2)), author: u64::from(author % 8), action };
        if let Ok(t) = apply(&s, &step) {
            let before = s.members.iter().find(|m| m.id == step.author).map(|m| m.role);
            assert!(before.is_some(), "non-member acted");
            assert!(t.members.iter().any(|m| m.role == Role::Owner), "no owner left");
            let mut ids: Vec<u64> = t.members.iter().map(|m| m.id).collect();
            ids.sort();
            ids.dedup();
            assert_eq!(ids.len(), t.members.len(), "duplicate member");
            if t.members != s.members || t.epoch != s.epoch {
                assert_eq!(before, Some(Role::Owner), "non-owner changed membership or keys");
            }
            if matches!(step.action, Action::Content { .. }) {
                assert_ne!(before, Some(Role::Viewer), "viewer wrote");
            }
            if let Action::RemoveMember { member, recipients, .. } = &step.action {
                assert!(!recipients.contains(member), "removed member got the new key");
            }
            s = t;
        }
    }
});
