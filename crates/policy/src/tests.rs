use super::*;
use alloc::vec;

const OWNER: u64 = 1;
const ALICE: u64 = 2;
const BOB: u64 = 3;
const EVE: u64 = 9;

fn st(seq: u64, author: u64, action: Action) -> Step {
    Step { seq, author, action }
}

fn created() -> SpaceState {
    genesis(&st(0, OWNER, Action::Create)).unwrap()
}

fn with_alice_editor() -> SpaceState {
    let s = created();
    apply(&s, &st(1, OWNER, Action::AddMember { member: ALICE, role: Role::Editor, recipients: vec![ALICE] })).unwrap()
}

#[test]
fn genesis_needs_create_at_zero() {
    assert_eq!(genesis(&st(1, OWNER, Action::Create)), Err(Reject::BadSeq));
    assert_eq!(genesis(&st(0, OWNER, Action::Content { epoch: 0 })), Err(Reject::NotGenesis));
    let s = created();
    assert_eq!(s.members, vec![Member { id: OWNER, role: Role::Owner }]);
    assert_eq!((s.epoch, s.next_seq), (0, 1));
}

#[test]
fn only_owner_adds_and_recipient_must_be_new_member() {
    let s = with_alice_editor();
    assert_eq!(
        apply(&s, &st(2, ALICE, Action::AddMember { member: BOB, role: Role::Viewer, recipients: vec![BOB] })),
        Err(Reject::NotOwner)
    );
    assert_eq!(
        apply(&s, &st(2, OWNER, Action::AddMember { member: BOB, role: Role::Viewer, recipients: vec![EVE] })),
        Err(Reject::BadRecipients)
    );
    assert_eq!(
        apply(&s, &st(2, OWNER, Action::AddMember { member: BOB, role: Role::Viewer, recipients: vec![BOB, EVE] })),
        Err(Reject::BadRecipients)
    );
    assert_eq!(
        apply(&s, &st(2, OWNER, Action::AddMember { member: ALICE, role: Role::Viewer, recipients: vec![ALICE] })),
        Err(Reject::MemberExists)
    );
}

#[test]
fn outsiders_and_wrong_seq_rejected() {
    let s = with_alice_editor();
    assert_eq!(apply(&s, &st(2, EVE, Action::Content { epoch: 0 })), Err(Reject::NotMember));
    assert_eq!(apply(&s, &st(5, ALICE, Action::Content { epoch: 0 })), Err(Reject::BadSeq));
    assert_eq!(apply(&s, &st(1, ALICE, Action::Content { epoch: 0 })), Err(Reject::BadSeq));
    assert_eq!(apply(&s, &st(2, OWNER, Action::Create)), Err(Reject::NotGenesis));
}

#[test]
fn viewers_cannot_write_editors_can() {
    let s = with_alice_editor();
    let s = apply(&s, &st(2, OWNER, Action::AddMember { member: BOB, role: Role::Viewer, recipients: vec![BOB] })).unwrap();
    assert_eq!(apply(&s, &st(3, BOB, Action::Content { epoch: 0 })), Err(Reject::NotWriter));
    assert!(apply(&s, &st(3, ALICE, Action::Content { epoch: 0 })).is_ok());
    assert_eq!(apply(&s, &st(3, ALICE, Action::Content { epoch: 1 })), Err(Reject::BadEpoch));
    assert_eq!(apply(&s, &st(3, ALICE, Action::Settings { epoch: 0 })), Err(Reject::NotOwner));
}

#[test]
fn removal_rekeys_to_exactly_the_rest() {
    let s = with_alice_editor();
    let s = apply(&s, &st(2, OWNER, Action::AddMember { member: BOB, role: Role::Viewer, recipients: vec![BOB] })).unwrap();
    // The removed member may not receive the new key.
    assert_eq!(
        apply(&s, &st(3, OWNER, Action::RemoveMember { member: BOB, new_epoch: 1, recipients: vec![OWNER, ALICE, BOB] })),
        Err(Reject::BadRecipients)
    );
    // Nobody remaining may be left out, and nobody may appear twice.
    assert_eq!(
        apply(&s, &st(3, OWNER, Action::RemoveMember { member: BOB, new_epoch: 1, recipients: vec![OWNER] })),
        Err(Reject::BadRecipients)
    );
    assert_eq!(
        apply(&s, &st(3, OWNER, Action::RemoveMember { member: BOB, new_epoch: 1, recipients: vec![OWNER, OWNER] })),
        Err(Reject::BadRecipients)
    );
    assert_eq!(
        apply(&s, &st(3, OWNER, Action::RemoveMember { member: BOB, new_epoch: 2, recipients: vec![ALICE, OWNER] })),
        Err(Reject::BadEpoch)
    );
    let t = apply(&s, &st(3, OWNER, Action::RemoveMember { member: BOB, new_epoch: 1, recipients: vec![ALICE, OWNER] })).unwrap();
    assert_eq!(t.epoch, 1);
    assert!(t.members.iter().all(|m| m.id != BOB));
    // Bob is out; old-epoch content is refused.
    assert_eq!(apply(&t, &st(4, BOB, Action::Content { epoch: 1 })), Err(Reject::NotMember));
    assert_eq!(apply(&t, &st(4, ALICE, Action::Content { epoch: 0 })), Err(Reject::BadEpoch));
}

#[test]
fn no_self_removal_and_last_owner_kept() {
    let s = with_alice_editor();
    assert_eq!(
        apply(&s, &st(2, OWNER, Action::RemoveMember { member: OWNER, new_epoch: 1, recipients: vec![ALICE] })),
        Err(Reject::SelfRemoval)
    );
    assert_eq!(apply(&s, &st(2, OWNER, Action::SetRole { member: OWNER, role: Role::Editor })), Err(Reject::LastOwner));
    let s = apply(&s, &st(2, OWNER, Action::SetRole { member: ALICE, role: Role::Owner })).unwrap();
    let s = apply(&s, &st(3, OWNER, Action::SetRole { member: OWNER, role: Role::Viewer })).unwrap();
    // The former owner can no longer manage.
    assert_eq!(apply(&s, &st(4, OWNER, Action::Rekey { new_epoch: 1, recipients: vec![OWNER, ALICE] })), Err(Reject::NotOwner));
    let s = apply(&s, &st(4, ALICE, Action::Rekey { new_epoch: 1, recipients: vec![OWNER, ALICE] })).unwrap();
    assert_eq!(s.epoch, 1);
}

#[test]
fn replay_reports_first_bad_entry() {
    let log = vec![
        st(0, OWNER, Action::Create),
        st(1, OWNER, Action::AddMember { member: ALICE, role: Role::Viewer, recipients: vec![ALICE] }),
        st(2, ALICE, Action::Content { epoch: 0 }),
    ];
    assert_eq!(replay(&log), Err((2, Reject::NotWriter)));
    assert!(replay(&log[..2].to_vec()).is_ok());
}
