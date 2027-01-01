//! What the page and the key-holding worker say to each other. Only
//! display data crosses this line: names, sizes, roles, verification
//! results. Keys and the unlock material never do.

use serde::{Deserialize, Serialize};

pub type Id = String;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub username: String,
    /// 60 digits from the account's published identity, grouped by the screens.
    pub safety_number: String,
}

/// A signed-in browser or device of this account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub id: Id,
    pub label: String,
    /// Seconds since the Unix epoch; the page formats them.
    pub started: u64,
    pub last_seen: u64,
    pub this_one: bool,
}

/// What a sign-in history record is about (see `sealstone_core::history`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SigninKind {
    SignUp,
    SignIn,
    PasswordNewBrowser,
    SignInNotFinished,
    SignInFailed,
    ReauthFailed,
    ManyFailed,
    RecoveryCodeUsed,
    Recovered,
    PasswordChanged,
    DeviceRequested,
    DeviceApproved,
    KeysRotated,
    SessionEnded,
    /// Sealed to a key this browser doesn't hold any more, or a kind this
    /// app doesn't know yet.
    Unreadable,
}

impl SigninKind {
    pub fn is_failure(self) -> bool {
        matches!(self, SigninKind::SignInNotFinished | SigninKind::SignInFailed | SigninKind::ReauthFailed | SigninKind::ManyFailed)
    }
}

/// Where a request came from: the address and the server's rough place.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigninFrom {
    pub ip: String,
    /// ISO country code, region, city (any may be empty).
    pub country: String,
    pub region: String,
    pub city: String,
    pub count: u32,
}

/// One record of the sign-in history, opened in the worker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigninRecord {
    pub id: u64,
    pub kind: SigninKind,
    pub at: u64,
    pub until: u64,
    pub count: u32,
    pub from: Vec<SigninFrom>,
    pub user_agent: String,
    /// The session it made or came from, hex, to offer "Sign out".
    pub session: Option<Id>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigninPage {
    pub records: Vec<SigninRecord>,
    pub more: bool,
    pub keep_days: u32,
    pub place_source: String,
}

/// A person's identity as proven by the transparency log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Person {
    pub username: String,
    pub safety_number: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    Owner,
    Editor,
    Viewer,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub username: String,
    pub safety_number: String,
    pub role: Role,
    pub you: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Space {
    pub id: Id,
    pub name: String,
    pub personal: bool,
    pub your_role: Role,
    pub member_count: usize,
    /// The space failed its security checks: shown, but marked, and never opened as if fine.
    #[serde(default)]
    pub broken: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ItemKind {
    Folder,
    File { size: u64, mime: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub id: Id,
    pub space: Id,
    pub name: String,
    pub kind: ItemKind,
    /// Seconds since the Unix epoch, 0 if unknown.
    pub modified: u64,
    pub modified_by: String,
    /// Set when the item is shared (it is the top of a space of its own,
    /// or a whole shared space).
    #[serde(default)]
    pub shared: Option<Shared>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shared {
    /// People in it other than you.
    pub people: usize,
    /// Who shared it (made its space).
    pub by: String,
    /// Your role in it.
    pub role: Role,
    /// Its space failed its checks: shown, marked, never opened as fine.
    pub broken: bool,
}

impl Item {
    pub fn is_folder(&self) -> bool {
        matches!(self.kind, ItemKind::Folder)
    }
}

/// Where a folder sits, from the space root down.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Crumb {
    pub id: Option<Id>,
    pub name: String,
    /// The space this step is in, when it isn't the page's own (a shared
    /// folder's path starts in My files).
    #[serde(default)]
    pub space: Option<Id>,
    /// The step is "Shared with me".
    #[serde(default)]
    pub shared_root: bool,
}

/// What the core last checked about the space's signed history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Integrity {
    pub ok: bool,
    pub witnesses_signed: u32,
    pub witnesses_total: u32,
    /// When the witnesses last confirmed the log (seconds since epoch).
    pub checked: u64,
    /// Recent changes the witnesses haven't confirmed yet.
    pub pending: u64,
    /// Entries the core refused while replaying (bad signature, not
    /// allowed by the space rules, or unreadable). They are left out of
    /// the view; the screens say so.
    pub refused: Vec<Refused>,
    /// One witness working with the server could hide changes: this
    /// deployment's trust policy has no second auditor to catch it.
    #[serde(default)]
    pub single_witness: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refused {
    pub seq: u64,
    pub author: String,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum ClientError {
    #[error("wrong username or password")]
    BadCredentials,
    #[error("this username is taken")]
    UsernameTaken,
    #[error("usernames use lower-case letters, digits, dots, dashes and underscores")]
    BadUsername,
    #[error("nobody uses this username")]
    UnknownPerson,
    #[error("this person's key could not be proven")]
    KeyNotProven,
    #[error("that recovery code doesn't match this account")]
    BadCode,
    #[error("an item with this name is already here")]
    NameTaken,
    #[error("you don't have permission to do that")]
    NotAllowed,
    #[error("the server's history doesn't check out")]
    IntegrityFailure,
    #[error("can't reach the server")]
    Offline,
    #[error("{0}'s security keys changed")]
    KeyChanged(String),
    /// The account's keys changed on another device (or by recovery, when
    /// true): this browser must sign in again.
    #[error("the account changed on another device")]
    AccountChanged(bool),
    #[error("your session has ended")]
    SignedOut,
    #[error("an invite code is needed")]
    InviteNeeded,
    /// What this browser remembered about the server contradicts what the
    /// server shows now: a rollback or a swapped key. Never retried.
    #[error("the server's history contradicts what this browser saw before")]
    TrustConflict,
    /// The server published different keys for the signed-in person: it may
    /// be impersonating them.
    #[error("the server showed other keys for this account")]
    Impersonation,
    /// Refused by the core's rules or the server, with a stable code. The
    /// message is the core's own compiled-in English text, or empty when
    /// the refusal came from the server (whose words are never shown).
    #[error("{message}")]
    Refused { code: String, message: String },
    /// The person stopped this upload or download.
    #[error("cancelled")]
    Cancelled,
    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, ClientError>;

/// A device holding this account's keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub id: Id,
    pub name: String,
    pub added: u64,
    pub last_seen: u64,
    pub this_one: bool,
    /// Added by another of your devices since this browser signed in.
    pub new_here: bool,
}

/// A new browser asking for this account's keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRequest {
    pub id: Id,
    pub name: String,
    pub asked: u64,
    pub expires: u64,
}

/// What signing in led to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignedIn {
    Ready(Account),
    /// The password was right, but this browser holds no keys yet.
    NeedsApproval {
        username: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Cmd {
    Current,
    Signup {
        username: String,
        password: String,
        invite: Option<String>,
    },
    /// Checks one group of the recovery code just shown (1-based).
    ConfirmCode {
        group: u8,
        typed: String,
    },
    Login {
        username: String,
        password: String,
    },
    /// On a browser waiting for approval: ask, and get the code to show.
    RequestDevice,
    /// On a browser waiting for approval: has another device said yes?
    PollDevice,
    CancelPending,
    /// `keep_devices`: the other signed-in devices keep working. If the
    /// recovery is because a device was lost or stolen, they shouldn't.
    Recover {
        username: String,
        code: String,
        new_password: String,
        keep_devices: bool,
    },
    /// `forget` also deletes this browser's device keys.
    Logout {
        forget: bool,
    },
    Devices,
    /// Removing a device makes new account keys, so it needs the password.
    RemoveDevice {
        id: Id,
        password: String,
    },
    /// New account keys, removing nothing.
    RotateKeys {
        password: String,
    },
    /// Contacts whose keys changed since you last looked.
    KeyChanges,
    ClearKeyChanges,
    ClearLostSpaces,
    /// Members who used their recovery code, held out of your spaces until
    /// you check their new safety number.
    Held,
    LetBackIn {
        space: Id,
        old: Id,
    },
    /// Counts for the banner: key changes, held members, new devices.
    Notices,
    DeviceRequests,
    /// Approves the request whose code matches what the person typed.
    ApproveDevice {
        id: Id,
        code: String,
    },
    Sessions,
    EndSession {
        id: Id,
    },
    /// A page of the sign-in history, older than record `before`.
    SigninHistory {
        before: Option<u64>,
    },
    NewRecoveryCode {
        password: String,
        current_code: String,
    },
    ChangePassword {
        old: String,
        new: String,
    },
    FindPerson {
        username: String,
    },
    /// Strength of a password being typed (0 to 4) and whether it's accepted.
    CheckPassword {
        password: String,
        username: String,
    },
    Spaces,
    CreateSpace {
        name: String,
    },
    /// Items others shared with you: `Reply::Items`.
    SharedWithMe,
    /// Shares an item of your own files with someone: it gets a space of
    /// its own behind the scenes and stays where it is. Answers with that
    /// space (`Reply::Space`); more people are added with `AddMember`.
    ShareItem {
        space: Id,
        node: Id,
        username: String,
        role: Role,
    },
    List {
        space: Id,
        folder: Option<Id>,
    },
    Path {
        space: Id,
        folder: Option<Id>,
    },
    NewFolder {
        space: Id,
        parent: Option<Id>,
        name: String,
    },
    /// The file itself travels next to the message, as a browser File.
    /// Transfers run beside the one-at-a-time queue (only their start and
    /// end take a turn), so the rest of the app keeps working meanwhile.
    /// `ticket` names the transfer for `Cancel`; 0 means none.
    Upload {
        space: Id,
        parent: Option<Id>,
        name: String,
        mime: String,
        modified: u64,
        ticket: u32,
    },
    /// Answered with `Reply::Bytes` and the checked file as a Blob. With
    /// a MessagePort next to the message (the download service worker's
    /// end), the checked chunks go there one at a time as it asks for them
    /// instead, and the answer is `Reply::Done`.
    Download {
        space: Id,
        node: Id,
        ticket: u32,
    },
    /// What a zip of these items (files, and folders with everything in
    /// them) would hold: `Reply::ZipPlan`.
    ZipPlan {
        space: Id,
        nodes: Vec<Id>,
    },
    /// The items as one zip, like `Download` (a Blob, or streamed to the
    /// port next to the message). Every file is checked as in `Download`.
    DownloadZip {
        space: Id,
        nodes: Vec<Id>,
        ticket: u32,
    },
    /// Stops a transfer: its requests are aborted and it answers Cancelled.
    /// Handled at once, never queued.
    Cancel {
        ticket: u32,
    },
    Rename {
        space: Id,
        node: Id,
        name: String,
    },
    Move {
        space: Id,
        node: Id,
        folder: Option<Id>,
    },
    Trash {
        space: Id,
        node: Id,
    },
    /// Items in the space's trash (trashed, with no trashed parent).
    Trashed {
        space: Id,
    },
    Restore {
        space: Id,
        node: Id,
    },
    /// Deletes a trashed item for good.
    Purge {
        space: Id,
        node: Id,
    },
    /// The folder with this name under `parent`, made if missing.
    EnsureFolder {
        space: Id,
        parent: Option<Id>,
        name: String,
    },
    Integrity {
        space: Id,
    },
    Members {
        space: Id,
    },
    AddMember {
        space: Id,
        username: String,
        role: Role,
    },
    ChangeRole {
        space: Id,
        username: String,
        role: Role,
    },
    RemoveMember {
        space: Id,
        username: String,
    },
}

/// A contact's keys changed: show both safety numbers so the person can check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyChange {
    pub username: String,
    pub old_safety_number: String,
    pub new_safety_number: String,
    pub by_recovery: bool,
}

/// A member who used their recovery code: they stay in the space with their
/// old keys, and can't read anything new until an owner lets them back in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    pub space: Id,
    pub space_name: String,
    pub username: String,
    pub old: Id,
    pub new_safety_number: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notices {
    pub key_changes: usize,
    pub held: usize,
    pub new_devices: usize,
    /// The first person in each list, for a one-person banner.
    pub first_changed: Option<String>,
    pub first_held: Option<String>,
    /// Spaces this browser could open that the server no longer lists
    /// (removed, or withheld), not yet dismissed; and the first one's name.
    #[serde(default)]
    pub lost_spaces: usize,
    #[serde(default)]
    pub first_lost: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Reply {
    Done,
    Account(Option<Account>),
    SignedIn(SignedIn),
    /// The account, and the recovery code to show once, with the group the
    /// person must type back.
    AccountAndCode(Account, String, u8),
    Confirmed(bool),
    ApprovalCode {
        code: String,
        expires: u64,
    },
    Devices(Vec<Device>),
    DeviceRequests(Vec<DeviceRequest>),
    CodeToConfirm(String, u8),
    KeyChanges(Vec<KeyChange>),
    Held(Vec<Held>),
    Notices(Notices),
    Sessions(Vec<Session>),
    SigninHistory(SigninPage),
    Person(Person),
    Strength {
        score: u8,
        ok: bool,
    },
    Spaces(Vec<Space>),
    Space(Space),
    Items(Vec<Item>),
    Path(Vec<Crumb>),
    Item(Item),
    /// Decrypted bytes travel next to the message, as a transferred buffer.
    Bytes,
    /// Files in the zip, and its exact size in bytes.
    ZipPlan {
        files: u64,
        size: u64,
    },
    Integrity(Integrity),
    Members(Vec<Member>),
}

/// Worker to page.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Event {
    /// The worker has loaded and is listening.
    Ready,
    Answer {
        id: u32,
        result: Result<Reply>,
    },
    Progress {
        id: u32,
        done: f64,
    },
    /// The server said something changed: a space (None: the list of
    /// spaces). The worker has already fetched and checked it.
    Changed {
        space: Option<Id>,
    },
}

/// Page to worker.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Request {
    pub id: u32,
    pub cmd: Cmd,
}

pub fn encode<T: Serialize>(v: &T) -> Vec<u8> {
    postcard::to_allocvec(v).expect("encodable")
}

pub fn decode<T: for<'a> Deserialize<'a>>(b: &[u8]) -> Option<T> {
    postcard::from_bytes(b).ok()
}
