//! Sign-in history: where and when an account was used, sealed to the
//! account's own key.
//!
//! The server learns each sign-in's address as it happens (it has to, to
//! answer), writes one record, and seals it at once to the account's
//! current X-Wing key from the logged identity. From then on only the
//! account's devices can open it; the server keeps a readable copy only for
//! a short time, to block attackers (see the server's `history` module).
//!
//! What this protects: a copy of the database (a backup, a stolen disk)
//! shows when an account has records, at day precision, and how many, but
//! not the addresses, places, browsers or exact times. What it does not:
//! a server that is under an attacker's control while people sign in sees
//! those sign-ins, and may leave records out. The list is a report by the
//! server, not a proof.

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::crypto::{self, KemSecret};
use crate::fixed;

/// Bytes of a key id: the start of SHA-256 over the X-Wing public key, so
/// a device knows which of its current and older keys opens a record.
pub const KEY_ID_LEN: usize = 8;
/// Longest stored browser description and address list, so one record
/// stays small whatever a client sends.
pub const MAX_USER_AGENT: usize = 200;
pub const MAX_ORIGINS: usize = 10;
const MAX_PLACE_PART: usize = 80;
/// Records are sealed with this format version inside; a device that
/// meets a newer one shows it as "an event this app doesn't know yet".
pub const VERSION: u8 = 1;

const CONTEXT_LABEL: &str = "sealstone/v1/signin-history";

/// What happened. Append new kinds at the end (postcard numbers them).
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// Account created.
    SignUp,
    /// Signed in on one of the account's approved devices.
    SignIn,
    /// The right password from a browser that isn't an approved device: it
    /// can ask a device for approval, but opens nothing until approved.
    PasswordNewBrowser,
    /// A sign-in was started and never finished: usually a wrong password
    /// (OPAQUE finds that on the device, which then stops), sometimes a
    /// closed tab.
    SignInNotFinished,
    /// The password check itself failed at the server.
    SignInFailed,
    /// A signed-in browser typed the password again and it was wrong.
    ReauthFailed,
    /// More tries than are listed one by one: `count` tries between `at`
    /// and `until`, by address.
    ManyFailed,
    /// Someone proved they hold the recovery code.
    RecoveryCodeUsed,
    /// The account was recovered with the recovery code.
    Recovered,
    PasswordChanged,
    /// A browser asked the account's devices for approval.
    DeviceRequested,
    DeviceApproved,
    /// New account keys (for example after removing a device).
    KeysRotated,
    /// A session was signed out from another one.
    SessionEnded,
}

impl Kind {
    /// Tries that didn't get in: shown with a warning.
    pub fn is_failure(self) -> bool {
        matches!(self, Kind::SignInNotFinished | Kind::SignInFailed | Kind::ReauthFailed | Kind::ManyFailed)
    }
}

/// A rough place from the server's own IP database. Any part may be empty.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct Place {
    /// ISO 3166-1 alpha-2 code, e.g. "SA".
    pub country: String,
    pub region: String,
    pub city: String,
}

impl Place {
    pub fn is_empty(&self) -> bool {
        self.country.is_empty() && self.region.is_empty() && self.city.is_empty()
    }
    fn tidy(&mut self) {
        for s in [&mut self.country, &mut self.region, &mut self.city] {
            *s = clean(s, MAX_PLACE_PART);
        }
    }
}

/// Where a request came from.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct Origin {
    pub ip: String,
    pub place: Option<Place>,
    /// How many tries from this address (1 except in `ManyFailed`).
    pub count: u32,
}

/// One record, as sealed.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct Event {
    pub version: u8,
    pub kind: Kind,
    /// Unix seconds.
    pub at: u64,
    /// For `ManyFailed`: the last try. Otherwise equal to `at`.
    pub until: u64,
    /// Total tries (1 except in `ManyFailed`).
    pub count: u32,
    /// Usually one; `ManyFailed` lists the busiest addresses.
    pub from: Vec<Origin>,
    /// The browser's own description of itself (can be made up).
    pub user_agent: String,
    /// The session this made or acted from, so the app can offer to sign
    /// it out while it lasts.
    #[serde(with = "fixed::option")]
    pub session: Option<[u8; 16]>,
    #[serde(with = "fixed::option")]
    pub device: Option<[u8; 16]>,
}

/// Drops control characters and the invisible ones that reorder or hide
/// text (bidi overrides and isolates, zero-width marks), which a hostile
/// browser string or place database could use to make a line read wrong.
fn clean(s: &str, max: usize) -> String {
    let hidden = |c: char| matches!(c, '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}');
    s.chars().filter(|c| !c.is_control() && !hidden(*c)).take(max).collect()
}

impl Event {
    pub fn new(kind: Kind, at: u64) -> Self {
        Event { version: VERSION, kind, at, until: at, count: 1, from: Vec::new(), user_agent: String::new(), session: None, device: None }
    }

    /// Caps every free-text field, so a record's size is bounded.
    pub fn tidy(mut self) -> Self {
        self.user_agent = clean(&self.user_agent, MAX_USER_AGENT);
        self.from.truncate(MAX_ORIGINS);
        for o in &mut self.from {
            o.ip = clean(&o.ip, 45);
            if let Some(p) = &mut o.place {
                p.tidy();
                if p.is_empty() {
                    o.place = None;
                }
            }
        }
        self.until = self.until.max(self.at);
        self
    }
}

/// The key id for an X-Wing public key.
pub fn key_id(kem_pk: &[u8]) -> [u8; KEY_ID_LEN] {
    let h = crypto::sha256_parts("sealstone/v1/signin-history-key", &[kem_pk]);
    let mut out = [0u8; KEY_ID_LEN];
    out.copy_from_slice(&h[..KEY_ID_LEN]);
    out
}

/// Bound into every record: the account's name and this purpose, so a
/// record can't pass as one of another account's or as any other thing
/// sealed to the same key (device bundles, space keys).
fn context(username: &str) -> Vec<u8> {
    crypto::sha256_parts(CONTEXT_LABEL, &[username.as_bytes()]).to_vec()
}

/// Seals a record to the account key `kem_pk` (from its logged identity).
pub fn seal(kem_pk: &[u8], username: &str, event: &Event) -> Result<Vec<u8>, Error> {
    crypto::kem_seal(kem_pk, &fixed::encode(event), &context(username))
}

/// Opens a record with one of the account's keys.
pub fn open(secret: &KemSecret, username: &str, sealed: &[u8]) -> Result<Event, Error> {
    let plain = crypto::kem_open(secret, sealed, &context(username))?;
    // Version first: a newer format is reported as such, not as damage.
    if plain.first().is_some_and(|v| *v > VERSION) {
        return Err(Error::Malformed("newer sign-in record"));
    }
    fixed::decode(&plain).map_err(|_| Error::Malformed("sign-in record"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Event {
        let mut e = Event::new(Kind::SignIn, 1_767_225_600);
        e.from.push(Origin { ip: "203.0.113.7".into(), place: Some(Place { country: "SA".into(), region: "Riyadh".into(), city: "Riyadh".into() }), count: 1 });
        e.user_agent = "Mozilla/5.0".into();
        e.session = Some([3; 16]);
        e
    }

    #[test]
    fn seal_open_round_trip() {
        let k = KemSecret::generate();
        let e = sample();
        let s = seal(k.public(), "naif", &e).unwrap();
        assert_eq!(open(&k, "naif", &s).unwrap(), e);
    }

    #[test]
    fn bound_to_the_account_and_the_key() {
        let k = KemSecret::generate();
        let s = seal(k.public(), "naif", &sample()).unwrap();
        // Another account's name: refused (a row moved between accounts).
        assert!(open(&k, "other", &s).is_err());
        // Another key: refused.
        assert!(open(&KemSecret::generate(), "naif", &s).is_err());
        // Changed bytes: refused.
        let mut bad = s.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert!(open(&k, "naif", &bad).is_err());
    }

    #[test]
    fn not_openable_as_a_device_bundle() {
        // Same key, other purpose: the context differs, so it doesn't open.
        let k = KemSecret::generate();
        let s = seal(k.public(), "naif", &sample()).unwrap();
        assert!(crypto::kem_open(&k, &s, b"sealstone/v1/bundle").is_err());
    }

    #[test]
    fn tidy_caps_sizes() {
        let mut e = sample();
        e.user_agent = "x".repeat(5000);
        e.from = (0..50).map(|i| Origin { ip: format!("10.0.0.{i}\n"), place: Some(Place::default()), count: 1 }).collect();
        let e = e.tidy();
        assert_eq!(e.user_agent.len(), MAX_USER_AGENT);
        assert_eq!(e.from.len(), MAX_ORIGINS);
        assert!(e.from.iter().all(|o| !o.ip.contains('\n') && o.place.is_none()));
        let mut e = sample();
        e.user_agent = "a\u{202E}b\u{2066}c\u{200B}d".into();
        assert_eq!(e.tidy().user_agent, "abcd");
    }

    #[test]
    fn key_ids_differ_per_key() {
        assert_ne!(key_id(KemSecret::generate().public()), key_id(KemSecret::generate().public()));
    }
}
