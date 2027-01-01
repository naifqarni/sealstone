//! In-memory stand-in for the core, used to build and test the screens.
//! It does no cryptography and must never be shipped: the release build
//! leaves it out (see the `fake` feature in Cargo.toml).

use super::*;
use async_trait::async_trait;
use std::cell::RefCell;
use std::collections::BTreeMap;

#[derive(Clone)]
struct Node {
    item: Item,
    parent: Option<Id>,
    bytes: Vec<u8>,
    trashed: bool,
    /// In My files: stands for a shared item (`item.space`, `item.id`).
    link: bool,
}

struct SpaceRec {
    space: Space,
    members: Vec<(String, Role)>,
    nodes: BTreeMap<Id, Node>,
}

struct Acct {
    password: String,
    recovery: String,
    safety: String,
}

#[derive(Default)]
struct State {
    accounts: BTreeMap<String, Acct>,
    me: Option<String>,
    spaces: Vec<SpaceRec>,
    next: u64,
    sessions: Vec<Session>,
    last_code: Option<String>,
    pending: Option<(String, u32)>,
}

#[derive(Default)]
pub struct FakeClient {
    st: RefCell<State>,
    /// Milliseconds each call waits, so loading states can be seen.
    pub latency: u32,
}

fn now() -> u64 {
    (js_sys::Date::now() / 1000.0) as u64
}

fn digits(seed: &str) -> String {
    // Stable fake safety number: 60 digits from the username.
    let mut h: u64 = 1469598103934665603;
    let mut out = String::new();
    while out.len() < 60 {
        for b in seed.bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(1099511628211);
        }
        out.push_str(&format!("{:05}", h % 100000));
    }
    out.truncate(60);
    // Same shape as the core's: 12 groups of 5, space separated.
    out.as_bytes().chunks(5).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join(" ")
}

fn recovery_code(n: u64) -> String {
    const ALPHA: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut x = n.wrapping_mul(0x9E3779B97F4A7C15) ^ 0xA5A5_5A5A_1234_5678;
    let mut s = String::new();
    for i in 0..32 {
        if i > 0 && i % 4 == 0 {
            s.push('-');
        }
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        s.push(ALPHA[(x % 32) as usize] as char);
    }
    s
}

pub fn normalize_code(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        })
        .collect()
}

pub fn check_username(u: &str) -> Result<()> {
    let b = u.as_bytes();
    let ok = (3..=32).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(c))
        && (b[b.len() - 1].is_ascii_lowercase() || b[b.len() - 1].is_ascii_digit());
    if ok { Ok(()) } else { Err(ClientError::BadUsername) }
}

impl FakeClient {
    fn check_password_of_me(&self, password: &str) -> Result<()> {
        let me = self.me()?;
        let st = self.st.borrow();
        if st.accounts.get(&me).map(|a| a.password.as_str()) == Some(password) { Ok(()) } else { Err(ClientError::BadCredentials) }
    }

    pub fn new() -> Self {
        Self { latency: 120, ..Default::default() }
    }

    async fn wait(&self) {
        if self.latency > 0 {
            gloo_timers::future::TimeoutFuture::new(self.latency).await;
        }
    }

    fn id(&self) -> Id {
        let mut st = self.st.borrow_mut();
        st.next += 1;
        format!("n{}", st.next)
    }

    fn me(&self) -> Result<String> {
        self.st.borrow().me.clone().ok_or(ClientError::NotAllowed)
    }

    fn role(&self, space: &str) -> Result<Role> {
        let me = self.me()?;
        let st = self.st.borrow();
        let s = st.spaces.iter().find(|s| s.space.id == space).ok_or(ClientError::NotAllowed)?;
        s.members.iter().find(|(u, _)| *u == me).map(|(_, r)| *r).ok_or(ClientError::NotAllowed)
    }

    fn can_write(&self, space: &str) -> Result<()> {
        match self.role(space)? {
            Role::Viewer => Err(ClientError::NotAllowed),
            _ => Ok(()),
        }
    }

    fn with_space<R>(&self, space: &str, f: impl FnOnce(&mut SpaceRec) -> R) -> Result<R> {
        let mut st = self.st.borrow_mut();
        let s = st.spaces.iter_mut().find(|s| s.space.id == space).ok_or(ClientError::NotAllowed)?;
        Ok(f(s))
    }

    fn make_account(&self, username: &str, password: &str) -> (Account, String) {
        let n = {
            let mut st = self.st.borrow_mut();
            st.next += 1;
            st.next
        };
        let code = recovery_code(n);
        let safety = digits(username);
        let sid = self.id();
        let mut st = self.st.borrow_mut();
        st.accounts.insert(username.into(), Acct { password: password.into(), recovery: normalize_code(&code), safety: safety.clone() });
        st.spaces.push(SpaceRec {
            space: Space { id: sid, name: "My files".into(), personal: true, your_role: Role::Owner, member_count: 1, broken: false },
            members: vec![(username.into(), Role::Owner)],
            nodes: BTreeMap::new(),
        });
        (Account { username: username.into(), safety_number: safety }, code)
    }

    fn start_session(&self, username: &str) {
        let mut st = self.st.borrow_mut();
        st.me = Some(username.into());
        st.sessions = vec![
            Session { id: "s1".into(), label: "This browser".into(), started: now(), last_seen: now(), this_one: true },
            Session { id: "s2".into(), label: "Firefox on Linux".into(), started: now() - 86_400, last_seen: now() - 7_200, this_one: false },
        ];
    }

    /// Adds a second person, for trying out sharing.
    pub fn seed_person(&self, username: &str, password: &str) {
        let me = self.st.borrow_mut().me.take();
        self.make_account(username, password);
        self.st.borrow_mut().me = me;
    }
}

#[async_trait(?Send)]
impl DriveClient for FakeClient {
    async fn current(&self) -> Option<Account> {
        let st = self.st.borrow();
        let me = st.me.as_ref()?;
        let a = st.accounts.get(me)?;
        Some(Account { username: me.clone(), safety_number: a.safety.clone() })
    }

    async fn create_account(&self, username: &str, password: &str, _invite: Option<&str>) -> Result<(Account, String, u8)> {
        self.wait().await;
        check_username(username)?;
        if self.st.borrow().accounts.contains_key(username) {
            return Err(ClientError::UsernameTaken);
        }
        let (a, c) = self.make_account(username, password);
        self.start_session(username);
        self.st.borrow_mut().last_code = Some(c.clone());
        Ok((a, c, 3))
    }

    async fn confirm_code(&self, group: u8, typed: &str) -> bool {
        let st = self.st.borrow();
        let Some(c) = st.last_code.as_ref() else { return false };
        c.split('-').nth(group as usize - 1).is_some_and(|g| normalize_code(g) == normalize_code(typed))
    }

    async fn sign_in(&self, username: &str, password: &str) -> Result<SignedIn> {
        self.wait().await;
        let ok = self.st.borrow().accounts.get(username).is_some_and(|a| a.password == password);
        if !ok {
            return Err(ClientError::BadCredentials);
        }
        if username.starts_with("new") {
            self.st.borrow_mut().pending = Some((username.to_string(), 0));
            return Ok(SignedIn::NeedsApproval { username: username.into() });
        }
        self.start_session(username);
        Ok(SignedIn::Ready(self.current().await.unwrap()))
    }

    async fn request_device(&self) -> Result<(String, u64)> {
        self.wait().await;
        Ok(("7QK4-M2XD-9HBT-WC3N-ZR6P-JF8V-KA".into(), now() + 600))
    }

    async fn poll_device(&self) -> Result<Option<Account>> {
        let user = {
            let mut st = self.st.borrow_mut();
            let Some((u, n)) = st.pending.as_mut() else { return Err(ClientError::SignedOut) };
            *n += 1;
            if *n < 4 {
                return Ok(None);
            }
            u.clone()
        };
        self.st.borrow_mut().pending = None;
        self.start_session(&user);
        Ok(self.current().await)
    }

    async fn cancel_pending(&self) {
        self.st.borrow_mut().pending = None;
    }

    async fn devices(&self) -> Result<Vec<Device>> {
        self.wait().await;
        Ok(vec![
            Device { id: "d1".into(), name: "Chrome · Linux".into(), added: now() - 3600, last_seen: now(), this_one: true, new_here: false },
            Device { id: "d2".into(), name: "Safari · iPhone".into(), added: now() - 86_400 * 9, last_seen: now() - 86_400, this_one: false, new_here: false },
        ])
    }

    async fn remove_device(&self, _id: &str, password: &str) -> Result<()> {
        self.wait().await;
        self.check_password_of_me(password)
    }

    async fn rotate_keys(&self, password: &str) -> Result<()> {
        self.wait().await;
        self.check_password_of_me(password)
    }

    async fn key_changes(&self) -> Result<Vec<KeyChange>> {
        Ok(vec![])
    }

    async fn clear_key_changes(&self) {}

    async fn clear_lost_spaces(&self) {}

    async fn held(&self) -> Result<Vec<Held>> {
        Ok(vec![])
    }

    async fn let_back_in(&self, _space: &str, _old: &str) -> Result<()> {
        Ok(())
    }

    async fn notices(&self) -> Result<Notices> {
        Ok(Notices::default())
    }

    async fn device_requests(&self) -> Result<Vec<DeviceRequest>> {
        self.wait().await;
        Ok(vec![DeviceRequest { id: "r1".into(), name: "Firefox · Windows".into(), asked: now() - 40, expires: now() + 560 }])
    }

    async fn approve_device(&self, _id: &str, code: &str) -> Result<()> {
        self.wait().await;
        if normalize_code(code) == normalize_code("7QK4-M2XD-9HBT-WC3N-ZR6P-JF8V-KA") {
            Ok(())
        } else {
            Err(ClientError::Refused { code: "device_code_mismatch".into(), message: "That code doesn't match this request. Don't approve it.".into() })
        }
    }

    async fn recover(&self, username: &str, code: &str, new_password: &str, _keep_devices: bool) -> Result<(Account, String, u8)> {
        self.wait().await;
        let fresh = {
            let mut st = self.st.borrow_mut();
            st.next += 1;
            recovery_code(st.next)
        };
        {
            let mut st = self.st.borrow_mut();
            let a = st.accounts.get_mut(username).ok_or(ClientError::BadCode)?;
            if a.recovery != normalize_code(code) {
                return Err(ClientError::BadCode);
            }
            a.password = new_password.into();
            a.recovery = normalize_code(&fresh);
        }
        self.start_session(username);
        self.st.borrow_mut().last_code = Some(fresh.clone());
        Ok((self.current().await.unwrap(), fresh, 5))
    }

    async fn sign_out(&self, _forget: bool) {
        let mut st = self.st.borrow_mut();
        st.me = None;
        st.sessions.clear();
    }

    async fn sessions(&self) -> Result<Vec<Session>> {
        self.wait().await;
        self.me()?;
        Ok(self.st.borrow().sessions.clone())
    }

    async fn end_session(&self, id: &str) -> Result<()> {
        self.wait().await;
        self.st.borrow_mut().sessions.retain(|s| s.id != id || s.this_one);
        Ok(())
    }

    async fn signin_history(&self, before: Option<u64>) -> Result<SigninPage> {
        self.wait().await;
        self.me()?;
        let t = now();
        let from = |ip: &str, country: &str, region: &str, city: &str, count: u32| SigninFrom {
            ip: ip.into(),
            country: country.into(),
            region: region.into(),
            city: city.into(),
            count,
        };
        let rec = |id: u64, kind: SigninKind, ago: u64, f: Vec<SigninFrom>, ua: &str, session: Option<&str>| SigninRecord {
            id,
            kind,
            at: t - ago,
            until: t - ago,
            count: f.iter().map(|o| o.count).sum::<u32>().max(1),
            from: f,
            user_agent: ua.into(),
            session: session.map(Into::into),
        };
        const FF: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0";
        const CH: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0 Safari/537.36";
        let mut many = rec(
            5,
            SigninKind::ManyFailed,
            3 * 86_400,
            vec![from("198.51.100.23", "NL", "North Holland", "Amsterdam", 31), from("2001:db8::7", "", "", "", 6)],
            "",
            None,
        );
        many.until = many.at + 2_400;
        let all = vec![
            rec(9, SigninKind::SignIn, 60, vec![from("203.0.113.5", "SA", "Riyadh Region", "Riyadh", 1)], CH, Some("s1")),
            rec(8, SigninKind::SignInNotFinished, 3_600, vec![from("192.0.2.44", "DE", "Hesse", "Frankfurt am Main", 1)], FF, None),
            rec(7, SigninKind::SignIn, 86_400, vec![from("203.0.113.9", "SA", "Riyadh Region", "Riyadh", 1)], FF, Some("s2")),
            rec(6, SigninKind::PasswordNewBrowser, 2 * 86_400, vec![from("192.0.2.44", "DE", "Hesse", "Frankfurt am Main", 1)], FF, None),
            many,
            rec(4, SigninKind::PasswordChanged, 10 * 86_400, vec![from("203.0.113.5", "SA", "Riyadh Region", "Riyadh", 1)], "", None),
            rec(3, SigninKind::DeviceApproved, 20 * 86_400, vec![from("203.0.113.5", "SA", "", "", 1)], "", None),
            SigninRecord { id: 2, kind: SigninKind::Unreadable, at: 0, until: 0, count: 0, from: vec![], user_agent: String::new(), session: None },
            rec(1, SigninKind::SignUp, 40 * 86_400, vec![from("203.0.113.5", "SA", "Riyadh Region", "Riyadh", 1)], CH, None),
        ];
        let page: Vec<_> = all.into_iter().filter(|r| before.is_none_or(|b| r.id < b)).collect();
        let more = page.len() > 6;
        Ok(SigninPage { records: page.into_iter().take(6).collect(), more, keep_days: 90, place_source: "IP geolocation by DB-IP".into() })
    }

    async fn new_recovery_code(&self, password: &str, _current_code: &str) -> Result<(String, u8)> {
        self.wait().await;
        let me = self.me()?;
        let fresh = {
            let mut st = self.st.borrow_mut();
            st.next += 1;
            recovery_code(st.next)
        };
        let mut st = self.st.borrow_mut();
        let a = st.accounts.get_mut(&me).unwrap();
        if a.password != password {
            return Err(ClientError::BadCredentials);
        }
        a.recovery = normalize_code(&fresh);
        drop(st);
        self.st.borrow_mut().last_code = Some(fresh.clone());
        Ok((fresh, 2))
    }

    async fn change_password(&self, old: &str, new: &str) -> Result<()> {
        self.wait().await;
        let me = self.me()?;
        let mut st = self.st.borrow_mut();
        let a = st.accounts.get_mut(&me).unwrap();
        if a.password != old {
            return Err(ClientError::BadCredentials);
        }
        a.password = new.into();
        Ok(())
    }

    async fn password_strength(&self, password: &str, _username: &str) -> (u8, bool) {
        let n = password.chars().count();
        let score = match n {
            0..=7 => 0,
            8..=11 => 1,
            12..=15 => 2,
            16..=19 => 3,
            _ => 4,
        };
        (score, score == 4)
    }
    async fn find_person(&self, username: &str) -> Result<Person> {
        self.wait().await;
        let st = self.st.borrow();
        let a = st.accounts.get(username).ok_or(ClientError::UnknownPerson)?;
        Ok(Person { username: username.into(), safety_number: a.safety.clone() })
    }

    async fn spaces(&self) -> Result<Vec<Space>> {
        self.wait().await;
        let me = self.me()?;
        let st = self.st.borrow();
        Ok(st
            .spaces
            .iter()
            .filter_map(|s| {
                let (_, role) = s.members.iter().find(|(u, _)| *u == me)?;
                let mut sp = s.space.clone();
                sp.your_role = *role;
                sp.member_count = s.members.len();
                // Another person's personal space is never listed.
                if sp.personal && *role != Role::Owner {
                    return None;
                }
                Some(sp)
            })
            .collect())
    }

    async fn create_space(&self, name: &str) -> Result<Space> {
        self.wait().await;
        let me = self.me()?;
        let id = self.id();
        let sp = Space { id, name: name.into(), personal: false, your_role: Role::Owner, member_count: 1, broken: false };
        self.st.borrow_mut().spaces.push(SpaceRec { space: sp.clone(), members: vec![(me, Role::Owner)], nodes: BTreeMap::new() });
        Ok(sp)
    }

    async fn shared_with_me(&self) -> Result<Vec<Item>> {
        self.wait().await;
        let me = self.me()?;
        let st = self.st.borrow();
        let mut out = vec![];
        for s in st.spaces.iter().filter(|s| !s.space.personal) {
            let Some((_, role)) = s.members.iter().find(|(u, _)| *u == me) else { continue };
            let by = s.members.iter().find(|(_, r)| *r == Role::Owner).map(|(u, _)| u.clone()).unwrap_or_default();
            if by == me {
                continue;
            }
            let info = Shared { people: s.members.len() - 1, by, role: *role, broken: false };
            let tops: Vec<&Node> = s.nodes.values().filter(|n| n.parent.is_none()).collect();
            match tops.as_slice() {
                [] => {}
                [one] if one.trashed => {}
                [one] => out.push(Item { shared: Some(info), ..one.item.clone() }),
                _ => out.push(Item {
                    id: String::new(),
                    space: s.space.id.clone(),
                    name: s.space.name.clone(),
                    kind: ItemKind::Folder,
                    modified: 0,
                    modified_by: String::new(),
                    shared: Some(info),
                }),
            }
        }
        Ok(out)
    }

    async fn share_item(&self, item: &Item, username: &str, role: Role) -> Result<Space> {
        self.wait().await;
        let me = self.me()?;
        if username == me || !self.st.borrow().accounts.contains_key(username) {
            return Err(ClientError::UnknownPerson);
        }
        let sid = self.id();
        let mut st = self.st.borrow_mut();
        let personal = st.spaces.iter_mut().find(|s| s.space.id == item.space && s.space.personal).ok_or(ClientError::NotAllowed)?;
        // The item and everything in it move to a space of their own.
        let mut ids = vec![item.id.clone()];
        let mut i = 0;
        while i < ids.len() {
            let d = ids[i].clone();
            ids.extend(personal.nodes.values().filter(|n| n.parent.as_deref() == Some(d.as_str())).map(|n| n.item.id.clone()));
            i += 1;
        }
        let mut moved = BTreeMap::new();
        let mut parent = None;
        for id in ids {
            if let Some(mut n) = personal.nodes.remove(&id) {
                if n.link {
                    return Err(ClientError::NotAllowed);
                }
                n.item.space = sid.clone();
                if id == item.id {
                    parent = n.parent.take();
                }
                moved.insert(id, n);
            }
        }
        let mut link_item = item.clone();
        link_item.space = sid.clone();
        personal.nodes.insert(item.id.clone(), Node { item: link_item, parent, bytes: vec![], trashed: false, link: true });
        let sp = Space { id: sid, name: item.name.clone(), personal: false, your_role: Role::Owner, member_count: 2, broken: false };
        st.spaces.push(SpaceRec { space: sp.clone(), members: vec![(me, Role::Owner), (username.into(), role)], nodes: moved });
        Ok(sp)
    }

    async fn list(&self, space: &str, folder: Option<&str>) -> Result<Vec<Item>> {
        self.wait().await;
        self.role(space)?;
        let raw = self.with_space(space, |s| s.nodes.values().filter(|n| n.parent.as_deref() == folder && !n.trashed).cloned().collect::<Vec<_>>())?;
        let me = self.me()?;
        let mut v = vec![];
        for n in raw {
            if !n.link {
                v.push(n.item);
                continue;
            }
            // A link shows the shared item as it is in its space.
            let st = self.st.borrow();
            let Some(sp) = st.spaces.iter().find(|s| s.space.id == n.item.space) else { continue };
            let Some(top) = sp.nodes.get(&n.item.id).filter(|t| !t.trashed) else { continue };
            let mut it = top.item.clone();
            it.shared = Some(Shared { people: sp.members.iter().filter(|(u, _)| *u != me).count(), by: me.clone(), role: Role::Owner, broken: false });
            v.push(it);
        }
        v.sort_by(|a, b| b.is_folder().cmp(&a.is_folder()).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
        Ok(v)
    }

    async fn path(&self, space: &str, folder: Option<&str>) -> Result<Vec<Crumb>> {
        self.role(space)?;
        self.with_space(space, |s| {
            let mut out = vec![];
            let mut cur = folder.map(String::from);
            while let Some(id) = cur {
                let Some(n) = s.nodes.get(&id) else { break };
                out.push(Crumb { id: Some(id.clone()), name: n.item.name.clone(), space: None, shared_root: false });
                cur = n.parent.clone();
            }
            if s.space.personal {
                out.push(Crumb { id: None, name: s.space.name.clone(), space: None, shared_root: false });
            } else if s.nodes.values().filter(|n| n.parent.is_none()).count() == 1 {
                // A shared item: its path starts in My files or Shared with me.
                out.push(Crumb { id: None, name: "Shared with me".into(), space: None, shared_root: true });
            } else {
                out.push(Crumb { id: None, name: s.space.name.clone(), space: None, shared_root: false });
            }
            out.reverse();
            out
        })
    }

    async fn create_folder(&self, space: &str, parent: Option<&str>, name: &str) -> Result<Item> {
        self.wait().await;
        self.can_write(space)?;
        let me = self.me()?;
        let id = self.id();
        self.with_space(space, |s| {
            if s.nodes.values().any(|n| !n.trashed && n.parent.as_deref() == parent && n.item.name == name) {
                return Err(ClientError::NameTaken);
            }
            let item = Item { id: id.clone(), space: space.into(), name: name.into(), kind: ItemKind::Folder, modified: now(), modified_by: me, shared: None };
            s.nodes.insert(id, Node { item: item.clone(), parent: parent.map(String::from), bytes: vec![], trashed: false, link: false });
            Ok(item)
        })?
    }

    async fn upload(&self, space: &str, parent: Option<&str>, name: &str, mime: &str, bytes: Vec<u8>, progress: Rc<dyn Fn(f64)>) -> Result<Item> {
        self.can_write(space)?;
        let me = self.me()?;
        for i in 1..=5 {
            self.wait().await;
            progress(i as f64 / 5.0);
        }
        let id = self.id();
        self.with_space(space, |s| {
            // Same name in the same folder: a new version of that file.
            let existing = s.nodes.values().find(|n| !n.trashed && n.parent.as_deref() == parent && n.item.name == name).map(|n| n.item.id.clone());
            let id = existing.unwrap_or(id);
            let item = Item {
                id: id.clone(),
                space: space.into(),
                name: name.into(),
                kind: ItemKind::File { size: bytes.len() as u64, mime: mime.into() },
                modified: now(),
                modified_by: me,
                shared: None,
            };
            s.nodes.insert(id, Node { item: item.clone(), parent: parent.map(String::from), bytes, trashed: false, link: false });
            item
        })
    }

    async fn download(&self, item: &Item) -> Result<Vec<u8>> {
        self.wait().await;
        self.role(&item.space)?;
        self.with_space(&item.space, |s| s.nodes.get(&item.id).map(|n| n.bytes.clone()))?.ok_or(ClientError::Other("missing".into()))
    }

    async fn rename(&self, item: &Item, name: &str) -> Result<()> {
        self.wait().await;
        self.can_write(&item.space)?;
        self.with_space(&item.space, |s| {
            let parent = s.nodes.get(&item.id).and_then(|n| n.parent.clone());
            if s.nodes.values().any(|n| n.parent == parent && n.item.name == name && n.item.id != item.id) {
                return Err(ClientError::NameTaken);
            }
            if let Some(n) = s.nodes.get_mut(&item.id) {
                n.item.name = name.into();
                n.item.modified = now();
            }
            Ok(())
        })?
    }

    async fn move_to(&self, item: &Item, folder: Option<&str>) -> Result<()> {
        self.wait().await;
        // A shared item in My files moves by its link.
        {
            let mut st = self.st.borrow_mut();
            for s in st.spaces.iter_mut().filter(|s| s.space.personal) {
                if let Some(n) = s.nodes.get_mut(&item.id).filter(|n| n.link && n.item.space == item.space) {
                    n.parent = folder.map(String::from);
                    return Ok(());
                }
            }
        }
        self.can_write(&item.space)?;
        self.with_space(&item.space, |s| {
            // Refuse moving a folder into itself or below itself.
            let mut cur = folder.map(String::from);
            while let Some(c) = cur {
                if c == item.id {
                    return Err(ClientError::NotAllowed);
                }
                cur = s.nodes.get(&c).and_then(|n| n.parent.clone());
            }
            if let Some(n) = s.nodes.get_mut(&item.id) {
                n.parent = folder.map(String::from);
            }
            Ok(())
        })?
    }

    async fn delete(&self, item: &Item) -> Result<()> {
        self.wait().await;
        self.can_write(&item.space)?;
        self.with_space(&item.space, |s| {
            if let Some(n) = s.nodes.get_mut(&item.id) {
                n.trashed = true;
            }
        })
    }

    async fn trashed(&self, space: &str) -> Result<Vec<Item>> {
        self.wait().await;
        self.role(space)?;
        self.with_space(space, |s| s.nodes.values().filter(|n| n.trashed).map(|n| n.item.clone()).collect())
    }

    async fn restore(&self, item: &Item) -> Result<()> {
        self.wait().await;
        self.can_write(&item.space)?;
        self.with_space(&item.space, |s| {
            if let Some(n) = s.nodes.get_mut(&item.id) {
                n.trashed = false;
            }
        })
    }

    async fn purge(&self, item: &Item) -> Result<()> {
        self.wait().await;
        self.can_write(&item.space)?;
        self.with_space(&item.space, |s| {
            let mut gone = vec![item.id.clone()];
            let mut i = 0;
            while i < gone.len() {
                let p = gone[i].clone();
                gone.extend(s.nodes.values().filter(|n| n.parent.as_deref() == Some(&p)).map(|n| n.item.id.clone()));
                i += 1;
            }
            for g in gone {
                s.nodes.remove(&g);
            }
        })
    }

    async fn ensure_folder(&self, space: &str, parent: Option<&str>, name: &str) -> Result<Item> {
        let found = self.with_space(space, |s| {
            s.nodes.values().find(|n| !n.trashed && n.parent.as_deref() == parent && n.item.name == name && n.item.is_folder()).map(|n| n.item.clone())
        })?;
        match found {
            Some(i) => Ok(i),
            None => self.create_folder(space, parent, name).await,
        }
    }

    async fn integrity(&self, space: &str) -> Result<Integrity> {
        self.role(space)?;
        Ok(Integrity { ok: true, witnesses_signed: 3, witnesses_total: 3, checked: now(), pending: 0, refused: vec![], single_witness: false })
    }

    async fn members(&self, space: &str) -> Result<Vec<Member>> {
        self.wait().await;
        let me = self.me()?;
        self.role(space)?;
        let list = self.with_space(space, |s| s.members.clone())?;
        let st = self.st.borrow();
        Ok(list
            .into_iter()
            .map(|(u, role)| Member { safety_number: st.accounts.get(&u).map(|a| a.safety.clone()).unwrap_or_default(), you: u == me, username: u, role })
            .collect())
    }

    async fn add_member(&self, space: &str, username: &str, role: Role) -> Result<()> {
        self.wait().await;
        if self.role(space)? != Role::Owner {
            return Err(ClientError::NotAllowed);
        }
        if !self.st.borrow().accounts.contains_key(username) {
            return Err(ClientError::UnknownPerson);
        }
        self.with_space(space, |s| {
            if s.space.personal {
                return Err(ClientError::NotAllowed);
            }
            if !s.members.iter().any(|(u, _)| u == username) {
                s.members.push((username.into(), role));
            }
            Ok(())
        })?
    }

    async fn change_role(&self, space: &str, username: &str, role: Role) -> Result<()> {
        self.wait().await;
        if self.role(space)? != Role::Owner {
            return Err(ClientError::NotAllowed);
        }
        self.with_space(space, |s| {
            let owners = s.members.iter().filter(|(_, r)| *r == Role::Owner).count();
            let m = s.members.iter_mut().find(|(u, _)| u == username).ok_or(ClientError::UnknownPerson)?;
            if m.1 == Role::Owner && role != Role::Owner && owners == 1 {
                return Err(ClientError::NotAllowed);
            }
            m.1 = role;
            Ok(())
        })?
    }

    async fn remove_member(&self, space: &str, username: &str) -> Result<()> {
        self.wait().await;
        let me = self.me()?;
        if self.role(space)? != Role::Owner || me == username {
            return Err(ClientError::NotAllowed);
        }
        self.with_space(space, |s| s.members.retain(|(u, _)| u != username))
    }
}
