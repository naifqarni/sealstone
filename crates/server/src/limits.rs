//! Limits against abuse: per-address and per-account request rates, and
//! stricter ones for password attempts. In-memory per server process
//! (token buckets via `governor`); run one process per host or put a shared
//! limiter in the proxy if you scale out.

use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use governor::clock::{Clock, DefaultClock};
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use ipnet::IpNet;

use crate::config::limits::LOGIN_ATTEMPT_TTL_SECS;
use crate::error::ApiError;

pub struct Limiters {
    /// Requests without a valid session, by client address.
    pub per_ip: DefaultKeyedRateLimiter<IpAddr>,
    /// Requests that carry a session cookie, by client address: a flood
    /// ceiling. Shared by everyone signed in behind one office address.
    pub per_ip_signed_in: DefaultKeyedRateLimiter<IpAddr>,
    /// Requests with a valid session, by account.
    pub per_account: DefaultKeyedRateLimiter<i64>,
    /// Sign-up, sign-in and recovery starts, by client address.
    pub auth_per_ip: DefaultKeyedRateLimiter<IpAddr>,
    /// Sign-in and recovery starts, by username and source (stops floods at
    /// one account without letting strangers elsewhere lock its owner out).
    pub auth_per_user: DefaultKeyedRateLimiter<(String, IpAddr)>,
    /// Failed sign-ins by username: slows guessing one account from many
    /// addresses without letting strangers lock its owner out for long.
    pub failures: FailureCounter,
    /// Failed sign-ins by client address, whatever the username: stops one
    /// address trying a common password on many accounts.
    pub failures_per_ip: IpFailureBucket,
    /// Writes (entries, blobs), by account.
    pub writes_per_account: DefaultKeyedRateLimiter<i64>,
    /// Requests being worked on, by account or client address.
    pub in_flight: InFlight,
    trusted_proxies: Vec<IpNet>,
    session_cookies: [&'static str; 2],
}

fn q(per_minute: u32, burst: u32) -> Quota {
    Quota::per_minute(NonZeroU32::new(per_minute).unwrap()).allow_burst(NonZeroU32::new(burst).unwrap())
}

impl Limiters {
    /// `auth_per_ip_per_min`: sign-up/sign-in/recovery requests per address
    /// per minute. Each sign-in is two requests; offices share one address.
    pub fn new(trusted_proxies: Vec<IpNet>, auth_per_ip_per_min: u32) -> Self {
        let a = auth_per_ip_per_min.max(2);
        Limiters {
            per_ip: RateLimiter::keyed(q(1200, 300)),
            per_ip_signed_in: RateLimiter::keyed(q(30_000, 5000)),
            per_account: RateLimiter::keyed(q(6000, 1000)),
            auth_per_ip: RateLimiter::keyed(q(a, a / 2)),
            auth_per_user: RateLimiter::keyed(q(30, 20)),
            failures: FailureCounter::default(),
            failures_per_ip: IpFailureBucket::new(IpFailureBucket::DEFAULT_CAPACITY),
            writes_per_account: RateLimiter::keyed(q(3000, 600)),
            in_flight: InFlight::default(),
            trusted_proxies,
            session_cookies: ["", ""],
        }
    }

    /// Failed sign-ins one address may have outstanding (0 turns it off).
    pub fn with_signin_failures_per_ip(mut self, capacity: u32) -> Self {
        self.failures_per_ip = IpFailureBucket::new(capacity);
        self
    }

    /// The session cookie's name, so requests that carry one are counted
    /// by account once the session is checked.
    /// The website's and the browser extension's session cookie names.
    pub fn with_session_cookie(mut self, names: [&'static str; 2]) -> Self {
        self.session_cookies = names;
        self
    }

    fn has_session_cookie(&self, headers: &axum::http::HeaderMap) -> bool {
        self.session_cookies.iter().filter(|n| !n.is_empty()).any(|name| {
            headers
                .get_all(axum::http::header::COOKIE)
                .iter()
                .any(|v| v.to_str().is_ok_and(|s| s.split(';').any(|p| p.trim().strip_prefix(name).is_some_and(|r| r.starts_with('=')))))
        })
    }

    /// Drops idle buckets; call periodically so memory stays bounded.
    pub fn shrink(&self) {
        self.failures.sweep();
        self.failures_per_ip.sweep();
        self.per_ip.retain_recent();
        self.per_ip_signed_in.retain_recent();
        self.per_account.retain_recent();
        self.auth_per_ip.retain_recent();
        self.auth_per_user.retain_recent();
        self.writes_per_account.retain_recent();
        self.per_ip.shrink_to_fit();
        self.per_ip_signed_in.shrink_to_fit();
        self.per_account.shrink_to_fit();
        self.auth_per_ip.shrink_to_fit();
        self.auth_per_user.shrink_to_fit();
        self.writes_per_account.shrink_to_fit();
    }

    /// The client's address: the TCP peer, or, if the peer is a trusted proxy,
    /// the right-most X-Forwarded-For address that isn't a trusted proxy.
    pub fn client_ip(&self, peer: IpAddr, forwarded_for: Option<&str>) -> IpAddr {
        if !self.is_trusted(peer) {
            return peer;
        }
        let Some(xff) = forwarded_for else { return peer };
        let mut last = peer;
        for part in xff.rsplit(',') {
            match part.trim().parse::<IpAddr>() {
                Ok(ip) => {
                    last = ip;
                    if !self.is_trusted(ip) {
                        return ip;
                    }
                }
                Err(_) => return last,
            }
        }
        last
    }

    fn is_trusted(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        self.trusted_proxies.iter().any(|n| n.contains(&ip))
    }
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Counts sign-ins that didn't succeed, in fixed windows, two ways:
///
/// * per (username, client network): 10 per 15 minutes. Slows one guesser
///   without affecting the owner signing in from elsewhere.
/// * per username from everywhere: 100 per 15 minutes, which only devices
///   that have signed in to that account before (known-device cookie) skip.
///   So a botnet can't lock the owner out, and can't guess fast either.
///
/// OPAQUE has no offline attack, so slowing online guesses is the whole job
/// (OWASP Authentication Cheat Sheet: throttle, device cookies).
#[derive(Default)]
pub struct FailureCounter {
    per_source: dashmap::DashMap<(String, IpAddr), (u32, std::time::Instant)>,
    per_user: dashmap::DashMap<String, (u32, std::time::Instant)>,
}

fn bump<K: std::hash::Hash + Eq>(m: &dashmap::DashMap<K, (u32, std::time::Instant)>, k: K) {
    let mut e = m.entry(k).or_insert((0, std::time::Instant::now()));
    if e.1.elapsed() >= FailureCounter::WINDOW {
        *e = (0, std::time::Instant::now());
    }
    e.0 += 1;
}

fn over<K: std::hash::Hash + Eq>(m: &dashmap::DashMap<K, (u32, std::time::Instant)>, k: &K, max: u32) -> Result<(), ApiError> {
    if let Some(e) = m.get(k) {
        let (n, since) = *e;
        let left = FailureCounter::WINDOW.saturating_sub(since.elapsed());
        if n >= max && !left.is_zero() {
            return Err(ApiError::RateLimited { retry_after_secs: left.as_secs() + 1 });
        }
    }
    Ok(())
}

impl FailureCounter {
    pub const PER_SOURCE: u32 = 10;
    pub const PER_USER: u32 = 100;
    pub const WINDOW: std::time::Duration = std::time::Duration::from_secs(15 * 60);

    pub fn check(&self, user: &str, ip: IpAddr, known_device: bool) -> Result<(), ApiError> {
        over(&self.per_source, &(user.to_string(), rate_key(ip)), Self::PER_SOURCE)?;
        if !known_device {
            over(&self.per_user, &user.to_string(), Self::PER_USER)?;
        }
        Ok(())
    }

    pub fn failed(&self, user: &str, ip: IpAddr) {
        bump(&self.per_source, (user.to_string(), rate_key(ip)));
        bump(&self.per_user, user.to_string());
    }

    pub fn succeeded(&self, user: &str, ip: IpAddr) {
        self.per_source.remove(&(user.to_string(), rate_key(ip)));
        // The per-user count is left alone: one success elsewhere must not
        // reset a distributed guesser's budget.
    }

    fn sweep(&self) {
        self.per_source.retain(|_, (_, since)| since.elapsed() < Self::WINDOW);
        self.per_user.retain(|_, (_, since)| since.elapsed() < Self::WINDOW);
    }
}

/// Failed sign-ins by client address (across all usernames), as a leaky
/// bucket: each sign-in start adds one, a start that then succeeds takes its
/// one back, and one leaks away every [`Self::LEAK`]. Once full, sign-ins
/// from that address wait, except on devices that have signed in to that
/// account before. IPv6 is counted by /64, and each /48 also has a shared
/// bucket of [`Self::WIDE_FACTOR`] times the size, so one holder of a large
/// range doesn't get thousands of full buckets. The cost: where a carrier
/// gives each subscriber a /64 from a shared /48, one of them can hold back
/// new-browser sign-ins for the rest (docs/SERVER.md says so).
///
/// This is the password-spraying limit (one common password tried on many
/// accounts). The per-minute request limit can't be tight for this, because
/// a whole office can sign in from one address; counting only failures can.
///
/// A refund goes back exactly to the address the start was charged to, and
/// only if the start really counted (it is tied to the single-use login
/// attempt), so signing in to one's own account between guesses, or
/// finishing from another address, buys nothing. Compare Auth0's
/// suspicious-IP throttling (100 failed logins per address per day) and
/// OWASP's Credential Stuffing Prevention Cheat Sheet.
pub struct IpFailureBucket {
    capacity: f64,
    levels: dashmap::DashMap<BucketKey, (f64, std::time::Instant)>,
    /// Login attempt id -> the keys its start was counted against.
    pending: dashmap::DashMap<[u8; 16], Charged>,
}

/// An address (IPv6 by /64) or an IPv6 /48, told apart by the prefix length
/// (a /64 ending in zero looks like its /48).
type BucketKey = (IpAddr, u8);
/// The keys one start was counted against (and whether it counted), and when.
type Charged = (Vec<(BucketKey, bool)>, std::time::Instant);

impl IpFailureBucket {
    /// Default capacity: 30 outstanding failures, then one every 2 minutes
    /// (about 720 a day from one address, instead of the ~86,000 sign-in
    /// starts the request limit alone allows).
    pub const DEFAULT_CAPACITY: u32 = 30;
    pub const LEAK: std::time::Duration = std::time::Duration::from_secs(120);
    pub const WIDE_FACTOR: f64 = 8.0;

    pub fn new(capacity: u32) -> Self {
        IpFailureBucket { capacity: f64::from(capacity), levels: dashmap::DashMap::new(), pending: dashmap::DashMap::new() }
    }

    fn drained(level: f64, since: std::time::Instant) -> f64 {
        (level - since.elapsed().as_secs_f64() / Self::LEAK.as_secs_f64()).max(0.0)
    }

    /// The bucket keys for an address, with their capacities: the address
    /// (IPv6 by /64), and for IPv6 its /48.
    fn keys(&self, ip: IpAddr) -> Vec<(BucketKey, f64)> {
        let mut k = vec![((rate_key(ip), 64), self.capacity)];
        if let Some(w) = wide_key(ip) {
            k.push(((w, 48), self.capacity * Self::WIDE_FACTOR));
        }
        k
    }

    fn level(&self, key: &BucketKey) -> f64 {
        self.levels.get(key).map_or(0.0, |e| Self::drained(e.0, e.1))
    }

    /// Refuses an unknown device's sign-in from a full address.
    pub fn check(&self, ip: IpAddr, known_device: bool) -> Result<(), ApiError> {
        if self.capacity == 0.0 || known_device {
            return Ok(());
        }
        for (key, cap) in self.keys(ip) {
            let level = self.level(&key);
            if level + 1.0 > cap {
                let wait = (level + 1.0 - cap) * Self::LEAK.as_secs_f64();
                return Err(ApiError::RateLimited { retry_after_secs: wait.ceil() as u64 });
            }
        }
        Ok(())
    }

    /// Every sign-in start, from any device, until it succeeds. A bucket
    /// that is already full isn't raised further (so a flood from a shared
    /// address locks it for at most a couple of minutes past the flood), and
    /// such a start is then not refunded either.
    pub fn charge(&self, ip: IpAddr, attempt: [u8; 16]) {
        if self.capacity == 0.0 {
            return;
        }
        let mut counted = Vec::new();
        for (key, cap) in self.keys(ip) {
            let mut e = self.levels.entry(key).or_insert((0.0, std::time::Instant::now()));
            let level = Self::drained(e.0, e.1);
            let took = level < cap;
            *e = (if took { level + 1.0 } else { level }, std::time::Instant::now());
            counted.push((key, took));
        }
        self.pending.insert(attempt, (counted, std::time::Instant::now()));
    }

    /// The attempt succeeded: give its charge back to where it was taken.
    pub fn refund(&self, attempt: &[u8; 16]) {
        let Some((_, (keys, _))) = self.pending.remove(attempt) else { return };
        for (key, took) in keys {
            if took && let Some(mut e) = self.levels.get_mut(&key) {
                *e = ((Self::drained(e.0, e.1) - 1.0).max(0.0), std::time::Instant::now());
            }
        }
    }

    /// The attempt ended another way (wrong password, expired): it stays charged.
    pub fn forget(&self, attempt: &[u8; 16]) {
        self.pending.remove(attempt);
    }

    fn sweep(&self) {
        self.levels.retain(|_, (level, since)| Self::drained(*level, *since) > 0.0);
        let ttl = std::time::Duration::from_secs(LOGIN_ATTEMPT_TTL_SECS as u64 + 60);
        self.pending.retain(|_, (_, at)| at.elapsed() < ttl);
    }
}

/// Who a request's in-flight count belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Client {
    Account(i64),
    Address(IpAddr),
    /// An IPv6 /48 (see [`wide_key`]).
    Wide(IpAddr),
}

/// Requests being worked on at once, per client, so one client holding slow
/// requests (a trickled upload, say) can't take the whole server's
/// [`crate::config::limits::MAX_CONCURRENT_REQUESTS`]. Counted until the
/// response headers are sent; streamed bodies (downloads, events) aren't.
#[derive(Default)]
pub struct InFlight {
    counts: dashmap::DashMap<Client, usize>,
}

/// The slots one request holds; released when dropped.
pub struct InFlightGuards<'a>(#[allow(dead_code)] InFlightGuard<'a>, #[allow(dead_code)] Option<InFlightGuard<'a>>);

/// Holds one in-flight slot until dropped.
pub struct InFlightGuard<'a> {
    map: &'a InFlight,
    key: Client,
}

impl InFlight {
    /// Per account: the web app keeps 3 transfers going per tab.
    pub const PER_ACCOUNT: usize = 64;
    /// Per address, for requests without a live session (page loads,
    /// sign-ins): most are answered at once, so an office fits easily.
    pub const PER_ADDRESS: usize = 64;
    /// Per IPv6 /48, shared by all its /64s.
    pub const PER_WIDE: usize = 256;

    /// Takes a slot for `key` (and for an IPv6 address also its /48).
    pub fn enter(&self, key: Client) -> Result<InFlightGuards<'_>, ApiError> {
        let first = self.take(key)?;
        let wide = match key {
            Client::Address(ip) => match wide_key(ip) {
                Some(w) => Some(self.take(Client::Wide(w))?),
                None => None,
            },
            _ => None,
        };
        Ok(InFlightGuards(first, wide))
    }

    fn take(&self, key: Client) -> Result<InFlightGuard<'_>, ApiError> {
        let max = match key {
            Client::Account(_) => Self::PER_ACCOUNT,
            Client::Address(_) => Self::PER_ADDRESS,
            Client::Wide(_) => Self::PER_WIDE,
        };
        let mut n = self.counts.entry(key).or_insert(0);
        if *n >= max {
            drop(n);
            self.counts.remove_if(&key, |_, n| *n == 0);
            return Err(ApiError::RateLimited { retry_after_secs: 1 });
        }
        *n += 1;
        Ok(InFlightGuard { map: self, key })
    }

    pub fn count(&self, key: Client) -> usize {
        self.counts.get(&key).map_or(0, |n| *n)
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if let Some(mut n) = self.map.counts.get_mut(&self.key) {
            *n = n.saturating_sub(1);
        }
        self.map.counts.remove_if(&self.key, |_, n| *n == 0);
    }
}

/// IPv6 clients' /48, for limits shared by a whole site's range.
pub fn wide_key(ip: IpAddr) -> Option<IpAddr> {
    match canonical(ip) {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            Some(IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0)))
        }
        IpAddr::V4(_) => None,
    }
}

/// Buckets IPv6 clients by /64, since one host usually owns a whole /64.
pub fn rate_key(ip: IpAddr) -> IpAddr {
    match canonical(ip) {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        v4 => v4,
    }
}

pub fn check<K: Clone + std::hash::Hash + Eq>(l: &DefaultKeyedRateLimiter<K>, key: &K) -> Result<(), ApiError> {
    l.check_key(key).map_err(|not_until| {
        let wait = not_until.wait_time_from(DefaultClock::default().now());
        ApiError::RateLimited { retry_after_secs: wait.as_secs() + 1 }
    })
}

/// Extractor for the client's address, already resolved through trusted proxies.
#[derive(Clone, Copy, Debug)]
pub struct ClientIp(pub IpAddr);

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts.extensions.get::<ClientIp>().copied().ok_or(ApiError::Internal(anyhow::anyhow!("client address missing")))
    }
}

/// Middleware: resolve the client address, then apply the limits before
/// any handler runs. Requests without a session cookie use the per-address
/// limit. Requests with one pass a much higher per-address ceiling, then the
/// session is looked up (one indexed query, reused by the extractor): a
/// live session is counted by account, anything else (a forged or expired
/// cookie) by the per-address limit, so a made-up cookie buys nothing.
pub async fn per_ip_layer(
    axum::extract::State(state): axum::extract::State<crate::state::AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let lim = &state.limits;
    // Several X-Forwarded-For lines are one list, in order (RFC 9110 5.3).
    let xff: Vec<&str> = req.headers().get_all("x-forwarded-for").iter().filter_map(|v| v.to_str().ok()).collect();
    let xff = (!xff.is_empty()).then(|| xff.join(","));
    let ip = lim.client_ip(peer.ip(), xff.as_deref());
    let key = rate_key(ip);
    req.extensions_mut().insert(ClientIp(ip));
    let charged = if !lim.has_session_cookie(req.headers()) {
        check(&lim.per_ip, &key).map(|()| Client::Address(key))
    } else {
        match check(&lim.per_ip_signed_in, &key) {
            Err(e) => Err(e),
            Ok(()) => match crate::session::resolve(&state, req.headers()).await {
                Err(e) => Err(e),
                Ok(Some(s)) => {
                    let account = s.account_id;
                    let r = check(&lim.per_account, &account);
                    req.extensions_mut().insert(s);
                    r.map(|()| Client::Account(account))
                }
                Ok(None) => check(&lim.per_ip, &key).map(|()| Client::Address(key)),
            },
        }
    };
    let guard = match charged.and_then(|client| lim.in_flight.enter(client)) {
        Ok(g) => g,
        Err(e) => return e.into_response(),
    };
    let resp = next.run(req).await;
    drop(guard);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_peer_ignores_forwarded_for() {
        let l = Limiters::new(vec![], 60);
        let peer: IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(l.client_ip(peer, Some("1.2.3.4")), peer);
    }

    #[test]
    fn trusted_proxy_uses_rightmost_untrusted() {
        let l = Limiters::new(vec!["10.0.0.0/8".parse().unwrap()], 60);
        let peer: IpAddr = "10.0.0.2".parse().unwrap();
        // Client-supplied spoof on the left must be ignored.
        assert_eq!(l.client_ip(peer, Some("6.6.6.6, 198.51.100.7, 10.0.0.3")), "198.51.100.7".parse::<IpAddr>().unwrap());
        assert_eq!(l.client_ip(peer, None), peer);
        assert_eq!(l.client_ip(peer, Some("garbage")), peer);
    }

    #[test]
    fn ipv6_buckets_by_64() {
        let a = rate_key("2001:db8:1:2:aaaa::1".parse().unwrap());
        let b = rate_key("2001:db8:1:2:bbbb::2".parse().unwrap());
        assert_eq!(a, b);
    }

    #[test]
    fn auth_limit_trips() {
        let l = Limiters::new(vec![], 60);
        let k = ("alice".to_string(), rate_key("192.0.2.1".parse().unwrap()));
        for _ in 0..20 {
            check(&l.auth_per_user, &k).unwrap();
        }
        assert!(matches!(check(&l.auth_per_user, &k), Err(ApiError::RateLimited { .. })));
    }

    #[test]
    fn failures_throttle_per_source_then_reset() {
        let f = FailureCounter::default();
        let a: IpAddr = "198.51.100.1".parse().unwrap();
        let b: IpAddr = "203.0.113.1".parse().unwrap();
        for _ in 0..FailureCounter::PER_SOURCE {
            f.check("bob", a, false).unwrap();
            f.failed("bob", a);
        }
        assert!(f.check("bob", a, false).is_err());
        // The owner elsewhere is not locked out.
        assert!(f.check("bob", b, false).is_ok());
        assert!(f.check("carol", a, false).is_ok());
        f.succeeded("bob", a);
        assert!(f.check("bob", a, false).is_ok());
    }

    #[test]
    fn distributed_guessing_is_capped_but_known_devices_pass() {
        let f = FailureCounter::default();
        for i in 0..FailureCounter::PER_USER {
            let ip = IpAddr::from([10, (i >> 8) as u8, i as u8, 1]);
            f.failed("bob", ip);
        }
        let fresh: IpAddr = "192.0.2.77".parse().unwrap();
        assert!(f.check("bob", fresh, false).is_err());
        assert!(f.check("bob", fresh, true).is_ok());
    }

    #[test]
    fn address_failures_refund_on_success_and_spare_known_devices() {
        let b = IpFailureBucket::new(3);
        let ip: IpAddr = "198.51.100.5".parse().unwrap();
        let mut n = 0u8;
        let mut id = || {
            n += 1;
            [n; 16]
        };
        // Successes take their charge back.
        for _ in 0..10 {
            b.check(ip, false).unwrap();
            let a = id();
            b.charge(ip, a);
            b.refund(&a);
        }
        for _ in 0..3 {
            b.check(ip, false).unwrap();
            let a = id();
            b.charge(ip, a);
            b.forget(&a);
        }
        assert!(matches!(b.check(ip, false), Err(ApiError::RateLimited { retry_after_secs }) if retry_after_secs > 0 && retry_after_secs <= 120));
        assert!(b.check(ip, true).is_ok());
        // Known-device starts on a full bucket aren't counted, so their
        // successes give nothing back (review finding 1).
        for _ in 0..10 {
            let a = id();
            b.charge(ip, a);
            b.refund(&a);
        }
        assert!(b.check(ip, false).is_err());
        // A refund goes to the address that was charged, once (finding 2).
        let other: IpAddr = "203.0.113.5".parse().unwrap();
        let a = id();
        b.charge(other, a);
        b.refund(&a);
        b.refund(&a);
        assert!(b.check(ip, false).is_err());
        // Another address is untouched.
        assert!(b.check("198.51.100.6".parse().unwrap(), false).is_ok());
        // Off.
        let off = IpFailureBucket::new(0);
        for _ in 0..100 {
            off.charge(ip, id());
        }
        assert!(off.check(ip, false).is_ok());
    }

    #[test]
    fn ipv6_failures_share_a_48() {
        let b = IpFailureBucket::new(2);
        // Many /64s in one /48: each has room, the /48 fills at 8x.
        for i in 0..16u16 {
            let ip = IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 7, i, 0, 0, 0, 1));
            b.check(ip, false).unwrap();
            b.charge(ip, [i as u8; 16]);
        }
        let next = IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 7, 99, 0, 0, 0, 1));
        assert!(b.check(next, false).is_err());
        let elsewhere = IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 8, 0, 0, 0, 0, 1));
        assert!(b.check(elsewhere, false).is_ok());
    }

    #[test]
    fn in_flight_is_capped_per_client_and_released() {
        let f = InFlight::default();
        let a = Client::Account(1);
        let guards: Vec<_> = (0..InFlight::PER_ACCOUNT).map(|_| f.enter(a).unwrap()).collect();
        assert!(f.enter(a).is_err());
        // Others aren't affected.
        let _o = f.enter(Client::Account(2)).unwrap();
        let _p = f.enter(Client::Address("192.0.2.1".parse().unwrap())).unwrap();
        drop(guards);
        assert_eq!(f.count(a), 0);
        assert!(f.counts.get(&a).is_none(), "idle clients leave no entry");
        f.enter(a).unwrap();
        // IPv6 /64s of one /48 share a larger ceiling.
        let v6 = |i: u16| Client::Address(IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 1, i, 0, 0, 0, 1)));
        let held: Vec<_> = (0..InFlight::PER_WIDE as u16).map(|i| f.enter(v6(i)).unwrap()).collect();
        assert!(f.enter(v6(1000)).is_err());
        assert_eq!(f.count(v6(1000)), 0, "a refused request holds nothing");
        drop(held);
        assert!(f.counts.iter().all(|e| matches!(e.key(), Client::Account(_) | Client::Address(IpAddr::V4(_)))), "idle clients leave no entry");
    }
}
