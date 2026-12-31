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
    /// Writes (entries, blobs), by account.
    pub writes_per_account: DefaultKeyedRateLimiter<i64>,
    trusted_proxies: Vec<IpNet>,
    session_cookie: &'static str,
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
            writes_per_account: RateLimiter::keyed(q(3000, 600)),
            trusted_proxies,
            session_cookie: "",
        }
    }

    /// The session cookie's name, so requests that carry one are counted
    /// by account once the session is checked.
    pub fn with_session_cookie(mut self, name: &'static str) -> Self {
        self.session_cookie = name;
        self
    }

    fn has_session_cookie(&self, headers: &axum::http::HeaderMap) -> bool {
        !self.session_cookie.is_empty()
            && headers
                .get_all(axum::http::header::COOKIE)
                .iter()
                .any(|v| v.to_str().is_ok_and(|s| s.split(';').any(|p| p.trim().strip_prefix(self.session_cookie).is_some_and(|r| r.starts_with('=')))))
    }

    /// Drops idle buckets; call periodically so memory stays bounded.
    pub fn shrink(&self) {
        self.failures.sweep();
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
        check(&lim.per_ip, &key)
    } else {
        match check(&lim.per_ip_signed_in, &key) {
            Err(e) => Err(e),
            Ok(()) => match crate::session::resolve(&state, req.headers()).await {
                Err(e) => Err(e),
                Ok(Some(s)) => {
                    let r = check(&lim.per_account, &s.account_id);
                    req.extensions_mut().insert(s);
                    r
                }
                Ok(None) => check(&lim.per_ip, &key),
            },
        }
    };
    if let Err(e) = charged {
        return e.into_response();
    }
    next.run(req).await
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
}
