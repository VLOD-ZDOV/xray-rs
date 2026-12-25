//! Xray-compatible traffic counters and online-user tracking, read by the
//! StatsService API. Counter names follow Xray: `user>>>EMAIL>>>traffic>>>uplink`,
//! `inbound>>>TAG>>>traffic>>>downlink`, `outbound>>>TAG>>>traffic>>>uplink`.

use std::collections::{BTreeSet, HashMap};
use std::io::Write as _;
use std::net::IpAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;

static STATS: OnceLock<Stats> = OnceLock::new();

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub enabled: bool,
    pub user_uplink: bool,
    pub user_downlink: bool,
    pub user_online: bool,
    pub inbound_uplink: bool,
    pub inbound_downlink: bool,
    pub outbound_uplink: bool,
    pub outbound_downlink: bool,
}

impl Policy {
    /// Reads `policy` from the config. Without a `stats` section Xray keeps no counters.
    pub fn from_config(root: &Value) -> Self {
        if root.get("stats").is_none() {
            return Self::default();
        }
        let flag = |v: Option<&Value>, key: &str| {
            v.and_then(|v| v.get(key))
                .and_then(Value::as_bool)
                .unwrap_or(false)
        };
        let level = root.pointer("/policy/levels/0");
        let system = root.pointer("/policy/system");
        Self {
            enabled: true,
            user_uplink: flag(level, "statsUserUplink"),
            user_downlink: flag(level, "statsUserDownlink"),
            user_online: flag(level, "statsUserOnline"),
            inbound_uplink: flag(system, "statsInboundUplink"),
            inbound_downlink: flag(system, "statsInboundDownlink"),
            outbound_uplink: flag(system, "statsOutboundUplink"),
            outbound_downlink: flag(system, "statsOutboundDownlink"),
        }
    }
}

pub struct Stats {
    policy: Policy,
    counters: RwLock<HashMap<String, Arc<AtomicI64>>>,
    online: Mutex<HashMap<String, HashMap<IpAddr, Online>>>,
    known_users: RwLock<BTreeSet<String>>,
    started: Instant,
}

struct Online {
    connections: usize,
    last_seen: i64,
}

pub fn init(policy: Policy) {
    let _ = STATS.set(Stats::new(policy));
}

pub fn get() -> &'static Stats {
    STATS.get_or_init(|| Stats::new(Policy::default()))
}

impl Stats {
    pub fn new(policy: Policy) -> Self {
        Self {
            policy,
            counters: RwLock::new(HashMap::new()),
            online: Mutex::new(HashMap::new()),
            known_users: RwLock::new(BTreeSet::new()),
            started: Instant::now(),
        }
    }

    pub fn uptime_secs(&self) -> u32 {
        self.started.elapsed().as_secs().min(u64::from(u32::MAX)) as u32
    }

    fn ensure_known_user(&self, email: &str) {
        if email.is_empty() {
            return;
        }
        if read_lock(&self.known_users).contains(email) {
            return;
        }
        write_lock(&self.known_users).insert(email.to_owned());
    }

    /// Looks up or creates `"{kind}>>>{tag}>>>traffic>>>{dir}"` without heap
    /// allocation or write lock on the hot path when the counter already exists.
    fn counter_parts(&self, kind: &str, tag: &str, dir: &str) -> Arc<AtomicI64> {
        const MID: &str = ">>>traffic>>>";
        let needed = kind.len() + 3 + tag.len() + MID.len() + dir.len();
        if needed <= 256 {
            let mut stack = [0u8; 256];
            let mut cursor = &mut stack[..];
            if write!(cursor, "{kind}>>>{tag}{MID}{dir}").is_ok() {
                let key = std::str::from_utf8(&stack[..needed]).unwrap_or("");
                if let Some(existing) = read_lock(&self.counters).get(key) {
                    return Arc::clone(existing);
                }
            }
        }
        let name = format!("{kind}>>>{tag}{MID}{dir}");
        write_lock(&self.counters).entry(name).or_default().clone()
    }

    /// Pre-registers user uplink and downlink traffic counters at zero.
    pub fn register_user(&self, email: &str, level: u32) {
        if email.is_empty() {
            return;
        }
        self.ensure_known_user(email);
        if !self.policy.enabled {
            return;
        }
        let user_policy = crate::policy::for_level(level);
        if user_policy.stats_user_uplink || self.policy.user_uplink {
            self.counter_parts("user", email, "uplink");
        }
        if user_policy.stats_user_downlink || self.policy.user_downlink {
            self.counter_parts("user", email, "downlink");
        }
    }

    /// Returns all known user emails (configured, online, or with counters).
    pub fn all_users(&self) -> Vec<String> {
        let mut set = read_lock(&self.known_users).clone();
        for key in read_lock(&self.counters).keys() {
            if let Some(rest) = key.strip_prefix("user>>>") {
                if let Some(email) = rest.split(">>>").next() {
                    if !email.is_empty() {
                        set.insert(email.to_string());
                    }
                }
            }
        }
        for email in lock(&self.online).keys() {
            if !email.is_empty() {
                set.insert(email.clone());
            }
        }
        set.into_iter().collect()
    }

    /// Xray creates an inbound's or outbound's counters with its handler, so
    /// they are listed at zero before any traffic.
    pub fn register(&self, kind: &str, tag: &str) {
        let p = self.policy;
        let (up, down) = match kind {
            "inbound" => (p.inbound_uplink, p.inbound_downlink),
            _ => (p.outbound_uplink, p.outbound_downlink),
        };
        if !self.policy.enabled || tag.is_empty() {
            return;
        }
        if up {
            self.counter_parts(kind, tag, "uplink");
        }
        if down {
            self.counter_parts(kind, tag, "downlink");
        }
    }

    /// Counters for one proxied connection, honoring the policy flags.
    pub fn traffic(&self, inbound: &str, email: &str, level: u32, outbound: &str) -> Traffic {
        if !self.policy.enabled {
            return Traffic::default();
        }
        self.ensure_known_user(email);
        let p = self.policy;
        let user_policy = crate::policy::for_level(level);
        let mut traffic = Traffic::default();
        if !email.is_empty() {
            let need_quota = user_policy.traffic_limit_bytes > 0;
            if user_policy.stats_user_uplink || p.user_uplink || need_quota {
                traffic.push_up(self.counter_parts("user", email, "uplink"));
            }
            if user_policy.stats_user_downlink || p.user_downlink || need_quota {
                traffic.push_down(self.counter_parts("user", email, "downlink"));
            }
            if need_quota {
                let up_c = self.counter_parts("user", email, "uplink");
                let down_c = self.counter_parts("user", email, "downlink");
                traffic.quota = Some(Arc::new(QuotaTracker {
                    up: up_c,
                    down: down_c,
                    limit: i64::try_from(user_policy.traffic_limit_bytes).unwrap_or(i64::MAX),
                    inbound: inbound.to_owned(),
                    email: email.to_owned(),
                    revoked: std::sync::atomic::AtomicBool::new(false),
                }));
            }
        }
        if !inbound.is_empty() {
            if p.inbound_uplink {
                traffic.push_up(self.counter_parts("inbound", inbound, "uplink"));
            }
            if p.inbound_downlink {
                traffic.push_down(self.counter_parts("inbound", inbound, "downlink"));
            }
        }
        if !outbound.is_empty() {
            if p.outbound_uplink {
                traffic.push_up(self.counter_parts("outbound", outbound, "uplink"));
            }
            if p.outbound_downlink {
                traffic.push_down(self.counter_parts("outbound", outbound, "downlink"));
            }
        }
        traffic
    }

    /// `QueryStats`: every counter whose name contains `pattern`.
    pub fn query(&self, pattern: &str, reset: bool) -> Vec<(String, i64)> {
        let counters = read_lock(&self.counters);
        let mut out: Vec<(String, i64)> = counters
            .iter()
            .filter(|(name, _)| name.contains(pattern))
            .map(|(name, c)| {
                (
                    name.clone(),
                    if reset {
                        c.swap(0, Ordering::Relaxed)
                    } else {
                        c.load(Ordering::Relaxed)
                    },
                )
            })
            .collect();
        out.sort();
        out
    }

    pub fn get_counter(&self, name: &str, reset: bool) -> Option<i64> {
        let counters = read_lock(&self.counters);
        let c = counters.get(name)?;
        Some(if reset {
            c.swap(0, Ordering::Relaxed)
        } else {
            c.load(Ordering::Relaxed)
        })
    }

    /// Marks a live connection from `ip` for `email` until the guard drops.
    pub fn connect(&'static self, email: &str, level: u32, ip: IpAddr) -> Option<OnlineGuard> {
        self.try_connect(email, level, ip).ok().flatten()
    }

    /// Marks a live connection from `ip` for `email`, enforcing opt-in
    /// `policy.levels.<level>.maxIps` and `maxConnections` when configured.
    pub fn try_connect(
        &'static self,
        email: &str,
        level: u32,
        ip: IpAddr,
    ) -> Result<Option<OnlineGuard>, &'static str> {
        if email.is_empty() {
            return Ok(None);
        }
        let user_policy = crate::policy::for_level(level);
        if user_policy.traffic_limit_bytes > 0 {
            let up = self
                .get_counter(&format!("user>>>{email}>>>traffic>>>uplink"), false)
                .unwrap_or(0)
                .max(0) as u64;
            let down = self
                .get_counter(&format!("user>>>{email}>>>traffic>>>downlink"), false)
                .unwrap_or(0)
                .max(0) as u64;
            if up.saturating_add(down) >= user_policy.traffic_limit_bytes {
                return Err("user traffic quota exceeded");
            }
        }
        let enforce_limits = user_policy.max_ips > 0 || user_policy.max_connections > 0;
        let track_online =
            self.policy.enabled && (user_policy.stats_user_online || self.policy.user_online);
        if !enforce_limits && !track_online {
            return Ok(None);
        }
        if self.policy.enabled {
            self.ensure_known_user(email);
        }
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            ip => ip,
        };
        // Xray's OnlineMap skips both loopback spellings when only tracking stats.
        if !enforce_limits
            && (ip == IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                || ip == IpAddr::V6(std::net::Ipv6Addr::LOCALHOST))
        {
            return Ok(None);
        }
        let mut online = lock(&self.online);
        if enforce_limits {
            if let Some(ips) = online.get(email) {
                if user_policy.max_ips > 0
                    && !ips.contains_key(&ip)
                    && ips.len() >= user_policy.max_ips
                {
                    return Err("user IP limit exceeded");
                }
                if user_policy.max_connections > 0 {
                    let active: usize = ips.values().map(|o| o.connections).sum();
                    if active >= user_policy.max_connections {
                        return Err("user connection limit exceeded");
                    }
                }
            }
        }
        let entry = online
            .entry(email.to_owned())
            .or_default()
            .entry(ip)
            .or_insert(Online {
                connections: 0,
                last_seen: 0,
            });
        entry.connections += 1;
        entry.last_seen = unix_now();
        Ok(Some(OnlineGuard {
            stats: self,
            email: email.to_owned(),
            ip,
        }))
    }

    /// Summary of tracked online users and total active connections for metrics.
    pub fn online_summary(&self) -> (usize, usize) {
        let online = lock(&self.online);
        let users = online.len();
        let connections = online
            .values()
            .flat_map(|ips| ips.values())
            .map(|o| o.connections)
            .sum();
        (users, connections)
    }

    /// Users with live connections and, per IP, the last time one was opened.
    pub fn online_users(&self) -> Vec<(String, Vec<(String, i64)>)> {
        let online = lock(&self.online);
        let mut users: Vec<_> = online
            .iter()
            .map(|(email, ips)| {
                let mut ips: Vec<_> = ips
                    .iter()
                    .map(|(ip, o)| (ip.to_string(), o.last_seen))
                    .collect();
                ips.sort();
                (email.clone(), ips)
            })
            .collect();
        users.sort();
        users
    }
}

pub struct OnlineGuard {
    stats: &'static Stats,
    email: String,
    ip: IpAddr,
}

impl Drop for OnlineGuard {
    fn drop(&mut self) {
        let mut online = lock(&self.stats.online);
        if let Some(ips) = online.get_mut(&self.email) {
            if let Some(entry) = ips.get_mut(&self.ip) {
                entry.connections -= 1;
                if entry.connections == 0 {
                    ips.remove(&self.ip);
                }
            }
            if ips.is_empty() {
                online.remove(&self.email);
            }
        }
    }
}

struct QuotaTracker {
    up: Arc<AtomicI64>,
    down: Arc<AtomicI64>,
    limit: i64,
    inbound: String,
    email: String,
    revoked: std::sync::atomic::AtomicBool,
}

impl QuotaTracker {
    fn check(&self) {
        if self.revoked.load(Ordering::Relaxed) {
            return;
        }
        let total = self
            .up
            .load(Ordering::Relaxed)
            .saturating_add(self.down.load(Ordering::Relaxed));
        if total >= self.limit && !self.revoked.swap(true, Ordering::Relaxed) {
            crate::log::info!(
                "user {} exceeded traffic quota ({} bytes), revoking active sessions",
                self.email,
                self.limit
            );
            crate::vless::revoke_user(&self.inbound, &self.email);
        }
    }
}

#[derive(Default, Clone)]
pub struct Traffic {
    up: [Option<Arc<AtomicI64>>; 3],
    up_len: usize,
    down: [Option<Arc<AtomicI64>>; 3],
    down_len: usize,
    access_close: Option<Arc<crate::log::AccessCloseGuard>>,
    quota: Option<Arc<QuotaTracker>>,
}

impl Traffic {
    fn push_up(&mut self, counter: Arc<AtomicI64>) {
        if self.up_len < self.up.len() {
            self.up[self.up_len] = Some(counter);
            self.up_len += 1;
        }
    }

    fn push_down(&mut self, counter: Arc<AtomicI64>) {
        if self.down_len < self.down.len() {
            self.down[self.down_len] = Some(counter);
            self.down_len += 1;
        }
    }

    pub fn with_access_close(mut self, guard: Option<Arc<crate::log::AccessCloseGuard>>) -> Self {
        self.access_close = guard;
        self
    }

    pub fn up(&self, bytes: usize) {
        if let Some(guard) = &self.access_close {
            guard.add_up(bytes);
        }
        for c in self.up[..self.up_len].iter().flatten() {
            c.fetch_add(bytes as i64, Ordering::Relaxed);
        }
        if let Some(q) = &self.quota {
            q.check();
        }
    }

    pub fn down(&self, bytes: usize) {
        if let Some(guard) = &self.access_close {
            guard.add_down(bytes);
        }
        for c in self.down[..self.down_len].iter().flatten() {
            c.fetch_add(bytes as i64, Ordering::Relaxed);
        }
        if let Some(q) = &self.quota {
            q.check();
        }
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn read_lock<T>(l: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(|e| e.into_inner())
}

fn write_lock<T>(l: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    l.write().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn leaked(policy: Policy) -> &'static Stats {
        Box::leak(Box::new(Stats::new(policy)))
    }

    #[test]
    fn counts_and_resets_like_xray() {
        let _lock = crate::policy::TEST_LOCK.lock().unwrap();
        let panel = json!({"stats": {}, "policy": {"levels": {"99": {"statsUserUplink": true, "statsUserDownlink": true}},
            "system": {"statsInboundUplink": true, "statsInboundDownlink": true, "statsOutboundUplink": false}}});
        crate::policy::init(crate::policy::PolicyManager::from_config(&panel));
        let stats = leaked(Policy::from_config(&panel));
        let t = stats.traffic("in-1", "alice", 99, "direct");
        t.up(100);
        t.down(1000);
        let all = stats.query("", false);
        assert_eq!(all.len(), 4, "outbound counters are disabled by policy");
        assert_eq!(
            stats.query("user>>>", true),
            vec![
                ("user>>>alice>>>traffic>>>downlink".into(), 1000),
                ("user>>>alice>>>traffic>>>uplink".into(), 100),
            ]
        );
        assert_eq!(
            stats.get_counter("user>>>alice>>>traffic>>>uplink", false),
            Some(0)
        );
        assert_eq!(
            stats.get_counter("inbound>>>in-1>>>traffic>>>downlink", false),
            Some(1000)
        );
    }

    #[test]
    fn no_stats_section_means_no_counters() {
        assert_eq!(
            Policy::from_config(&json!({"policy": {"levels": {"0": {"statsUserUplink": true}}}})),
            Policy::default()
        );
    }

    #[test]
    fn tracks_online_ips() {
        let _lock = crate::policy::TEST_LOCK.lock().unwrap();
        let panel = json!({"stats": {}, "policy": {"levels": {"99": {"statsUserOnline": true}}}});
        crate::policy::init(crate::policy::PolicyManager::from_config(&panel));
        let stats = leaked(Policy::from_config(&panel));
        let a = stats.connect("bob", 99, "1.2.3.4".parse().unwrap());
        let b = stats.connect("bob", 99, "::ffff:1.2.3.4".parse().unwrap());
        assert_eq!(stats.online_users()[0].1.len(), 1);
        drop(a);
        assert_eq!(stats.online_users().len(), 1);
        drop(b);
        assert!(stats.online_users().is_empty());
    }

    #[test]
    fn registers_and_tracks_user_stats() {
        let _lock = crate::policy::TEST_LOCK.lock().unwrap();
        let panel = json!({
            "stats": {},
            "policy": {
                "levels": {
                    "0": {
                        "statsUserUplink": true,
                        "statsUserDownlink": true,
                        "statsUserOnline": true
                    }
                }
            }
        });
        crate::policy::init(crate::policy::PolicyManager::from_config(&panel));
        let stats = leaked(Policy::from_config(&panel));

        stats.register_user("charlie", 0);
        assert_eq!(stats.all_users(), vec!["charlie".to_string()]);
        assert_eq!(
            stats.get_counter("user>>>charlie>>>traffic>>>uplink", false),
            Some(0)
        );
        assert_eq!(
            stats.get_counter("user>>>charlie>>>traffic>>>downlink", false),
            Some(0)
        );

        let query = stats.query("user>>>charlie", false);
        assert_eq!(
            query,
            vec![
                ("user>>>charlie>>>traffic>>>downlink".into(), 0),
                ("user>>>charlie>>>traffic>>>uplink".into(), 0),
            ]
        );

        // Even with unconfigured level (e.g. 5), level 0 fallback in policy enables tracking
        stats.register_user("david", 5);
        assert!(stats.all_users().contains(&"david".to_string()));
        assert_eq!(
            stats.get_counter("user>>>david>>>traffic>>>uplink", false),
            Some(0)
        );
    }

    #[test]
    fn enforces_max_ips_and_max_connections() {
        let _lock = crate::policy::TEST_LOCK.lock().unwrap();
        let cfg = json!({
            "policy": {
                "levels": {
                    "88": {
                        "maxIps": 2,
                        "maxConnections": 3
                    }
                }
            }
        });
        crate::policy::init(crate::policy::PolicyManager::from_config(&cfg));
        let stats = leaked(Policy::default());

        let g1 = stats
            .try_connect("eve", 88, "203.0.113.1".parse().unwrap())
            .unwrap();
        let g2 = stats
            .try_connect("eve", 88, "203.0.113.1".parse().unwrap())
            .unwrap();
        let g3 = stats
            .try_connect("eve", 88, "203.0.113.2".parse().unwrap())
            .unwrap();
        assert_eq!(stats.online_summary(), (1, 3));

        // 3rd distinct IP rejected by maxIps
        assert_eq!(
            stats
                .try_connect("eve", 88, "203.0.113.3".parse().unwrap())
                .err(),
            Some("user IP limit exceeded")
        );
        // 4th connection from existing IP rejected by maxConnections
        assert_eq!(
            stats
                .try_connect("eve", 88, "203.0.113.1".parse().unwrap())
                .err(),
            Some("user connection limit exceeded")
        );

        drop(g3);
        assert_eq!(stats.online_summary(), (1, 2));
        // After dropping IP .2, IP .3 is allowed again
        let g4 = stats
            .try_connect("eve", 88, "203.0.113.3".parse().unwrap())
            .unwrap();
        assert_eq!(stats.online_summary(), (1, 3));
        drop((g1, g2, g4));
        assert_eq!(stats.online_summary(), (0, 0));
    }
}
