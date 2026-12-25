//! Pre-auth per-IP token-bucket rate limiter protecting TLS/REALITY/XHTTP
//! handshakes against handshake floods.
//!
//! Configured via opt-in `policy.system.maxHandshakesPerSec` (0 = disabled).
//! When disabled, `allow()` performs a single relaxed atomic load.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::Instant;

const MAX_TRACKED_IPS: usize = 32_768;

static MAX_PER_SEC: AtomicU32 = AtomicU32::new(0);

struct Bucket {
    tokens: f64,
    last: Instant,
}

static BUCKETS: LazyLock<Mutex<HashMap<IpAddr, Bucket>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Updates the global per-IP handshake rate limit (0 disables limiting).
pub fn configure(max_per_sec: u32) {
    MAX_PER_SEC.store(max_per_sec, Ordering::Relaxed);
}

/// Returns `true` if `ip` is permitted to proceed with a new handshake.
pub fn allow(ip: IpAddr) -> bool {
    let rate = MAX_PER_SEC.load(Ordering::Relaxed);
    if rate == 0 {
        return true;
    }
    allow_with_rate(ip, rate, Instant::now())
}

fn allow_with_rate(ip: IpAddr, rate: u32, now: Instant) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        other => other,
    };
    let rate_f = f64::from(rate);
    let burst = (rate_f * 2.0).max(1.0);

    let mut map = BUCKETS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if map.len() >= MAX_TRACKED_IPS && !map.contains_key(&ip) {
        map.retain(|_, b| now.duration_since(b.last).as_secs() < 60);
        if map.len() >= MAX_TRACKED_IPS {
            // Table is saturated by spoofed/distributed IPs; fail open for
            // eviction rather than leaking memory.
            map.clear();
        }
    }

    let entry = map.entry(ip).or_insert(Bucket {
        tokens: burst,
        last: now,
    });
    let elapsed = now.duration_since(entry.last).as_secs_f64();
    entry.tokens = (entry.tokens + elapsed * rate_f).min(burst);
    entry.last = now;
    if entry.tokens >= 1.0 {
        entry.tokens -= 1.0;
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn token_bucket_enforces_rate_and_refills() {
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        let t0 = Instant::now();
        // rate=2 => burst=4
        assert!(allow_with_rate(ip, 2, t0));
        assert!(allow_with_rate(ip, 2, t0));
        assert!(allow_with_rate(ip, 2, t0));
        assert!(allow_with_rate(ip, 2, t0));
        assert!(!allow_with_rate(ip, 2, t0));
        // After 1 second, 2 tokens refill.
        let t1 = t0 + Duration::from_secs(1);
        assert!(allow_with_rate(ip, 2, t1));
        assert!(allow_with_rate(ip, 2, t1));
        assert!(!allow_with_rate(ip, 2, t1));
    }
}
