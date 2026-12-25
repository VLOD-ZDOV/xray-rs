//! Runtime timeouts, buffer sizes, and per-user stats configured by the `policy` section.

use serde_json::Value;
use std::collections::HashMap;
use std::sync::RwLock;
use std::time::Duration;

const MAX_BUFFER_SIZE: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicySettings {
    pub handshake: Duration,
    pub conn_idle: Duration,
    pub uplink_only: Duration,
    pub downlink_only: Duration,
    pub buffer_size: usize,
    pub stats_user_uplink: bool,
    pub stats_user_downlink: bool,
    pub stats_user_online: bool,
    /// Opt-in per-user limit on concurrent distinct client IPs (0 = unlimited).
    pub max_ips: usize,
    /// Opt-in per-user limit on concurrent active connections (0 = unlimited).
    pub max_connections: usize,
    /// Opt-in per-connection speed limit in bytes/sec (0 = unlimited).
    pub speed_limit_bytes_per_sec: u64,
    /// Opt-in per-user total traffic quota in bytes (0 = unlimited).
    pub traffic_limit_bytes: u64,
}

impl Default for PolicySettings {
    fn default() -> Self {
        Self {
            handshake: Duration::from_secs(60),
            conn_idle: Duration::from_secs(300),
            uplink_only: Duration::from_secs(1),
            downlink_only: Duration::from_secs(1),
            buffer_size: 32 * 1024,
            stats_user_uplink: false,
            stats_user_downlink: false,
            stats_user_online: false,
            max_ips: 0,
            max_connections: 0,
            speed_limit_bytes_per_sec: 0,
            traffic_limit_bytes: 0,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct PolicyManager {
    levels: HashMap<u32, PolicySettings>,
    default_policy: PolicySettings,
    pub max_handshakes_per_sec: u32,
}

impl PolicyManager {
    pub fn from_config(root: &Value) -> Self {
        let mut mgr = Self::default();
        if let Some(levels) = root.pointer("/policy/levels").and_then(Value::as_object) {
            for (key, val) in levels {
                if let Ok(lvl) = key.parse::<u32>() {
                    let mut settings = mgr.default_policy;
                    let secs = |name: &str| {
                        val.get(name)
                            .and_then(Value::as_u64)
                            .map(Duration::from_secs)
                    };
                    if let Some(v) = secs("handshake") {
                        settings.handshake = v;
                    }
                    if let Some(v) = secs("connIdle") {
                        settings.conn_idle = v;
                    }
                    if let Some(v) = secs("uplinkOnly") {
                        settings.uplink_only = v;
                    }
                    if let Some(v) = secs("downlinkOnly") {
                        settings.downlink_only = v;
                    }
                    if let Some(kib) = val.get("bufferSize").and_then(Value::as_u64) {
                        if let Some(bytes) = kib
                            .checked_mul(1024)
                            .and_then(|b| usize::try_from(b).ok())
                            .filter(|&b| b > 0)
                        {
                            // Each connection allocates this per direction; an absurd
                            // value would abort the process on allocation failure.
                            if bytes > MAX_BUFFER_SIZE {
                                crate::log::warn!(
                                    "policy level {lvl}: bufferSize {kib} KiB exceeds 16 MiB, clamped"
                                );
                            }
                            settings.buffer_size = bytes.min(MAX_BUFFER_SIZE);
                        }
                    }
                    if let Some(b) = val.get("statsUserUplink").and_then(Value::as_bool) {
                        settings.stats_user_uplink = b;
                    }
                    if let Some(b) = val.get("statsUserDownlink").and_then(Value::as_bool) {
                        settings.stats_user_downlink = b;
                    }
                    if let Some(b) = val.get("statsUserOnline").and_then(Value::as_bool) {
                        settings.stats_user_online = b;
                    }
                    if let Some(v) = val.get("maxIps").and_then(Value::as_u64) {
                        settings.max_ips = usize::try_from(v).unwrap_or(usize::MAX);
                    }
                    if let Some(v) = val.get("maxConnections").and_then(Value::as_u64) {
                        settings.max_connections = usize::try_from(v).unwrap_or(usize::MAX);
                    }
                    if let Some(kbps) = val.get("speedLimitKbps").and_then(Value::as_u64) {
                        settings.speed_limit_bytes_per_sec = kbps.saturating_mul(1024);
                    }
                    if let Some(limit) = val.get("trafficLimitBytes").and_then(Value::as_u64) {
                        settings.traffic_limit_bytes = limit;
                    }
                    mgr.levels.insert(lvl, settings);
                }
            }
        }
        if let Some(v) = root
            .pointer("/policy/system/maxHandshakesPerSec")
            .and_then(Value::as_u64)
        {
            mgr.max_handshakes_per_sec = u32::try_from(v).unwrap_or(u32::MAX);
        }
        mgr
    }

    pub fn for_level(&self, level: u32) -> PolicySettings {
        self.levels
            .get(&level)
            .copied()
            .unwrap_or(self.default_policy)
    }
}

static POLICY_MANAGER: RwLock<Option<PolicyManager>> = RwLock::new(None);

#[cfg(test)]
pub static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn init(manager: PolicyManager) {
    if let Ok(mut lock) = POLICY_MANAGER.write() {
        if let Some(existing) = lock.as_mut() {
            existing.levels.extend(manager.levels);
            existing.default_policy = manager.default_policy;
            if manager.max_handshakes_per_sec > 0 {
                existing.max_handshakes_per_sec = manager.max_handshakes_per_sec;
            }
        } else {
            *lock = Some(manager);
        }
    }
}

#[allow(dead_code)]
pub fn init_single(settings: PolicySettings) {
    if let Ok(mut lock) = POLICY_MANAGER.write() {
        let mgr = lock.get_or_insert_with(PolicyManager::default);
        mgr.levels.insert(0, settings);
    }
}

pub fn for_level(level: u32) -> PolicySettings {
    if let Ok(lock) = POLICY_MANAGER.read() {
        if let Some(mgr) = lock.as_ref() {
            return mgr.for_level(level);
        }
    }
    PolicySettings::default()
}

pub fn get() -> PolicySettings {
    for_level(0)
}

pub fn max_handshakes_per_sec() -> u32 {
    if let Ok(lock) = POLICY_MANAGER.read() {
        if let Some(mgr) = lock.as_ref() {
            return mgr.max_handshakes_per_sec;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_multiple_levels() {
        let root = serde_json::json!({"policy": {"levels": {
            "0": {
                "handshake": 10, "connIdle": 60, "uplinkOnly": 3, "downlinkOnly": 7,
                "bufferSize": 64, "statsUserOnline": true
            },
            "1": {
                "handshake": 5, "connIdle": 120, "uplinkOnly": 1, "downlinkOnly": 2,
                "bufferSize": 128, "statsUserUplink": true, "statsUserDownlink": true
            }
        }}});
        let manager = PolicyManager::from_config(&root);
        let l0 = manager.for_level(0);
        assert_eq!(l0.handshake, Duration::from_secs(10));
        assert_eq!(l0.conn_idle, Duration::from_secs(60));
        assert_eq!(l0.uplink_only, Duration::from_secs(3));
        assert_eq!(l0.downlink_only, Duration::from_secs(7));
        assert_eq!(l0.buffer_size, 64 * 1024);
        assert!(l0.stats_user_online);
        assert!(!l0.stats_user_uplink);
        assert!(!l0.stats_user_downlink);

        let l1 = manager.for_level(1);
        assert_eq!(l1.handshake, Duration::from_secs(5));
        assert_eq!(l1.conn_idle, Duration::from_secs(120));
        assert_eq!(l1.uplink_only, Duration::from_secs(1));
        assert_eq!(l1.downlink_only, Duration::from_secs(2));
        assert_eq!(l1.buffer_size, 128 * 1024);
        assert!(!l1.stats_user_online);
        assert!(l1.stats_user_uplink);
        assert!(l1.stats_user_downlink);

        let l99 = manager.for_level(99);
        assert_eq!(l99, PolicySettings::default());

        assert_eq!(
            PolicyManager::from_config(&serde_json::json!({})).for_level(0),
            PolicySettings::default()
        );
    }

    #[test]
    fn defaults_follow_xray_and_oversized_buffer_is_ignored() {
        let d = PolicySettings::default();
        assert_eq!(d.handshake, Duration::from_secs(60));
        assert_eq!(d.uplink_only, Duration::from_secs(1));
        assert_eq!(d.downlink_only, Duration::from_secs(1));
        let root =
            serde_json::json!({"policy": {"levels": {"0": {"bufferSize": 18014398509481984u64}}}});
        assert_eq!(
            PolicyManager::from_config(&root).for_level(0).buffer_size,
            d.buffer_size
        );
    }

    #[test]
    fn empty_policy_object_uses_defaults() {
        assert_eq!(
            PolicyManager::from_config(&serde_json::json!({"policy":{}})).for_level(0),
            PolicySettings::default()
        );
    }
    #[test]
    fn missing_policy_uses_defaults() {
        assert_eq!(
            PolicyManager::from_config(&serde_json::json!({})).for_level(4),
            PolicySettings::default()
        );
    }
    #[test]
    fn non_object_levels_are_ignored() {
        assert_eq!(
            PolicyManager::from_config(&serde_json::json!({"policy":{"levels":[]}})).for_level(0),
            PolicySettings::default()
        );
    }
    #[test]
    fn non_numeric_level_names_are_ignored() {
        let m = PolicyManager::from_config(
            &serde_json::json!({"policy":{"levels":{"bad":{"handshake":1}}}}),
        );
        assert_eq!(m.for_level(0).handshake, Duration::from_secs(60));
    }
    #[test]
    fn leading_zero_level_key_maps_to_integer_level() {
        let m = PolicyManager::from_config(
            &serde_json::json!({"policy":{"levels":{"01":{"handshake":12}}}}),
        );
        assert_eq!(m.for_level(1).handshake, Duration::from_secs(12));
    }
    #[test]
    fn negative_timeout_is_ignored() {
        let m = PolicyManager::from_config(
            &serde_json::json!({"policy":{"levels":{"0":{"handshake":-1}}}}),
        );
        assert_eq!(m.for_level(0).handshake, Duration::from_secs(60));
    }
    #[test]
    fn string_timeout_is_ignored() {
        let m = PolicyManager::from_config(
            &serde_json::json!({"policy":{"levels":{"0":{"connIdle":"9"}}}}),
        );
        assert_eq!(m.for_level(0).conn_idle, Duration::from_secs(300));
    }
    #[test]
    fn each_timeout_can_be_overridden_independently() {
        let m = PolicyManager::from_config(
            &serde_json::json!({"policy":{"levels":{"0":{"uplinkOnly":9}}}}),
        );
        let p = m.for_level(0);
        assert_eq!(p.uplink_only, Duration::from_secs(9));
        assert_eq!(p.downlink_only, Duration::from_secs(1));
    }
    #[test]
    fn zero_timeout_is_a_valid_override() {
        let m = PolicyManager::from_config(
            &serde_json::json!({"policy":{"levels":{"0":{"handshake":0}}}}),
        );
        assert_eq!(m.for_level(0).handshake, Duration::ZERO);
    }
    #[test]
    fn zero_buffer_size_does_not_replace_default() {
        let m = PolicyManager::from_config(
            &serde_json::json!({"policy":{"levels":{"0":{"bufferSize":0}}}}),
        );
        assert_eq!(m.for_level(0).buffer_size, 32 * 1024);
    }
    #[test]
    fn buffer_size_is_converted_from_kibibytes() {
        let m = PolicyManager::from_config(
            &serde_json::json!({"policy":{"levels":{"0":{"bufferSize":2}}}}),
        );
        assert_eq!(m.for_level(0).buffer_size, 2048);
    }
    #[test]
    fn buffer_size_is_capped_at_sixteen_mibibytes() {
        let m = PolicyManager::from_config(
            &serde_json::json!({"policy":{"levels":{"0":{"bufferSize":20000}}}}),
        );
        assert_eq!(m.for_level(0).buffer_size, MAX_BUFFER_SIZE);
    }
    #[test]
    fn stats_flags_require_boolean_values() {
        let m = PolicyManager::from_config(
            &serde_json::json!({"policy":{"levels":{"0":{"statsUserUplink":1}}}}),
        );
        assert!(!m.for_level(0).stats_user_uplink);
    }
    #[test]
    fn stats_flags_accept_false_override() {
        let m = PolicyManager::from_config(
            &serde_json::json!({"policy":{"levels":{"0":{"statsUserOnline":true}}}}),
        );
        assert!(m.for_level(0).stats_user_online);
    }
    #[test]
    fn multiple_levels_do_not_leak_settings() {
        let m = PolicyManager::from_config(
            &serde_json::json!({"policy":{"levels":{"2":{"bufferSize":8},"3":{"handshake":4}}}}),
        );
        assert_eq!(m.for_level(2).handshake, Duration::from_secs(60));
        assert_eq!(m.for_level(3).buffer_size, 32 * 1024);
    }

    #[test]
    fn parses_opt_in_user_limits() {
        let m = PolicyManager::from_config(&serde_json::json!({
            "policy": {"levels": {"7": {
                "maxIps": 3,
                "maxConnections": 50,
                "speedLimitKbps": 512
            }}}
        }));
        let p = m.for_level(7);
        assert_eq!(p.max_ips, 3);
        assert_eq!(p.max_connections, 50);
        assert_eq!(p.speed_limit_bytes_per_sec, 512 * 1024);
    }
}
