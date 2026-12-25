//! Cleanroom reader and matcher for sing-box binary Rule-Set (`.srs`) files
//! (versions 1..=3): zlib-compressed compact rules with succinct domain trie,
//! O(log N) IPv4/IPv6 range sets, domain keywords/regexes, ports, networks,
//! and logical AND/OR/invert rules.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, RwLock};
use std::time::Duration;

use flate2::read::ZlibDecoder;
use regex::Regex;

use crate::routing::Query;
use xray_config::Network;

const SRS_MAGIC: &[u8; 3] = b"SRS";
const MAX_SRS_UNCOMPRESSED: usize = 64 * 1024 * 1024;
const MAX_RULE_DEPTH: usize = 16;

// Rule item tags in SRS binary format.
const ITEM_QUERY_TYPE: u8 = 0x00;
const ITEM_NETWORK: u8 = 0x01;
const ITEM_DOMAIN: u8 = 0x02;
const ITEM_DOMAIN_KEYWORD: u8 = 0x03;
const ITEM_DOMAIN_REGEX: u8 = 0x04;
const ITEM_SOURCE_IP_CIDR: u8 = 0x05;
const ITEM_IP_CIDR: u8 = 0x06;
const ITEM_SOURCE_PORT: u8 = 0x07;
const ITEM_SOURCE_PORT_RANGE: u8 = 0x08;
const ITEM_PORT: u8 = 0x09;
const ITEM_PORT_RANGE: u8 = 0x0A;
const ITEM_PROCESS_NAME: u8 = 0x0B;
const ITEM_PROCESS_PATH: u8 = 0x0C;
const ITEM_PACKAGE_NAME: u8 = 0x0D;
const ITEM_WIFI_SSID: u8 = 0x0E;
const ITEM_WIFI_BSSID: u8 = 0x0F;
const ITEM_ADGUARD_DOMAIN: u8 = 0x10;
const ITEM_PROCESS_PATH_REGEX: u8 = 0x11;
const ITEM_NETWORK_TYPE: u8 = 0x12;
const ITEM_NETWORK_IS_EXPENSIVE: u8 = 0x13;
const ITEM_NETWORK_IS_CONSTRAINED: u8 = 0x14;
const ITEM_NETWORK_INTERFACE_ADDR: u8 = 0x15;
const ITEM_DEFAULT_INTERFACE_ADDR: u8 = 0x16;
const ITEM_FINAL: u8 = 0xFF;

static SRS_CACHE: LazyLock<RwLock<HashMap<PathBuf, Arc<SrsRuleSet>>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

/// Thread-safe handle to a static or auto-updating remote `.srs` rule-set.
#[derive(Debug, Clone)]
pub struct SrsHandle {
    inner: Arc<RwLock<Arc<SrsRuleSet>>>,
}

impl SrsHandle {
    pub fn from_static(rs: Arc<SrsRuleSet>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(rs)),
        }
    }

    pub fn matches(&self, query: &Query<'_>, ip: Option<IpAddr>) -> bool {
        let current = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        current.matches(query, ip)
    }

    /// Creates a handle backed by a remote `https://` `.srs` URL with optional
    /// disk caching and periodic background refresh. If a cached file exists on
    /// disk it is loaded immediately; otherwise starts empty until the first
    /// download completes. Safe to call during `-test` (no network I/O outside
    /// a running Tokio runtime).
    pub fn remote(
        tag: &str,
        url: &str,
        update_interval: Duration,
        cache_dir: Option<PathBuf>,
    ) -> Result<Self, String> {
        if !url.starts_with("https://") {
            return Err(format!("srs remote ruleSet {tag:?}: URL must use https://"));
        }
        let cache_file = cache_dir.as_ref().map(|d| d.join(cache_filename(tag, url)));
        let initial = cache_file
            .as_ref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|raw| SrsRuleSet::decode(&raw).ok())
            .map(Arc::new)
            .unwrap_or_else(|| {
                Arc::new(SrsRuleSet {
                    version: 3,
                    rules: Vec::new(),
                })
            });

        let inner = Arc::new(RwLock::new(initial));
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let inner_bg = Arc::clone(&inner);
            let tag_s = tag.to_owned();
            let url_s = url.to_owned();
            let interval = update_interval.max(Duration::from_secs(60));
            rt.spawn(async move {
                loop {
                    match crate::geodata_updater::download_https(&url_s).await {
                        Ok(raw) => match SrsRuleSet::decode(&raw) {
                            Ok(parsed) => {
                                let rules_n = parsed.rules.len();
                                *inner_bg
                                    .write()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                    Arc::new(parsed);
                                if let Some(dir) = &cache_dir {
                                    let fname = cache_filename(&tag_s, &url_s);
                                    let _ = crate::geodata_updater::write_atomic(dir, &fname, &raw);
                                }
                                crate::log::info!(
                                    "srs: updated remote ruleSet {tag_s:?} ({rules_n} rules)"
                                );
                            }
                            Err(e) => {
                                crate::log::warn!(
                                    "srs: failed to decode remote ruleSet {tag_s:?}: {e}"
                                );
                            }
                        },
                        Err(e) => {
                            crate::log::warn!("srs: failed to fetch remote ruleSet {tag_s:?}: {e}");
                        }
                    }
                    tokio::time::sleep(interval).await;
                }
            });
        }
        Ok(Self { inner })
    }
}

fn cache_filename(tag: &str, url: &str) -> String {
    let base: String = if !tag.is_empty() {
        tag.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    } else {
        let mut h: u64 = 0xcbf29ce484222325;
        for b in url.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x100000001b3);
        }
        format!("remote_{h:016x}")
    };
    format!("{base}.srs")
}

/// Parses a sing-box style duration like `"24h"`, `"30m"`, `"1d"`, `"3600s"`, or integer seconds.
pub fn parse_update_interval(val: Option<&serde_json::Value>) -> Duration {
    const DEFAULT_SECS: u64 = 24 * 3600;
    let Some(v) = val else {
        return Duration::from_secs(DEFAULT_SECS);
    };
    if let Some(secs) = v.as_u64() {
        return Duration::from_secs(secs.max(60));
    }
    let Some(s) = v.as_str() else {
        return Duration::from_secs(DEFAULT_SECS);
    };
    let s = s.trim();
    if let Ok(secs) = s.parse::<u64>() {
        return Duration::from_secs(secs.max(60));
    }
    let (num_str, mult) = if let Some(n) = s.strip_suffix('d') {
        (n, 86400u64)
    } else if let Some(n) = s.strip_suffix('h') {
        (n, 3600u64)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60u64)
    } else if let Some(n) = s.strip_suffix('s') {
        (n, 1u64)
    } else {
        return Duration::from_secs(DEFAULT_SECS);
    };
    num_str
        .trim()
        .parse::<u64>()
        .ok()
        .map(|n| Duration::from_secs(n.saturating_mul(mult).max(60)))
        .unwrap_or_else(|| Duration::from_secs(DEFAULT_SECS))
}

#[derive(Debug)]
pub struct SrsRuleSet {
    pub version: u8,
    pub rules: Vec<SrsRule>,
}

#[derive(Debug)]
pub enum SrsRule {
    Default(Box<DefaultSrsRule>),
    Logical {
        is_or: bool,
        rules: Vec<SrsRule>,
        invert: bool,
    },
}

#[derive(Debug, Default)]
pub struct DefaultSrsRule {
    pub networks: Vec<String>,
    pub domain_trie: Option<DomainTrie>,
    pub domain_keywords: Vec<String>,
    pub domain_regexes: Vec<Regex>,
    pub ip_ranges: Option<IpRangeSet>,
    pub source_ip_ranges: Option<IpRangeSet>,
    pub ports: Vec<u16>,
    pub port_ranges: Vec<(u16, u16)>,
    pub source_ports: Vec<u16>,
    pub source_port_ranges: Vec<(u16, u16)>,
    pub process_names: Vec<String>,
    pub process_paths: Vec<String>,
    pub invert: bool,
}

/// Cleanroom succinct domain trie (LOUDS-style prefix/suffix matcher) used in
/// SRS `ITEM_DOMAIN`. Domains are stored reversed in UTF-8 bytes; a leaf byte
/// with the high bit (`0x80`) or terminal prefix sentinel marks a suffix match.
#[derive(Debug)]
pub struct DomainTrie {
    labels: Vec<u8>,
    label_bitmap: Vec<u64>,
    has_child_bitmap: Vec<u64>,
    is_leaf_bitmap: Vec<u64>,
    /// Precomputed rank tables for O(1) rank/select lookups.
    label_ranks: Vec<u32>,
    child_ranks: Vec<u32>,
}

impl DomainTrie {
    fn from_parts(
        labels: Vec<u8>,
        label_bitmap: Vec<u64>,
        has_child_bitmap: Vec<u64>,
        is_leaf_bitmap: Vec<u64>,
    ) -> Self {
        let label_ranks = build_rank_table(&label_bitmap);
        let child_ranks = build_rank_table(&has_child_bitmap);
        Self {
            labels,
            label_bitmap,
            has_child_bitmap,
            is_leaf_bitmap,
            label_ranks,
            child_ranks,
        }
    }

    pub fn matches(&self, domain: &str) -> bool {
        if self.labels.is_empty() || domain.is_empty() {
            return false;
        }
        // Reverse domain bytes (lowercased, without trailing dot).
        let trimmed = domain.trim_end_matches('.');
        let rev: Vec<u8> = trimmed
            .bytes()
            .rev()
            .map(|b| b.to_ascii_lowercase())
            .collect();
        self.match_reversed(&rev)
    }

    fn match_reversed(&self, rev: &[u8]) -> bool {
        let mut node_id: usize = 0;
        let mut pos: usize = 0;
        loop {
            let start = self.select_label(node_id);
            let end = self.select_label(node_id + 1).min(self.labels.len());
            if start >= end {
                return false;
            }
            // Check suffix wildcard sentinel (0x01 = prefix match in reversed domain).
            if let Ok(idx) = self.labels[start..end].binary_search(&0x01) {
                let bit_idx = start + idx;
                if get_bit(&self.is_leaf_bitmap, bit_idx) {
                    return true;
                }
            }
            if pos >= rev.len() {
                return false;
            }
            let target = rev[pos];
            let Ok(rel) = self.labels[start..end].binary_search(&target) else {
                return false;
            };
            let bit_idx = start + rel;
            pos += 1;
            if pos == rev.len() && get_bit(&self.is_leaf_bitmap, bit_idx) {
                return true;
            }
            if !get_bit(&self.has_child_bitmap, bit_idx) {
                return false;
            }
            node_id = rank1(&self.has_child_bitmap, &self.child_ranks, bit_idx);
        }
    }

    fn select_label(&self, nth_zero_based: usize) -> usize {
        if nth_zero_based == 0 {
            return 0;
        }
        // Find the `nth_zero_based`-th set bit in label_bitmap (1-indexed).
        let target = nth_zero_based as u32;
        let word_idx = self
            .label_ranks
            .partition_point(|&r| r < target)
            .saturating_sub(1);
        if word_idx >= self.label_bitmap.len() {
            return self.labels.len();
        }
        let mut rem = target - self.label_ranks[word_idx];
        let mut word = self.label_bitmap[word_idx];
        while word != 0 {
            let tz = word.trailing_zeros() as usize;
            if rem == 1 {
                return word_idx * 64 + tz;
            }
            rem -= 1;
            word &= word - 1;
        }
        self.labels.len()
    }
}

fn build_rank_table(words: &[u64]) -> Vec<u32> {
    let mut ranks = Vec::with_capacity(words.len() + 1);
    let mut acc: u32 = 0;
    for &w in words {
        ranks.push(acc);
        acc = acc.saturating_add(w.count_ones());
    }
    ranks.push(acc);
    ranks
}

fn get_bit(words: &[u64], idx: usize) -> bool {
    let w = idx / 64;
    let b = idx % 64;
    words.get(w).is_some_and(|word| (word >> b) & 1 != 0)
}

fn rank1(words: &[u64], ranks: &[u32], idx: usize) -> usize {
    let w = idx / 64;
    let b = idx % 64;
    let base = ranks.get(w).copied().unwrap_or(0) as usize;
    let word = words.get(w).copied().unwrap_or(0);
    let mask = if b == 63 {
        u64::MAX
    } else {
        (1u64 << (b + 1)) - 1
    };
    base + (word & mask).count_ones() as usize
}

/// Sorted inclusive IPv4 and IPv6 range sets with O(log N) binary search.
#[derive(Debug, Default)]
pub struct IpRangeSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl IpRangeSet {
    pub fn matches(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let x = u32::from(v4);
                let idx = self.v4.partition_point(|&(start, _)| start <= x);
                idx > 0 && x <= self.v4[idx - 1].1
            }
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return self.matches(IpAddr::V4(v4));
                }
                let x = u128::from(v6);
                let idx = self.v6.partition_point(|&(start, _)| start <= x);
                idx > 0 && x <= self.v6[idx - 1].1
            }
        }
    }
}

impl SrsRuleSet {
    /// Loads and caches an `.srs` file from `path` (or inside `asset_dirs`).
    pub fn load(path_str: &str, asset_dirs: &[PathBuf]) -> Result<Arc<Self>, String> {
        let resolved = resolve_srs_path(path_str, asset_dirs)?;
        if let Some(cached) = SRS_CACHE
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&resolved)
        {
            return Ok(Arc::clone(cached));
        }
        let raw = std::fs::read(&resolved)
            .map_err(|e| format!("srs: failed to read {}: {e}", resolved.display()))?;
        let parsed = Arc::new(Self::decode(&raw)?);
        SRS_CACHE
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(resolved, Arc::clone(&parsed));
        Ok(parsed)
    }

    /// Decodes raw `.srs` binary bytes.
    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < 4 || &raw[..3] != SRS_MAGIC {
            return Err("srs: invalid magic header (expected \"SRS\")".into());
        }
        let version = raw[3];
        if !(1..=3).contains(&version) {
            return Err(format!("srs: unsupported version {version}"));
        }
        let mut decoder = ZlibDecoder::new(&raw[4..]);
        let mut plain = Vec::new();
        (&mut decoder)
            .take((MAX_SRS_UNCOMPRESSED + 1) as u64)
            .read_to_end(&mut plain)
            .map_err(|e| format!("srs: zlib decompress failed: {e}"))?;
        if plain.len() > MAX_SRS_UNCOMPRESSED {
            return Err("srs: uncompressed payload exceeds 64 MiB limit".into());
        }
        let mut r = BinReader::new(&plain);
        let count = r.read_uvarint()? as usize;
        if count > 100_000 {
            return Err(format!("srs: rule count {count} out of bounds"));
        }
        let mut rules = Vec::with_capacity(count);
        for _ in 0..count {
            rules.push(read_rule(&mut r, version, 0)?);
        }
        Ok(Self { version, rules })
    }

    pub fn matches(&self, query: &Query<'_>, ip: Option<IpAddr>) -> bool {
        self.rules.iter().any(|rule| rule.matches(query, ip))
    }

    #[allow(dead_code)]
    pub fn matches_domain(&self, domain: &str) -> bool {
        self.rules.iter().any(|rule| rule.matches_domain(domain))
    }

    #[allow(dead_code)]
    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        self.rules.iter().any(|rule| rule.matches_ip(ip))
    }
}

impl SrsRule {
    pub fn matches(&self, query: &Query<'_>, ip: Option<IpAddr>) -> bool {
        match self {
            Self::Default(r) => r.matches(query, ip),
            Self::Logical {
                is_or,
                rules,
                invert,
            } => {
                let matched = if *is_or {
                    rules.iter().any(|sub| sub.matches(query, ip))
                } else {
                    rules.iter().all(|sub| sub.matches(query, ip))
                };
                matched != *invert
            }
        }
    }

    pub fn matches_domain(&self, domain: &str) -> bool {
        match self {
            Self::Default(r) => {
                let m = r.matches_domain_only(domain);
                m != r.invert
            }
            Self::Logical {
                is_or,
                rules,
                invert,
            } => {
                let m = if *is_or {
                    rules.iter().any(|sub| sub.matches_domain(domain))
                } else {
                    rules.iter().all(|sub| sub.matches_domain(domain))
                };
                m != *invert
            }
        }
    }

    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        match self {
            Self::Default(r) => {
                let m = r.ip_ranges.as_ref().is_some_and(|set| set.matches(ip));
                m != r.invert
            }
            Self::Logical {
                is_or,
                rules,
                invert,
            } => {
                let m = if *is_or {
                    rules.iter().any(|sub| sub.matches_ip(ip))
                } else {
                    rules.iter().all(|sub| sub.matches_ip(ip))
                };
                m != *invert
            }
        }
    }
}

impl DefaultSrsRule {
    fn matches_domain_only(&self, domain: &str) -> bool {
        if let Some(trie) = &self.domain_trie {
            if trie.matches(domain) {
                return true;
            }
        }
        let lower = domain.to_ascii_lowercase();
        if self.domain_keywords.iter().any(|kw| lower.contains(kw)) {
            return true;
        }
        if self.domain_regexes.iter().any(|re| re.is_match(&lower)) {
            return true;
        }
        false
    }

    fn matches(&self, query: &Query<'_>, ip_override: Option<IpAddr>) -> bool {
        let mut has_cond = false;

        if !self.networks.is_empty() {
            has_cond = true;
            let net = match query.network {
                Network::Tcp => "tcp",
                Network::Udp => "udp",
            };
            if !self.networks.iter().any(|n| n.eq_ignore_ascii_case(net)) {
                return self.invert;
            }
        }

        let has_domain_cond = self.domain_trie.is_some()
            || !self.domain_keywords.is_empty()
            || !self.domain_regexes.is_empty();
        if has_domain_cond {
            has_cond = true;
            let Some(domain) = query.domain else {
                return self.invert;
            };
            if !self.matches_domain_only(domain) {
                return self.invert;
            }
        }

        if let Some(ip_set) = &self.ip_ranges {
            has_cond = true;
            let Some(ip) = ip_override.or(query.ip) else {
                return self.invert;
            };
            if !ip_set.matches(ip) {
                return self.invert;
            }
        }

        if let Some(src_set) = &self.source_ip_ranges {
            has_cond = true;
            if !src_set.matches(query.source.ip()) {
                return self.invert;
            }
        }

        if !self.ports.is_empty() || !self.port_ranges.is_empty() {
            has_cond = true;
            let ok = self.ports.contains(&query.port)
                || self
                    .port_ranges
                    .iter()
                    .any(|&(s, e)| query.port >= s && query.port <= e);
            if !ok {
                return self.invert;
            }
        }

        if !self.source_ports.is_empty() || !self.source_port_ranges.is_empty() {
            has_cond = true;
            let sp = query.source.port();
            let ok = self.source_ports.contains(&sp)
                || self
                    .source_port_ranges
                    .iter()
                    .any(|&(s, e)| sp >= s && sp <= e);
            if !ok {
                return self.invert;
            }
        }

        if !self.process_names.is_empty() || !self.process_paths.is_empty() {
            has_cond = true;
            let Some(info) = query.get_process_info() else {
                return self.invert;
            };
            let ok = self.process_names.iter().any(|n| n == &info.name)
                || self.process_paths.iter().any(|p| p == &info.abs_path);
            if !ok {
                return self.invert;
            }
        }

        if !has_cond {
            return false;
        }
        !self.invert
    }
}

fn resolve_srs_path(raw: &str, asset_dirs: &[PathBuf]) -> Result<PathBuf, String> {
    let p = Path::new(raw);
    if p.is_file() {
        return Ok(p.to_path_buf());
    }
    if !raw.contains('/') && !raw.contains('\\') && !raw.contains("..") {
        for dir in asset_dirs {
            let candidate = dir.join(raw);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    Err(format!("srs: rule-set file not found: {raw:?}"))
}

struct BinReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        let b = *self.data.get(self.pos).ok_or("srs: unexpected EOF")?;
        self.pos += 1;
        Ok(b)
    }

    fn read_u16_be(&mut self) -> Result<u16, String> {
        let s = self.read_bytes(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    fn read_u64_be(&mut self) -> Result<u64, String> {
        let s = self.read_bytes(8)?;
        Ok(u64::from_be_bytes(s.try_into().unwrap()))
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(len).ok_or("srs: length overflow")?;
        let slice = self.data.get(self.pos..end).ok_or("srs: unexpected EOF")?;
        self.pos = end;
        Ok(slice)
    }

    fn read_uvarint(&mut self) -> Result<u64, String> {
        let mut x: u64 = 0;
        let mut s: u32 = 0;
        for _ in 0..10 {
            let b = self.read_u8()?;
            if b < 0x80 {
                return Ok(x | (u64::from(b) << s));
            }
            x |= u64::from(b & 0x7f) << s;
            s += 7;
        }
        Err("srs: varint overflow".into())
    }

    fn read_string(&mut self) -> Result<String, String> {
        let len = self.read_uvarint()? as usize;
        let bytes = self.read_bytes(len)?;
        Ok(String::from_utf8_lossy(bytes).into_owned())
    }

    fn read_string_list(&mut self) -> Result<Vec<String>, String> {
        let count = self.read_uvarint()? as usize;
        let mut out = Vec::with_capacity(count.min(4096));
        for _ in 0..count {
            out.push(self.read_string()?);
        }
        Ok(out)
    }

    fn read_u16_list(&mut self) -> Result<Vec<u16>, String> {
        let count = self.read_uvarint()? as usize;
        let mut out = Vec::with_capacity(count.min(4096));
        for _ in 0..count {
            out.push(self.read_u16_be()?);
        }
        Ok(out)
    }

    fn read_u64_list(&mut self) -> Result<Vec<u64>, String> {
        let count = self.read_uvarint()? as usize;
        let mut out = Vec::with_capacity(count.min(4096));
        for _ in 0..count {
            out.push(self.read_u64_be()?);
        }
        Ok(out)
    }
}

fn read_rule(r: &mut BinReader<'_>, version: u8, depth: usize) -> Result<SrsRule, String> {
    if depth > MAX_RULE_DEPTH {
        return Err("srs: logical rule nesting too deep".into());
    }
    let rule_type = r.read_u8()?;
    match rule_type {
        0 => read_default_rule(r, version),
        1 => {
            let mode = r.read_u8()?;
            let count = r.read_uvarint()? as usize;
            let mut rules = Vec::with_capacity(count.min(1024));
            for _ in 0..count {
                rules.push(read_rule(r, version, depth + 1)?);
            }
            let invert = r.read_u8()? != 0;
            Ok(SrsRule::Logical {
                is_or: mode == 1,
                rules,
                invert,
            })
        }
        other => Err(format!("srs: unknown rule type {other}")),
    }
}

fn read_default_rule(r: &mut BinReader<'_>, version: u8) -> Result<SrsRule, String> {
    let mut rule = DefaultSrsRule::default();
    loop {
        let item_type = r.read_u8()?;
        match item_type {
            ITEM_FINAL => {
                rule.invert = r.read_u8()? != 0;
                break;
            }
            ITEM_QUERY_TYPE => {
                let _ = r.read_u16_list()?;
            }
            ITEM_NETWORK => {
                rule.networks = r.read_string_list()?;
            }
            ITEM_DOMAIN => {
                rule.domain_trie = Some(read_domain_trie(r)?);
            }
            ITEM_DOMAIN_KEYWORD => {
                rule.domain_keywords = r
                    .read_string_list()?
                    .into_iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect();
            }
            ITEM_DOMAIN_REGEX => {
                for pat in r.read_string_list()? {
                    if let Ok(re) = Regex::new(&pat) {
                        rule.domain_regexes.push(re);
                    }
                }
            }
            ITEM_SOURCE_IP_CIDR => {
                rule.source_ip_ranges = Some(read_ip_range_set(r)?);
            }
            ITEM_IP_CIDR => {
                rule.ip_ranges = Some(read_ip_range_set(r)?);
            }
            ITEM_SOURCE_PORT => {
                rule.source_ports = r.read_u16_list()?;
            }
            ITEM_SOURCE_PORT_RANGE => {
                let count = r.read_uvarint()? as usize;
                for _ in 0..count {
                    let s = r.read_u16_be()?;
                    let e = r.read_u16_be()?;
                    rule.source_port_ranges.push((s, e));
                }
            }
            ITEM_PORT => {
                rule.ports = r.read_u16_list()?;
            }
            ITEM_PORT_RANGE => {
                let count = r.read_uvarint()? as usize;
                for _ in 0..count {
                    let s = r.read_u16_be()?;
                    let e = r.read_u16_be()?;
                    rule.port_ranges.push((s, e));
                }
            }
            ITEM_PROCESS_NAME => {
                rule.process_names = r.read_string_list()?;
            }
            ITEM_PROCESS_PATH => {
                rule.process_paths = r.read_string_list()?;
            }
            ITEM_PACKAGE_NAME | ITEM_WIFI_SSID | ITEM_WIFI_BSSID | ITEM_PROCESS_PATH_REGEX => {
                let _ = r.read_string_list()?;
            }
            ITEM_ADGUARD_DOMAIN => {
                let _ = read_domain_trie(r)?;
            }
            ITEM_NETWORK_TYPE => {
                let count = r.read_uvarint()? as usize;
                let _ = r.read_bytes(count)?;
            }
            ITEM_NETWORK_IS_EXPENSIVE | ITEM_NETWORK_IS_CONSTRAINED => {
                let _ = r.read_u8()?;
            }
            ITEM_NETWORK_INTERFACE_ADDR => {
                let count = r.read_uvarint()? as usize;
                for _ in 0..count {
                    let _ = r.read_u8()?;
                    let _ = read_ip_range_set(r)?;
                }
            }
            ITEM_DEFAULT_INTERFACE_ADDR if version >= 3 => {
                let _ = read_ip_range_set(r)?;
            }
            other => {
                return Err(format!("srs: unknown rule item type 0x{other:02x}"));
            }
        }
    }
    Ok(SrsRule::Default(Box::new(rule)))
}

fn read_domain_trie(r: &mut BinReader<'_>) -> Result<DomainTrie, String> {
    let ver = r.read_u8()?;
    if ver != 1 {
        return Err(format!("srs: unsupported domain trie version {ver}"));
    }
    let labels_len = r.read_uvarint()? as usize;
    let labels = r.read_bytes(labels_len)?.to_vec();
    let label_bitmap = r.read_u64_list()?;
    let has_child_bitmap = r.read_u64_list()?;
    let is_leaf_bitmap = r.read_u64_list()?;
    Ok(DomainTrie::from_parts(
        labels,
        label_bitmap,
        has_child_bitmap,
        is_leaf_bitmap,
    ))
}

fn read_ip_range_set(r: &mut BinReader<'_>) -> Result<IpRangeSet, String> {
    let ver = r.read_u8()?;
    if ver != 1 {
        return Err(format!("srs: unsupported ipset version {ver}"));
    }
    let count = r.read_uvarint()? as usize;
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for _ in 0..count {
        let from_len = r.read_uvarint()? as usize;
        let from = r.read_bytes(from_len)?;
        let to_len = r.read_uvarint()? as usize;
        let to = r.read_bytes(to_len)?;
        match (from.len(), to.len()) {
            (4, 4) => {
                let a = u32::from(Ipv4Addr::new(from[0], from[1], from[2], from[3]));
                let b = u32::from(Ipv4Addr::new(to[0], to[1], to[2], to[3]));
                v4.push((a, b));
            }
            (16, 16) => {
                let mut fb = [0u8; 16];
                let mut tb = [0u8; 16];
                fb.copy_from_slice(from);
                tb.copy_from_slice(to);
                v6.push((
                    u128::from(Ipv6Addr::from(fb)),
                    u128::from(Ipv6Addr::from(tb)),
                ));
            }
            _ => return Err("srs: invalid IP range length".into()),
        }
    }
    v4.sort_unstable_by_key(|&(s, _)| s);
    v6.sort_unstable_by_key(|&(s, _)| s);
    Ok(IpRangeSet { v4, v6 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::io::Write;

    fn write_uvarint(mut v: u64, out: &mut Vec<u8>) {
        while v >= 0x80 {
            out.push(((v as u8) & 0x7f) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    fn build_test_srs() -> Vec<u8> {
        let mut body = Vec::new();
        write_uvarint(1, &mut body); // 1 rule
        body.push(0); // DefaultRule

        // ITEM_DOMAIN_KEYWORD: ["example"]
        body.push(ITEM_DOMAIN_KEYWORD);
        write_uvarint(1, &mut body);
        write_uvarint(7, &mut body);
        body.extend_from_slice(b"example");

        // ITEM_IP_CIDR: 10.0.0.0 - 10.0.0.255
        body.push(ITEM_IP_CIDR);
        body.push(1); // ipset version 1
        write_uvarint(1, &mut body);
        write_uvarint(4, &mut body);
        body.extend_from_slice(&[10, 0, 0, 0]);
        write_uvarint(4, &mut body);
        body.extend_from_slice(&[10, 0, 0, 255]);

        // ITEM_PORT: [443]
        body.push(ITEM_PORT);
        write_uvarint(1, &mut body);
        body.extend_from_slice(&443u16.to_be_bytes());

        // ITEM_FINAL, invert = false
        body.push(ITEM_FINAL);
        body.push(0);

        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&body).unwrap();
        let compressed = enc.finish().unwrap();

        let mut srs = Vec::new();
        srs.extend_from_slice(SRS_MAGIC);
        srs.push(2); // version 2
        srs.extend_from_slice(&compressed);
        srs
    }

    #[test]
    fn decodes_and_matches_srs_binary_ruleset() {
        let raw = build_test_srs();
        let rs = SrsRuleSet::decode(&raw).unwrap();
        assert_eq!(rs.version, 2);
        assert!(rs.matches_domain("api.example.com"));
        assert!(!rs.matches_domain("other.org"));
        assert!(rs.matches_ip("10.0.0.42".parse().unwrap()));
        assert!(!rs.matches_ip("10.0.1.1".parse().unwrap()));

        let q_match = Query {
            inbound: "in",
            inbound_protocol: Some("vless"),
            inbound_port: 443,
            user: "",
            source: "127.0.0.1:1234".parse().unwrap(),
            network: Network::Tcp,
            domain: Some("www.example.org"),
            ip: Some("10.0.0.5".parse().unwrap()),
            port: 443,
            protocol: None,
            attributes: None,
            local_ip: None,
            vless_route: None,
            process_info: None,
        };
        assert!(rs.matches(&q_match, q_match.ip));

        let mut q_wrong_port = q_match;
        q_wrong_port.port = 80;
        assert!(!rs.matches(&q_wrong_port, q_wrong_port.ip));
    }

    #[test]
    fn parses_update_intervals_and_loads_cached_remote_srs() {
        assert_eq!(
            parse_update_interval(Some(&serde_json::json!("24h"))),
            Duration::from_secs(86400)
        );
        assert_eq!(
            parse_update_interval(Some(&serde_json::json!("30m"))),
            Duration::from_secs(1800)
        );
        assert_eq!(
            parse_update_interval(Some(&serde_json::json!("10s"))),
            Duration::from_secs(60)
        );

        assert!(SrsHandle::remote(
            "bad",
            "http://example.com/a.srs",
            Duration::from_secs(300),
            None
        )
        .is_err());

        let tmp = std::env::temp_dir().join("xray_rs_srs_remote_cache_test");
        let _ = std::fs::create_dir_all(&tmp);
        let raw = build_test_srs();
        std::fs::write(tmp.join("test-remote.srs"), &raw).unwrap();

        let handle = SrsHandle::remote(
            "test-remote",
            "https://example.com/test-remote.srs",
            Duration::from_secs(3600),
            Some(tmp.clone()),
        )
        .unwrap();
        let q = Query {
            inbound: "in",
            inbound_protocol: Some("vless"),
            inbound_port: 443,
            user: "",
            source: "127.0.0.1:1234".parse().unwrap(),
            network: Network::Tcp,
            domain: Some("www.example.org"),
            ip: Some("10.0.0.5".parse().unwrap()),
            port: 443,
            protocol: None,
            attributes: None,
            local_ip: None,
            vless_route: None,
            process_info: None,
        };
        assert!(handle.matches(&q, q.ip));
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
