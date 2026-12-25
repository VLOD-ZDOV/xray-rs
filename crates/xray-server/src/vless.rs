//! VLESS inbound over an arbitrary byte stream, relaying to the routed outbound.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::timeout;

use crate::config::User;
use crate::outbound::{self, UdpLink};
use crate::routing::{self, Action, Decision, Query, Router};
use crate::stats::{self, Traffic};
use crate::{log, mux};
use xray_config::Network;
use xray_proxy::vless::{VisionStream, VisionStreamIo, DEFAULT_VISION_SEED};

use crate::config::VISION_FLOW;

#[derive(Clone, PartialEq, prost::Message)]
pub struct Addons {
    #[prost(string, tag = "1")]
    pub flow: String,
    #[prost(bytes = "vec", tag = "2")]
    pub seed: Vec<u8>,
}

pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
// Xray policy level 0 defaults.
// How long to wait for the first payload when a rule needs to sniff it.
// Xray's dispatcher uses a 200 ms cache deadline and a 32 KiB buffer.
const SNIFF_TIMEOUT: Duration = Duration::from_millis(200);
const SNIFF_BUFFER_SIZE: usize = 32767;
const MAX_HEADER: usize = 1 + 16 + 1 + 255 + 1 + 2 + 1 + 1 + 255;

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Tcp,
    Udp,
    Mux,
    Reverse,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    Ip(IpAddr),
    Domain(String),
}

impl std::fmt::Display for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ip(ip) => {
                if ip.is_ipv6() {
                    write!(f, "[{ip}]")
                } else {
                    write!(f, "{ip}")
                }
            }
            Self::Domain(d) => write!(f, "{d}"),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub version: u8,
    pub user: usize,
    pub command: Command,
    pub host: Host,
    pub port: u16,
    pub flow: Option<String>,
    /// Xray's `VlessRoute`: the user-sent UUID bytes 6 and 7, big-endian.
    pub vless_route: u16,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    Incomplete,
    Invalid(&'static str),
}

/// Parses a request header. Returns the request and the header length.
#[cfg(test)]
pub fn parse_request(buf: &[u8], users: &[User]) -> Result<(Request, usize), ParseError> {
    parse_request_with(buf, |masked| {
        users.iter().position(|u| {
            let mut user_id = u.id;
            user_id[6] = 0;
            user_id[7] = 0;
            user_id == *masked
        })
    })
}

pub fn parse_request_indexed(
    buf: &[u8],
    index: &std::collections::HashMap<[u8; 16], usize>,
) -> Result<(Request, usize), ParseError> {
    parse_request_with(buf, |masked| index.get(masked).copied())
}

fn parse_request_with(
    buf: &[u8],
    lookup: impl FnOnce(&[u8; 16]) -> Option<usize>,
) -> Result<(Request, usize), ParseError> {
    let mut r = Cursor { buf, pos: 0 };
    let version = r.u8()?;
    if version != 0 {
        return Err(ParseError::Invalid("unsupported version"));
    }
    let id = r.take(16)?;
    // Xray's ProcessUUID zeroes the version/variant bytes before comparing,
    // so a user may send any values there.
    let mut masked = [0u8; 16];
    masked.copy_from_slice(id);
    masked[6] = 0;
    masked[7] = 0;
    let user = lookup(&masked).ok_or(ParseError::Invalid("unknown user"))?;
    let vless_route = u16::from_be_bytes([id[6], id[7]]);
    let addons_len = r.u8()? as usize;
    let addons_bytes = r.take(addons_len)?;
    let flow = if addons_len > 0 {
        let addons = <Addons as prost::Message>::decode(addons_bytes)
            .map_err(|_| ParseError::Invalid("bad addons"))?;
        Some(addons.flow).filter(|flow| !flow.is_empty())
    } else {
        None
    };
    let command = match r.u8()? {
        1 => Command::Tcp,
        2 => Command::Udp,
        // Mux carries no address: targets travel inside Mux.Cool frames.
        3 => {
            let host = Host::Domain("v1.mux.cool".into());
            return Ok((
                Request {
                    version,
                    user,
                    command: Command::Mux,
                    host,
                    port: 0,
                    flow,
                    vless_route,
                },
                r.pos,
            ));
        }
        4 => {
            let host = Host::Domain("v1.rvs.cool".into());
            return Ok((
                Request {
                    version,
                    user,
                    command: Command::Reverse,
                    host,
                    port: 0,
                    flow,
                    vless_route,
                },
                r.pos,
            ));
        }
        _ => return Err(ParseError::Invalid("unknown command")),
    };
    let port = u16::from_be_bytes(r.take(2)?.try_into().unwrap_or_default());
    let host = match r.u8()? {
        1 => Host::Ip(IpAddr::from(
            <[u8; 4]>::try_from(r.take(4)?).unwrap_or_default(),
        )),
        2 => {
            let len = r.u8()? as usize;
            let name =
                std::str::from_utf8(r.take(len)?).map_err(|_| ParseError::Invalid("bad domain"))?;
            match name.parse::<IpAddr>() {
                Ok(ip) => Host::Ip(ip),
                Err(_) => Host::Domain(name.to_owned()),
            }
        }
        3 => Host::Ip(IpAddr::from(
            <[u8; 16]>::try_from(r.take(16)?).unwrap_or_default(),
        )),
        _ => return Err(ParseError::Invalid("unknown address type")),
    };
    Ok((
        Request {
            version,
            user,
            command,
            host,
            port,
            flow,
            vless_route,
        },
        r.pos,
    ))
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn u8(&mut self) -> Result<u8, ParseError> {
        Ok(self.take(1)?[0])
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ParseError> {
        let out = self
            .buf
            .get(self.pos..self.pos + n)
            .ok_or(ParseError::Incomplete)?;
        self.pos += n;
        Ok(out)
    }
}

/// Inbound `sniffing`: which first-packet sniffers may name the destination.
#[derive(Clone, Debug)]
pub struct CompiledDomainRegex {
    pattern: String,
    regex: regex::Regex,
}

impl PartialEq for CompiledDomainRegex {
    fn eq(&self, other: &Self) -> bool {
        self.pattern == other.pattern
    }
}

impl Eq for CompiledDomainRegex {}

/// Precompiled `geosite:`/`geoip:`/`ext:` rule for sniffing exclusions.
#[derive(Clone)]
pub struct CompiledGeoRule {
    pub pattern: String,
    rule: std::sync::Arc<xray_config::RoutingRule>,
}

impl std::fmt::Debug for CompiledGeoRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledGeoRule")
            .field("pattern", &self.pattern)
            .finish()
    }
}

impl PartialEq for CompiledGeoRule {
    fn eq(&self, other: &Self) -> bool {
        self.pattern == other.pattern
    }
}

impl Eq for CompiledGeoRule {}

impl CompiledGeoRule {
    fn compile(
        key: &str,
        pattern: &str,
        asset_dirs: &[std::path::PathBuf],
    ) -> Result<Self, String> {
        let mut rule_obj = serde_json::Map::new();
        rule_obj.insert("type".to_owned(), serde_json::Value::from("field"));
        rule_obj.insert(
            "outboundTag".to_owned(),
            serde_json::Value::from("__sniff__"),
        );
        rule_obj.insert(
            key.to_owned(),
            serde_json::Value::Array(vec![serde_json::Value::from(pattern)]),
        );
        let synth = serde_json::json!({
            "outbounds": [{"tag": "__sniff__", "protocol": "freedom"}],
            "routing": {"rules": [serde_json::Value::Object(rule_obj)]}
        });
        let parsed = xray_config::parse_xray_json_with_geodata_dirs(&synth.to_string(), asset_dirs)
            .map_err(|e| {
                let messages: Vec<String> =
                    e.diagnostics.iter().map(|d| format!("{d:?}")).collect();
                format!("invalid geodata rule {pattern:?}: {}", messages.join("; "))
            })?;
        let compiled = parsed
            .config
            .routing
            .rules
            .into_iter()
            .next()
            .ok_or_else(|| format!("missing compiled geodata rule for {pattern:?}"))?;
        Ok(Self {
            pattern: pattern.to_owned(),
            rule: std::sync::Arc::new(compiled),
        })
    }
}

/// Precompiled `sniffing.domainsExcluded` rule matching Xray's `geodata.Domain_Substr` default.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExcludedDomainRule {
    Full(String),
    Domain(String),
    Keyword(String),
    Substr(String),
    Dotless(String),
    Regexp(CompiledDomainRegex),
    Geodata(CompiledGeoRule),
}

/// Precompiled `sniffing.ipsExcluded` rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExcludedIpRule {
    Cidr {
        network: std::net::IpAddr,
        prefix: u8,
        inverted: bool,
    },
    Private {
        inverted: bool,
    },
    Geodata {
        rule: CompiledGeoRule,
        inverted: bool,
    },
}

impl ExcludedIpRule {
    pub fn parse_geodata(
        raw_rule: &str,
        inverted: bool,
        asset_dirs: &[std::path::PathBuf],
    ) -> Result<Self, String> {
        match CompiledGeoRule::compile("ip", raw_rule, asset_dirs) {
            Ok(compiled) => Ok(Self::Geodata {
                rule: compiled,
                inverted,
            }),
            Err(_) if raw_rule.eq_ignore_ascii_case("geoip:private") => {
                Ok(Self::Private { inverted })
            }
            Err(e) => Err(e),
        }
    }
}

impl ExcludedDomainRule {
    pub fn parse(rule: &str) -> Result<Self, String> {
        if let Some(value) = rule.strip_prefix("full:") {
            return Ok(Self::Full(value.to_ascii_lowercase()));
        }
        if let Some(value) = rule.strip_prefix("domain:") {
            return Ok(Self::Domain(value.to_ascii_lowercase()));
        }
        if let Some(value) = rule.strip_prefix("keyword:") {
            return Ok(Self::Keyword(value.to_ascii_lowercase()));
        }
        if let Some(pattern) = rule.strip_prefix("regexp:") {
            let regex = regex::Regex::new(pattern)
                .map_err(|e| format!("invalid sniffing.domainsExcluded regexp: {e}"))?;
            return Ok(Self::Regexp(CompiledDomainRegex {
                pattern: pattern.to_owned(),
                regex,
            }));
        }
        if let Some(substr) = rule.strip_prefix("dotless:") {
            if substr.contains('.') {
                return Err("substr in dotless rule should not contain a dot".to_owned());
            }
            return Ok(Self::Dotless(substr.to_owned()));
        }
        Ok(Self::Substr(rule.to_ascii_lowercase()))
    }

    pub fn parse_geodata(rule: &str, asset_dirs: &[std::path::PathBuf]) -> Result<Self, String> {
        CompiledGeoRule::compile("domain", rule, asset_dirs).map(Self::Geodata)
    }

    fn matches(&self, domain: &str, domain_lower: &mut Option<String>) -> bool {
        fn lower_cached<'a>(domain: &str, cache: &'a mut Option<String>) -> &'a str {
            cache.get_or_insert_with(|| domain.to_ascii_lowercase())
        }
        match self {
            Self::Full(value) => domain.eq_ignore_ascii_case(value),
            Self::Domain(value) => {
                let d = lower_cached(domain, domain_lower);
                d == value
                    || (d.len() > value.len()
                        && d.ends_with(value.as_str())
                        && d.as_bytes()[d.len() - value.len() - 1] == b'.')
            }
            Self::Keyword(value) | Self::Substr(value) => {
                lower_cached(domain, domain_lower).contains(value.as_str())
            }
            Self::Dotless(substr) => {
                !domain.contains('.') && (substr.is_empty() || domain.contains(substr.as_str()))
            }
            Self::Regexp(compiled) => compiled.regex.is_match(domain),
            Self::Geodata(compiled) => {
                let d = lower_cached(domain, domain_lower).trim_end_matches('.');
                compiled.rule.matches_domain(Some(d))
            }
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sniffing {
    pub http: bool,
    pub tls: bool,
    pub quic: bool,
    pub fakedns: bool,
    pub fakedns_other: bool,
    pub route_only: bool,
    pub metadata_only: bool,
    pub domains_excluded: std::sync::Arc<Vec<ExcludedDomainRule>>,
    pub ips_excluded: std::sync::Arc<Vec<ExcludedIpRule>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SniffOutput {
    pub domain: String,
    pub protocol: &'static str,
    pub is_fake_ip: bool,
}

impl Sniffing {
    pub fn enabled(&self) -> bool {
        (self.http || self.tls || self.quic || self.fakedns || self.fakedns_other)
            && (!self.metadata_only || self.fakedns || self.fakedns_other)
    }

    pub fn is_excluded(&self, domain: &str) -> bool {
        if self.domains_excluded.is_empty() {
            return false;
        }
        let mut domain_lower = None;
        self.domains_excluded
            .iter()
            .any(|rule| rule.matches(domain, &mut domain_lower))
    }

    pub fn is_ip_excluded(&self, ip: std::net::IpAddr) -> bool {
        let ip = match ip {
            std::net::IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map_or(std::net::IpAddr::V6(v6), std::net::IpAddr::V4),
            ip => ip,
        };
        self.ips_excluded.iter().any(|rule| match rule {
            ExcludedIpRule::Cidr {
                network,
                prefix,
                inverted,
            } => {
                let matched = match (ip, network) {
                    (std::net::IpAddr::V4(address), std::net::IpAddr::V4(network)) => {
                        let bits = u32::from(*network);
                        let mask = if *prefix == 0 {
                            0
                        } else {
                            u32::MAX << (32 - u32::from(*prefix))
                        };
                        u32::from(address) & mask == bits & mask
                    }
                    (std::net::IpAddr::V6(address), std::net::IpAddr::V6(network)) => {
                        let bits = u128::from(*network);
                        let mask = if *prefix == 0 {
                            0
                        } else {
                            u128::MAX << (128 - u32::from(*prefix))
                        };
                        u128::from(address) & mask == bits & mask
                    }
                    _ => false,
                };
                matched != *inverted
            }
            ExcludedIpRule::Private { inverted } => is_private(ip) != *inverted,
            ExcludedIpRule::Geodata { rule, inverted } => {
                rule.rule.matches_ip(Some(&ip)) != *inverted
            }
        })
    }

    pub fn sniff(&self, payload: &[u8], host: &Host) -> Option<SniffOutput> {
        if let Host::Ip(ip) = host {
            if self.is_ip_excluded(*ip) {
                return None;
            }
            if self.fakedns || self.fakedns_other {
                if let Some(domain) = crate::fakedns::get_domain_from_fake_ip(ip) {
                    if !self.is_excluded(&domain) {
                        return Some(SniffOutput {
                            domain,
                            protocol: "fakedns",
                            is_fake_ip: true,
                        });
                    }
                }
            }
            if self.fakedns_other && crate::fakedns::is_ip_in_pool(ip) {
                if !self.metadata_only {
                    let sniffed = routing::sniff_tls_sni(payload)
                        .or_else(|| routing::sniff_http_host(payload))
                        .or_else(|| crate::quic_sniff::sniff_quic_initial_sni(payload));
                    if let Some(domain) = sniffed {
                        if !self.is_excluded(&domain) {
                            return Some(SniffOutput {
                                domain,
                                protocol: "fakedns+others",
                                is_fake_ip: true,
                            });
                        }
                    }
                }
                return None;
            }
        }

        if self.metadata_only {
            return None;
        }

        let tls = self.tls.then(|| routing::sniff_tls_sni(payload)).flatten();
        let sniffed = tls
            .map(|d| (d, "tls"))
            .or_else(|| {
                self.http
                    .then(|| routing::sniff_http_host(payload))
                    .flatten()
                    .map(|d| (d, "http"))
            })
            .or_else(|| {
                self.quic
                    .then(|| crate::quic_sniff::sniff_quic_initial_sni(payload))
                    .flatten()
                    .map(|d| (d, "quic"))
            });

        let (domain, protocol) = sniffed?;
        if self.is_excluded(&domain) {
            return None;
        }
        let is_fake_ip = match host {
            Host::Ip(ip) => crate::fakedns::is_ip_in_pool(ip),
            _ => false,
        };
        Some(SniffOutput {
            domain,
            protocol,
            is_fake_ip,
        })
    }

    #[allow(dead_code)]
    pub fn domain(&self, payload: &[u8]) -> Option<String> {
        if self.metadata_only {
            return None;
        }
        let tls = self.tls.then(|| routing::sniff_tls_sni(payload)).flatten();
        let domain = tls
            .or_else(|| {
                self.http
                    .then(|| routing::sniff_http_host(payload))
                    .flatten()
            })
            .or_else(|| {
                self.quic
                    .then(|| crate::quic_sniff::sniff_quic_initial_sni(payload))
                    .flatten()
            });
        domain.filter(|d| !self.is_excluded(d))
    }

    /// Like Xray, the sniffed domain replaces the destination unless `routeOnly` is set.
    pub fn override_host(&self, payload: &[u8], host: &mut Host) {
        if let Some(sniffed) = self.sniff(payload, host) {
            let keep_original = self.route_only
                && sniffed.protocol != "fakedns"
                && sniffed.protocol != "fakedns+others"
                && !sniffed.is_fake_ip;
            if !keep_original {
                *host = Host::Domain(sniffed.domain);
            }
        }
    }
}

/// Waits briefly for the client's first bytes, which routing and sniffing inspect.
pub(crate) async fn read_first<R: AsyncRead + Unpin>(reader: &mut R, early: &mut Vec<u8>) {
    let deadline = tokio::time::Instant::now() + SNIFF_TIMEOUT;
    let mut chunk = PooledBuffer::acquire(8192);
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return;
        }
        match timeout(left, reader.read(&mut chunk.buf)).await {
            Ok(Ok(0)) | Err(_) => return,
            Ok(Ok(n)) => {
                early.extend_from_slice(&chunk.buf[..n]);
                if early.len() >= SNIFF_BUFFER_SIZE || !sniff_needs_more(early) {
                    return;
                }
            }
            Ok(Err(_)) => return,
        }
    }
}

/// Whether a sniffable payload is a prefix that may still grow into a complete
/// TLS ClientHello or HTTP request head. Everything else stops at the first
/// read, as Xray's sniffers do when they do not return `ErrProtoNeedMoreData`.
fn sniff_needs_more(payload: &[u8]) -> bool {
    if payload.len() >= 5 && payload[0] == 0x16 && payload[1] == 0x03 {
        if payload.len() >= SNIFF_BUFFER_SIZE {
            return false;
        }
        let mut offset = 0usize;
        let mut hs_bytes = 0usize;
        let mut hs_head = [0u8; 4];
        let mut hs_head_len = 0usize;
        let mut target_hs_len: Option<usize> = None;

        while offset < payload.len() {
            if payload.len() - offset < 5 {
                return true;
            }
            if payload[offset] != 0x16 || payload[offset + 1] != 0x03 {
                return false;
            }
            let record_len = usize::from(u16::from_be_bytes([
                payload[offset + 3],
                payload[offset + 4],
            ]));
            let record_end = offset.saturating_add(5).saturating_add(record_len);
            if record_end > payload.len() {
                return record_end <= SNIFF_BUFFER_SIZE;
            }
            let body = &payload[offset + 5..record_end];
            if hs_head_len < 4 {
                let take = (4 - hs_head_len).min(body.len());
                hs_head[hs_head_len..hs_head_len + take].copy_from_slice(&body[..take]);
                hs_head_len += take;
                if hs_head_len == 4 {
                    if hs_head[0] != 0x01 {
                        return false;
                    }
                    let body_len = (usize::from(hs_head[1]) << 16)
                        | (usize::from(hs_head[2]) << 8)
                        | usize::from(hs_head[3]);
                    target_hs_len = Some(4usize.saturating_add(body_len));
                }
            }
            hs_bytes = hs_bytes.saturating_add(body.len());
            offset = record_end;
            if let Some(target) = target_hs_len {
                if hs_bytes >= target {
                    return false;
                }
            }
        }
        return match target_hs_len {
            Some(target) => hs_bytes < target && target <= SNIFF_BUFFER_SIZE,
            None => hs_head_len < 4 || hs_head[0] == 0x01,
        };
    }
    const METHODS: [&[u8]; 9] = [
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"OPTIONS ",
        b"DELETE ",
        b"CONNECT ",
        b"PATCH ",
        b"TRACE ",
    ];
    if METHODS.iter().any(|method| payload.starts_with(method)) {
        return !payload.windows(4).any(|window| window == b"\r\n\r\n");
    }
    false
}

#[derive(Clone, Debug)]
pub struct HysteriaUser {
    pub auth: String,
    pub email: String,
    #[allow(dead_code)]
    pub level: u32,
}

/// Cached O(1) lookup tables built lazily from `Context::users`.
pub struct UserLookupIndex {
    pub vless_by_id: std::collections::HashMap<[u8; 16], usize>,
    pub trojan_by_hash: std::collections::HashMap<[u8; 56], usize>,
}

impl UserLookupIndex {
    fn build(users: &[User]) -> Self {
        let mut vless_by_id = std::collections::HashMap::with_capacity(users.len());
        let mut trojan_by_hash = std::collections::HashMap::with_capacity(users.len());
        for (idx, u) in users.iter().enumerate() {
            let mut masked = u.id;
            masked[6] = 0;
            masked[7] = 0;
            vless_by_id.entry(masked).or_insert(idx);
            trojan_by_hash.entry(u.hash).or_insert(idx);
        }
        Self {
            vless_by_id,
            trojan_by_hash,
        }
    }
}

pub struct Context {
    pub tag: String,
    pub protocol: &'static str,
    pub port: u16,
    pub users: RwLock<Vec<User>>,
    pub ss_users: RwLock<Vec<crate::config::ShadowsocksUser>>,
    pub ss_method: RwLock<Option<String>>,
    pub ss_password: RwLock<Option<String>>,
    pub hysteria_users: RwLock<Vec<HysteriaUser>>,
    pub tuic_users: RwLock<Vec<crate::tuic::TuicUser>>,
    pub anytls_users: RwLock<Vec<crate::anytls::AnyTlsUser>>,
    pub socks_auth: RwLock<Arc<xray_proxy::inbound::SocksInboundAuth>>,
    pub router: Arc<Router>,
    pub sniffing: Sniffing,
    pub fallbacks: Vec<crate::config::Fallback>,
    pub fallback_index: crate::fallback::FallbackIndex,
    pub vmess_filter: Arc<std::sync::Mutex<xray_proxy::vmess::server::AuthIdFilter>>,
    pub ss2022_salt_pool: Arc<std::sync::Mutex<xray_proxy::shadowsocks2022::SaltPool>>,
    pub vless_encryption: Option<Arc<xray_vless_encryption::Server>>,
    /// VMess keys derived from `users`; rebuilt lazily after any change to them.
    pub vmess_keys: RwLock<Option<Arc<crate::vmess::Keys>>>,
    /// O(1) user lookup tables derived from `users`; rebuilt lazily after changes.
    pub user_index: RwLock<Option<Arc<UserLookupIndex>>>,
    pub ss_users_version: std::sync::atomic::AtomicU64,
}

impl Context {
    /// Write access to `users`. Clears derived user caches under the write lock, so a
    /// reader that builds a cache under the read lock never stores stale entries.
    fn users_mut(&self) -> std::sync::RwLockWriteGuard<'_, Vec<User>> {
        let users = self.users.write().unwrap_or_else(PoisonError::into_inner);
        *self
            .vmess_keys
            .write()
            .unwrap_or_else(PoisonError::into_inner) = None;
        *self
            .user_index
            .write()
            .unwrap_or_else(PoisonError::into_inner) = None;
        users
    }

    /// Replaces the inbound user list atomically, invalidating derived caches
    /// and returning any non-empty emails removed by the update.
    pub fn replace_users(&self, new_users: Vec<User>) -> Vec<String> {
        let mut users = self.users_mut();
        let new_emails: std::collections::HashSet<String> = new_users
            .iter()
            .filter(|u| !u.email.is_empty())
            .map(|u| u.email.to_ascii_lowercase())
            .collect();
        let removed: Vec<String> = users
            .iter()
            .filter(|u| !u.email.is_empty() && !new_emails.contains(&u.email.to_ascii_lowercase()))
            .map(|u| u.email.clone())
            .collect();
        *users = new_users;
        removed
    }

    pub fn user_lookup(&self, users: &[User]) -> Arc<UserLookupIndex> {
        if let Some(existing) = self
            .user_index
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            return Arc::clone(existing);
        }
        let mut guard = self
            .user_index
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = guard.as_ref() {
            return Arc::clone(existing);
        }
        let built = Arc::new(UserLookupIndex::build(users));
        *guard = Some(Arc::clone(&built));
        built
    }

    /// HandlerService AddUser; errors use Xray's wording, which 3x-ui matches on.
    pub fn add_user(&self, user: User) -> Result<(), String> {
        let mut users = self.users_mut();
        if !user.email.is_empty()
            && users
                .iter()
                .any(|u| u.email.eq_ignore_ascii_case(&user.email))
        {
            return Err(format!("User {} already exists.", user.email));
        }
        users.retain(|u| u.id != user.id);
        users.push(user);
        Ok(())
    }

    pub fn add_ss_user(
        &self,
        email: String,
        ss_user: crate::config::ShadowsocksUser,
    ) -> Result<(), String> {
        if email.is_empty() {
            return Err("Email must not be empty.".into());
        }
        // Lock order is users, then the protocol lists, as in remove_user.
        let mut users = self.users_mut();
        let mut ss_users = self
            .ss_users
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if ss_users
            .iter()
            .any(|u| u.email.eq_ignore_ascii_case(&email))
        {
            return Err(format!("User {email} already exists."));
        }
        let level = ss_user.level;
        ss_users.push(ss_user);
        self.ss_users_version
            .fetch_add(1, std::sync::atomic::Ordering::Release);
        if !users.iter().any(|u| u.email.eq_ignore_ascii_case(&email)) {
            users.push(User {
                id: crate::config::user_id(&email),
                hash: [0u8; 56],
                email,
                level,
                flow: String::new(),
                reverse: None,
                testseed: DEFAULT_VISION_SEED,
            });
        }
        Ok(())
    }

    pub fn add_hysteria_user(&self, user: HysteriaUser) -> Result<(), String> {
        if !user.email.is_empty() {
            let h_users = self
                .hysteria_users
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            if h_users
                .iter()
                .any(|u| u.email.eq_ignore_ascii_case(&user.email))
            {
                return Err(format!("User {} already exists.", user.email));
            }
        }
        let mut users = self.users_mut();
        let mut h_users = self
            .hysteria_users
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if !user.email.is_empty()
            && h_users
                .iter()
                .any(|u| u.email.eq_ignore_ascii_case(&user.email))
        {
            return Err(format!("User {} already exists.", user.email));
        }
        h_users.retain(|u| u.auth != user.auth);
        h_users.push(user.clone());
        if !user.email.is_empty()
            && !users
                .iter()
                .any(|u| u.email.eq_ignore_ascii_case(&user.email))
        {
            users.push(User {
                id: crate::config::user_id(&user.email),
                hash: [0u8; 56],
                email: user.email,
                level: user.level,
                flow: String::new(),
                reverse: None,
                testseed: DEFAULT_VISION_SEED,
            });
        }
        Ok(())
    }

    pub fn socks_auth(&self) -> Arc<xray_proxy::inbound::SocksInboundAuth> {
        self.socks_auth
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn add_socks_account(
        &self,
        username: String,
        password: String,
        email: String,
        level: u32,
    ) -> Result<(), String> {
        if username.is_empty() {
            return Err("Username must not be empty.".into());
        }
        let account =
            xray_proxy::inbound::SocksAccount::new(username.as_bytes(), password.as_bytes())
                .ok_or_else(|| "Username and password must be at most 255 bytes.".to_string())?;
        let user_key = if email.is_empty() {
            username.clone()
        } else {
            email
        };
        let mut users = self.users_mut();
        let mut auth_guard = self
            .socks_auth
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let mut accounts = match &**auth_guard {
            xray_proxy::inbound::SocksInboundAuth::NoAuth => Vec::new(),
            xray_proxy::inbound::SocksInboundAuth::Password(list) => list.clone(),
        };
        if accounts.iter().any(|a| a.user() == username.as_bytes()) {
            return Err(format!("User {username} already exists."));
        }
        accounts.push(account);
        *auth_guard = Arc::new(xray_proxy::inbound::SocksInboundAuth::Password(accounts));
        if !users
            .iter()
            .any(|u| u.email.eq_ignore_ascii_case(&user_key))
        {
            users.push(User {
                id: crate::config::user_id(&user_key),
                hash: [0u8; 56],
                email: user_key,
                level,
                flow: String::new(),
                reverse: None,
                testseed: DEFAULT_VISION_SEED,
            });
        }
        Ok(())
    }

    pub fn remove_user(&self, email: &str) -> Result<(), String> {
        if email.is_empty() {
            return Err("Email must not be empty.".into());
        }
        let mut users = self.users_mut();
        let mut ss_users = self
            .ss_users
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let mut h_users = self
            .hysteria_users
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let mut socks_auth = self
            .socks_auth
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let before_u = users.len();
        users.retain(|u| !u.email.eq_ignore_ascii_case(email));
        let before_ss = ss_users.len();
        ss_users.retain(|u| !u.email.eq_ignore_ascii_case(email));
        if before_ss != ss_users.len() {
            self.ss_users_version
                .fetch_add(1, std::sync::atomic::Ordering::Release);
        }
        let before_h = h_users.len();
        h_users.retain(|u| !u.email.eq_ignore_ascii_case(email));
        let mut removed_socks = false;
        if let xray_proxy::inbound::SocksInboundAuth::Password(list) = &**socks_auth {
            let mut next = list.clone();
            let before_s = next.len();
            next.retain(|a| !a.user().eq_ignore_ascii_case(email.as_bytes()));
            if next.len() != before_s {
                removed_socks = true;
                *socks_auth = Arc::new(if next.is_empty() {
                    xray_proxy::inbound::SocksInboundAuth::NoAuth
                } else {
                    xray_proxy::inbound::SocksInboundAuth::Password(next)
                });
            }
        }
        if users.len() == before_u
            && ss_users.len() == before_ss
            && h_users.len() == before_h
            && !removed_socks
        {
            return Err(format!("User {email} not found."));
        }
        revoke_user(&self.tag, email);
        Ok(())
    }

    pub fn users(&self) -> Vec<User> {
        self.users
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

pub async fn serve<R, W>(uplink: R, downlink: W, ctx: &Context, peer: SocketAddr) -> io::Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    serve_stream(
        DirectIoWrapper {
            inner: CombinedStream {
                r: uplink,
                w: downlink,
            },
        },
        ctx,
        peer,
        &Default::default(),
    )
    .await
}

pub async fn serve_stream<S>(
    stream: S,
    ctx: &Context,
    peer: SocketAddr,
    tls: &crate::fallback::TlsInfo,
) -> io::Result<()>
where
    S: VisionStreamIo + Send + 'static,
{
    let mut stream = if let Some(enc) = &ctx.vless_encryption {
        let timeout_dur = crate::policy::get().handshake;
        match timeout(timeout_dur, Box::pin(enc.handshake(stream))).await {
            Ok(Ok(encrypted)) => MaybeEncrypted::Encrypted(Box::new(encrypted)),
            Ok(Err(e)) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("ML-KEM-768 handshake failed: {e}"),
                ));
            }
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "ML-KEM-768 handshake timeout",
                ));
            }
        }
    } else {
        MaybeEncrypted::Plain(stream)
    };

    let mut buf = Vec::with_capacity(512);
    let handshake_res = timeout(crate::policy::get().handshake, async {
        let mut chunk = [0u8; 512];
        loop {
            // The user is copied out so a concurrent removal cannot shift the index.
            let parsed = {
                let users = ctx.users.read().unwrap_or_else(PoisonError::into_inner);
                let index = ctx.user_lookup(&users);
                parse_request_indexed(&buf, &index.vless_by_id).map(|(request, len)| {
                    let user = users[request.user].clone();
                    (request, len, user)
                })
            };
            match parsed {
                Ok(parsed) => return Ok(parsed),
                Err(ParseError::Invalid(reason)) => {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, reason));
                }
                Err(ParseError::Incomplete) if buf.len() > MAX_HEADER => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "header too long",
                    ));
                }
                Err(ParseError::Incomplete) => {}
            }
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    })
    .await;

    let (mut request, header_len, user) = match handshake_res {
        Ok(Ok(parsed)) => parsed,
        Ok(Err(_)) => {
            if let Some(fb) = ctx.fallback_index.find(tls, &buf) {
                let (r, w) = tokio::io::split(stream);
                return Box::pin(crate::fallback::serve(r, w, fb, buf, peer, ctx.port)).await;
            }
            stream.close_on_error(1000).await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "vless handshake failed",
            ));
        }
        Err(_) => {
            stream.close_on_error(1000).await;
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "vless handshake timeout",
            ));
        }
    };
    let mut early = buf.split_off(header_len);
    drop(buf);

    let user_has_reverse = user.reverse.is_some();
    if user_has_reverse && request.command != Command::Reverse {
        let uid = uuid::Uuid::from_bytes(user.id);
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("for safety reasons, user {uid} is not allowed to use forward proxy"),
        ));
    }
    if !user_has_reverse && request.command == Command::Reverse {
        let uid = uuid::Uuid::from_bytes(user.id);
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("reverse: user {uid} is not allowed to create reverse proxy"),
        ));
    }
    if request.command == Command::Reverse {
        let reverse_tag = user.reverse.as_deref().unwrap_or_default();
        let portal = ctx.router.get_or_create_reverse_portal(reverse_tag);
        stream.write_all(&[request.version, 0]).await?;
        stream.flush().await?;
        portal.add_parent(stream).await;
        return Ok(());
    }

    // VLESS encryption carries Vision too, as Xray's CommonConn does.
    let vision_capable = tls.vision_capable || ctx.vless_encryption.is_some();
    let vision = check_flow(&request, &user, vision_capable, &early)?;
    if !vision {
        stream.release_record_alignment();
    }
    let user_policy = crate::policy::for_level(user.level);
    let mut revoked = subscribe_revocation(&ctx.tag, &user.email);
    let _online = match stats::get().try_connect(&user.email, user.level, peer.ip()) {
        Ok(guard) => guard,
        Err(reason) => {
            crate::log::warn!(
                "vless: rejected {} ({}): {reason}",
                log::mask(peer),
                user.email
            );
            return Ok(());
        }
    };
    if request.command == Command::Mux {
        let info = mux::Info {
            peer,
            tag: ctx.tag.clone(),
            protocol: ctx.protocol,
            port: ctx.port,
            email: user.email.clone(),
            level: user.level,
            router: ctx.router.clone(),
            sniffing: ctx.sniffing.clone(),
            vless_route: Some(u32::from(request.vless_route)),
        };
        if vision {
            // Mux under Vision (XUDP from a Vision client) keeps the padding but
            // never switches to direct copy.
            write_vision_response(&mut stream, request.version).await?;
            let client =
                VisionStream::new(PrefixedStreamIo::new(stream, early), user.id, user.testseed);
            let (mut r, mut w) = tokio::io::split(client);
            return Box::pin(mux::serve(&mut r, &mut w, &info)).await;
        }
        stream.write_all(&[request.version, 0]).await?;
        stream.flush().await?;
        let (mut r, mut w) = tokio::io::split(stream);
        let mut reader = PrefixedReader {
            early,
            pos: 0,
            inner: &mut r,
        };
        return Box::pin(mux::serve(&mut reader, &mut w, &info)).await;
    }
    let network = if request.command == Command::Tcp {
        Network::Tcp
    } else {
        Network::Udp
    };
    if network == Network::Tcp
        && early.is_empty()
        && (ctx.router.needs_sniff() || ctx.sniffing.enabled())
    {
        read_first(&mut stream, &mut early).await;
    }
    // UDP early data is length-prefixed packets.
    let payload = if network == Network::Udp {
        early.get(2..).unwrap_or_default()
    } else {
        &early[..]
    };
    let route = RouteRequest {
        ctx_tag: &ctx.tag,
        inbound_protocol: Some(ctx.protocol),
        inbound_port: ctx.port,
        email: &user.email,
        peer,
        network,
        host: &request.host,
        port: request.port,
        sniffing: &ctx.sniffing,
        vless_route: Some(u32::from(request.vless_route)),
        from_prefix: "",
    };
    let Some(decision) = route.allow(&ctx.router, payload).await else {
        // Xray writes the response header before the link turns out closed.
        if vision {
            write_vision_response(&mut stream, request.version).await?;
        } else {
            stream.write_all(&[request.version, 0]).await?;
        }
        stream.flush().await?;
        return Ok(());
    };
    ctx.sniffing.override_host(payload, &mut request.host);
    if let Action::Block(block) = &decision.action {
        if let Some(response) = block.response() {
            if request.command == Command::Tcp {
                stream.write_all(&[request.version, 0]).await?;
                stream.write_all(response).await?;
                stream.flush().await?;
            }
            return Ok(());
        }
    }
    let traffic = stats::get()
        .traffic(&ctx.tag, &user.email, user.level, &decision.tag)
        .with_access_close(decision.access_close.clone());

    match request.command {
        Command::Tcp => {
            if vision {
                write_vision_response(&mut stream, request.version).await?;

                let client_stream = PrefixedStreamIo::new(stream, early);
                let vision_client = VisionStream::new(client_stream, user.id, user.testseed);
                let (mut client_r, mut client_w) = tokio::io::split(vision_client);

                let target = Box::pin(outbound::connect(
                    &ctx.router,
                    &decision,
                    &request.host,
                    request.port,
                ))
                .await?;
                let (mut target_r, mut target_w) = tokio::io::split(target);

                let activity = Activity::new();
                relay_policy_revokable(
                    copy_buf_limited(
                        &mut client_r,
                        &mut target_w,
                        &activity,
                        |n| traffic.up(n),
                        user_policy.buffer_size,
                        user_policy.speed_limit_bytes_per_sec,
                    ),
                    copy_buf_limited(
                        &mut target_r,
                        &mut client_w,
                        &activity,
                        |n| traffic.down(n),
                        user_policy.buffer_size,
                        user_policy.speed_limit_bytes_per_sec,
                    ),
                    &activity,
                    user_policy,
                    &mut revoked,
                )
                .await
            } else {
                let mut target = Box::pin(outbound::connect(
                    &ctx.router,
                    &decision,
                    &request.host,
                    request.port,
                ))
                .await?;
                target.write_all(&early).await?;
                traffic.up(early.len());
                drop(early);
                stream.write_all(&[request.version, 0]).await?;
                stream.flush().await?;

                #[cfg(target_os = "linux")]
                if user_policy.speed_limit_bytes_per_sec == 0 {
                    let in_tcp = (&stream as &dyn std::any::Any)
                        .downcast_ref::<MaybeEncrypted<DirectIoWrapper<tokio::net::TcpStream>>>()
                        .and_then(|m| match m {
                            MaybeEncrypted::Plain(w) => Some(&w.inner),
                            MaybeEncrypted::Encrypted(_) => None,
                        });
                    let out_tcp = target.as_any().downcast_ref::<tokio::net::TcpStream>();
                    if let (Some(in_tcp), Some(out_tcp)) = (in_tcp, out_tcp) {
                        let activity = Activity::new();
                        return relay_policy_revokable(
                            crate::splice::splice_half(in_tcp, out_tcp, &activity, |n| {
                                traffic.up(n)
                            }),
                            crate::splice::splice_half(out_tcp, in_tcp, &activity, |n| {
                                traffic.down(n)
                            }),
                            &activity,
                            user_policy,
                            &mut revoked,
                        )
                        .await;
                    }
                }

                let (mut target_r, mut target_w) = tokio::io::split(target);
                let (mut uplink, mut downlink) = tokio::io::split(stream);
                let activity = Activity::new();
                relay_policy_revokable(
                    copy_buf_limited(
                        &mut uplink,
                        &mut target_w,
                        &activity,
                        |n| traffic.up(n),
                        user_policy.buffer_size,
                        user_policy.speed_limit_bytes_per_sec,
                    ),
                    copy_buf_limited(
                        &mut target_r,
                        &mut downlink,
                        &activity,
                        |n| traffic.down(n),
                        user_policy.buffer_size,
                        user_policy.speed_limit_bytes_per_sec,
                    ),
                    &activity,
                    user_policy,
                    &mut revoked,
                )
                .await
            }
        }
        Command::Mux => unreachable!("handled above"),
        Command::Reverse => unreachable!("handled above"),
        Command::Udp => {
            let (mut uplink, mut downlink) = tokio::io::split(stream);
            let link = UdpLink::open(&ctx.router, &decision, &request.host, request.port).await?;
            downlink.write_all(&[request.version, 0]).await?;
            downlink.flush().await?;
            let activity = Activity::new();
            let reader = PrefixedReader {
                early,
                pos: 0,
                inner: &mut uplink,
            };
            Box::pin(relay_policy(
                udp_up(reader, &link, &activity, &traffic),
                udp_down(&link, &mut downlink, &activity, &traffic),
                &activity,
                user_policy,
            ))
            .await
        }
    }
}

pub(crate) struct RouteRequest<'a> {
    pub ctx_tag: &'a str,
    pub inbound_protocol: Option<&'a str>,
    pub inbound_port: u16,
    pub email: &'a str,
    pub peer: SocketAddr,
    pub network: Network,
    pub host: &'a Host,
    pub port: u16,
    pub sniffing: &'a Sniffing,
    pub vless_route: Option<u32>,
    /// `"tcp"`/`"udp"` where Xray's access message carries a
    /// `net.Destination`; empty where it carries a raw `net.Addr`.
    pub from_prefix: &'static str,
}

impl RouteRequest<'_> {
    /// Routes the request and writes the access log line. None means blocked.
    pub(crate) async fn allow(&self, router: &Router, first_payload: &[u8]) -> Option<Decision> {
        let sniffed = self.sniffing.sniff(first_payload, self.host);
        let sniffed_domain = sniffed.as_ref().map(|s| s.domain.as_str());
        let sniffed_protocol = sniffed.as_ref().map(|s| s.protocol);
        let is_fake_ip = sniffed.as_ref().is_some_and(|s| s.is_fake_ip);

        let (domain, ip) = if let Some(d) = sniffed_domain {
            // With routeOnly the original IP is still dialed, so IP rules must see it,
            // UNLESS it's a fake IP or fakedns/fakedns+others.
            let ip = match self.host {
                Host::Ip(ip) if self.sniffing.route_only && !is_fake_ip => Some(*ip),
                _ => None,
            };
            (Some(d), ip)
        } else {
            match self.host {
                Host::Domain(name) => (Some(name.as_str()), None),
                Host::Ip(ip) => (None, Some(*ip)),
            }
        };
        let protocol = if let Some(p) = sniffed_protocol {
            Some(p)
        } else if router.needs_sniff() {
            routing::sniff(first_payload, self.network)
        } else {
            None
        };
        let proc_cell = std::sync::OnceLock::new();
        let query = Query {
            inbound: self.ctx_tag,
            inbound_protocol: self.inbound_protocol,
            inbound_port: self.inbound_port,
            user: self.email,
            source: self.peer,
            network: self.network,
            domain,
            ip,
            port: self.port,
            protocol,
            attributes: None,
            local_ip: None,
            vless_route: self.vless_route,
            process_info: router.needs_process.then_some(&proc_cell),
        };
        let mut decision = router.route(&query).await;
        let network = if self.network == Network::Tcp {
            "tcp"
        } else {
            "udp"
        };
        let label = if let Some(d) = sniffed_domain {
            d.to_owned()
        } else {
            host_label(self.host)
        };
        let to = format!("{network}:{}:{}", label, self.port);
        // Xray's dispatcher logs a routed session as accepted, blackhole or not.
        let accepted = true;
        decision.access_close = log::access_tracked(
            self.peer,
            self.from_prefix,
            accepted,
            to,
            self.ctx_tag,
            &decision.tag,
            decision.detour.separator(),
            self.email,
        );
        match &decision.action {
            Action::Block(block) if block.response().is_some() => Some(decision),
            Action::Block(_) => None,
            _ => Some(decision),
        }
    }
}

pub(crate) fn host_label(host: &Host) -> String {
    match host {
        Host::Ip(IpAddr::V6(ip)) => format!("[{ip}]"),
        Host::Ip(ip) => ip.to_string(),
        Host::Domain(name) => name.clone(),
    }
}

/// Resolves a target, IPv4 first: many servers have no working IPv6 route.
pub(crate) async fn resolve_all(host: &Host, port: u16) -> io::Result<Vec<SocketAddr>> {
    let mut addrs = match host {
        Host::Ip(ip) => vec![SocketAddr::new(*ip, port)],
        Host::Domain(name) => {
            crate::log::dns(format!("resolving {name}:{port}"));
            let list: Vec<SocketAddr> = crate::dns::resolve_all(name, port).await?;
            crate::log::dns(format!("resolved {name}:{port} -> {list:?}"));
            list
        }
    };
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no address for host",
        ));
    }
    addrs.sort_by_key(SocketAddr::is_ipv6);
    Ok(addrs)
}

pub(crate) async fn resolve(host: &Host, port: u16) -> io::Result<SocketAddr> {
    Ok(resolve_all(host, port).await?[0])
}

pub fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || a == 0
                || a >= 224
                || (a == 100 && (64..128).contains(&b))
                || (a == 192 && b == 0 && c == 0 && (d < 8 || matches!(d, 8..=10 | 170 | 171)))
                || (a == 192 && b == 0 && c == 2)
                || (a == 192 && b == 52 && c == 193)
                || (a == 192 && b == 88 && c == 99 && d == 2)
                || (a == 198 && (b == 18 || b == 19))
                || (a == 198 && b == 51 && c == 100)
                || (a == 203 && b == 0 && c == 113)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private(IpAddr::V4(v4));
            }
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || (segs[0] & 0xfe00) == 0xfc00
                || (segs[0] & 0xffc0) == 0xfe80
                || (segs[0] & 0xff00) == 0xff00
                || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0])
                || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 1)
                || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] <= 1)
                || (segs[0] == 0x2001 && segs[1] == 0)
                || (segs[0] == 0x2001
                    && segs[1] == 1
                    && segs[2..7] == [0, 0, 0, 0, 0]
                    && matches!(segs[7], 1..=3))
                || (segs[0] == 0x2001 && segs[1] == 2 && segs[2] == 0)
                || (segs[0] == 0x2001 && segs[1] == 3)
                || (segs[0] == 0x2001 && (segs[1] & 0xfff0) == 0x0020)
                || (segs[0] == 0x2001 && (segs[1] & 0xfff0) == 0x0030)
                || (segs[0] == 0x2001 && segs[1] == 0x0db8)
                || segs[0] == 0x2002
                || (segs[0] == 0x3fff && (segs[1] & 0xf000) == 0)
                || segs[0] == 0x5f00
        }
    }
}

pub(crate) struct Activity {
    start: Instant,
    last: AtomicU64,
}

impl Activity {
    pub(crate) fn new() -> Self {
        Self {
            start: Instant::now(),
            last: AtomicU64::new(0),
        }
    }

    pub(crate) fn touch(&self) {
        self.last
            .store(self.start.elapsed().as_millis() as u64, Ordering::Relaxed);
    }

    fn idle(&self) -> Duration {
        self.start
            .elapsed()
            .saturating_sub(Duration::from_millis(self.last.load(Ordering::Relaxed)))
    }
}

/// Runs both directions until `connIdle` passes without traffic. Once one side
/// finishes, the other keeps going only while it stays active (Xray's
/// uplinkOnly/downlinkOnly semantics).
pub(crate) async fn relay(
    up: impl std::future::Future<Output = io::Result<()>>,
    down: impl std::future::Future<Output = io::Result<()>>,
    activity: &Activity,
) -> io::Result<()> {
    relay_policy(up, down, activity, crate::policy::get()).await
}

/// Per-inbound and per-user cancellation hub matching Xray-core v26.12.22 (#7545):
/// removing a user or inbound via HandlerService closes its active connections.
#[derive(Default)]
struct RevocationHub {
    inbounds: RwLock<std::collections::HashMap<String, tokio::sync::watch::Sender<u64>>>,
    users: RwLock<std::collections::HashMap<(String, String), tokio::sync::watch::Sender<u64>>>,
}

static REVOCATION_HUB: std::sync::LazyLock<RevocationHub> =
    std::sync::LazyLock::new(RevocationHub::default);

pub(crate) struct RevocationToken {
    inbound: tokio::sync::watch::Receiver<u64>,
    user: Option<tokio::sync::watch::Receiver<u64>>,
}

impl RevocationToken {
    pub(crate) async fn cancelled(&mut self) {
        match &mut self.user {
            Some(user_rx) => {
                tokio::select! {
                    _ = self.inbound.changed() => {}
                    _ = user_rx.changed() => {}
                }
            }
            None => {
                let _ = self.inbound.changed().await;
            }
        }
    }
}

pub(crate) fn subscribe_revocation(inbound_tag: &str, email: &str) -> RevocationToken {
    let inbound = {
        let existing = REVOCATION_HUB
            .inbounds
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(inbound_tag)
            .map(tokio::sync::watch::Sender::subscribe);
        match existing {
            Some(rx) => rx,
            None => {
                let mut map = REVOCATION_HUB
                    .inbounds
                    .write()
                    .unwrap_or_else(PoisonError::into_inner);
                map.entry(inbound_tag.to_owned())
                    .or_insert_with(|| tokio::sync::watch::channel(0).0)
                    .subscribe()
            }
        }
    };
    let user = if email.is_empty() {
        None
    } else {
        let key = (inbound_tag.to_owned(), email.to_ascii_lowercase());
        let existing = REVOCATION_HUB
            .users
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .map(tokio::sync::watch::Sender::subscribe);
        Some(match existing {
            Some(rx) => rx,
            None => {
                let mut map = REVOCATION_HUB
                    .users
                    .write()
                    .unwrap_or_else(PoisonError::into_inner);
                map.entry(key)
                    .or_insert_with(|| tokio::sync::watch::channel(0).0)
                    .subscribe()
            }
        })
    };
    RevocationToken { inbound, user }
}

pub(crate) fn revoke_user(inbound_tag: &str, email: &str) {
    if email.is_empty() {
        return;
    }
    let key = (inbound_tag.to_owned(), email.to_ascii_lowercase());
    let removed = REVOCATION_HUB
        .users
        .write()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(&key);
    if let Some(tx) = removed {
        tx.send_modify(|v| *v = v.wrapping_add(1));
    }
}

pub(crate) fn revoke_inbound(inbound_tag: &str) {
    let removed = REVOCATION_HUB
        .inbounds
        .write()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(inbound_tag);
    if let Some(tx) = removed {
        tx.send_modify(|v| *v = v.wrapping_add(1));
    }
    REVOCATION_HUB
        .users
        .write()
        .unwrap_or_else(PoisonError::into_inner)
        .retain(|(tag, _), _| tag != inbound_tag);
}

pub(crate) async fn relay_policy_revokable(
    up: impl std::future::Future<Output = io::Result<()>>,
    down: impl std::future::Future<Output = io::Result<()>>,
    activity: &Activity,
    policy: crate::policy::PolicySettings,
    revoked: &mut RevocationToken,
) -> io::Result<()> {
    tokio::select! {
        res = relay_policy(up, down, activity, policy) => res,
        _ = revoked.cancelled() => Ok(()),
    }
}

pub(crate) async fn relay_policy(
    up: impl std::future::Future<Output = io::Result<()>>,
    down: impl std::future::Future<Output = io::Result<()>>,
    activity: &Activity,
    policy: crate::policy::PolicySettings,
) -> io::Result<()> {
    tokio::pin!(up, down);
    tokio::select! {
        result = &mut up => {
            result?;
            activity.touch();
            tokio::select! { _ = &mut down => {}, _ = idle_for(activity, policy.downlink_only) => {} }
        }
        result = &mut down => {
            result?;
            activity.touch();
            tokio::select! { _ = &mut up => {}, _ = idle_for(activity, policy.uplink_only) => {} }
        }
        _ = idle_for(activity, policy.conn_idle) => {}
    }
    Ok(())
}

pub(crate) async fn idle_for(activity: &Activity, limit: Duration) {
    loop {
        let left = limit.saturating_sub(activity.idle());
        if left.is_zero() {
            return;
        }
        tokio::time::sleep(left).await;
    }
}

pub(crate) async fn copy<R, W>(
    reader: &mut R,
    writer: &mut W,
    activity: &Activity,
    count: impl Fn(usize),
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    copy_buf(
        reader,
        writer,
        activity,
        count,
        crate::policy::get().buffer_size,
    )
    .await
}

/// Per-thread pool of reusable copy buffers: avoids cross-core mutex contention
/// and covers both TCP (`policy.bufferSize`) and UDP (65 KiB) buffers.
const MAX_POOLED_BUFFERS: usize = 16;
const MAX_POOLED_CAPACITY: usize = 256 * 1024;

thread_local! {
    static BUFFER_POOL: std::cell::RefCell<Vec<Vec<u8>>> = const { std::cell::RefCell::new(Vec::new()) };
}

pub(crate) struct PooledBuffer {
    pub(crate) buf: Vec<u8>,
}

impl PooledBuffer {
    pub(crate) fn acquire(capacity: usize) -> Self {
        let target_cap = capacity.max(512);
        let reused = BUFFER_POOL
            .try_with(|cell| {
                let Ok(mut pool) = cell.try_borrow_mut() else {
                    return None;
                };
                // Pick the smallest cached buffer that fits without reallocation.
                let best = pool
                    .iter()
                    .enumerate()
                    .filter(|(_, b)| b.capacity() >= target_cap)
                    .min_by_key(|(_, b)| b.capacity())
                    .map(|(i, _)| i)?;
                let mut buf = pool.swap_remove(best);
                // Pooled buffers keep their initialized length: only a grown tail is zeroed.
                buf.resize(target_cap, 0);
                Some(buf)
            })
            .ok()
            .flatten();
        Self {
            buf: reused.unwrap_or_else(|| vec![0u8; target_cap]),
        }
    }
}

impl Drop for PooledBuffer {
    fn drop(&mut self) {
        let cap = self.buf.capacity();
        if cap > 0 && cap <= MAX_POOLED_CAPACITY {
            let _ = BUFFER_POOL.try_with(|cell| {
                if let Ok(mut pool) = cell.try_borrow_mut() {
                    if pool.len() < MAX_POOLED_BUFFERS {
                        pool.push(std::mem::take(&mut self.buf));
                    }
                }
            });
        }
    }
}

/// Reads into a pooled buffer that is held only while data is ready: an idle flow
/// returns it on every Pending, so open but quiet flows cost no copy buffers.
/// When `needs_flush` is set and the reader has no immediately available bytes,
/// flushes the writer before parking so request/response traffic is never stalled
/// while bulk transfers coalesce writes without redundant flushes.
async fn read_pooled_or_flush<R, W>(
    reader: &mut R,
    writer: &mut W,
    buf_size: usize,
    needs_flush: &mut bool,
) -> io::Result<(PooledBuffer, usize)>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    std::future::poll_fn(|cx| {
        let mut pooled = PooledBuffer::acquire(buf_size);
        let mut buf = ReadBuf::new(&mut pooled.buf);
        match Pin::new(&mut *reader).poll_read(cx, &mut buf) {
            Poll::Ready(Ok(())) => {
                let n = buf.filled().len();
                Poll::Ready(Ok((pooled, n)))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                drop(pooled);
                if *needs_flush {
                    match Pin::new(&mut *writer).poll_flush(cx) {
                        Poll::Ready(Ok(())) => *needs_flush = false,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => {}
                    }
                }
                Poll::Pending
            }
        }
    })
    .await
}

pub(crate) async fn copy_buf<R, W>(
    reader: &mut R,
    writer: &mut W,
    activity: &Activity,
    count: impl Fn(usize),
    buf_size: usize,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    copy_buf_limited(reader, writer, activity, count, buf_size, 0).await
}

pub(crate) async fn copy_buf_limited<R, W>(
    reader: &mut R,
    writer: &mut W,
    activity: &Activity,
    count: impl Fn(usize),
    buf_size: usize,
    speed_limit_bps: u64,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut needs_flush = false;
    let mut rate_start = tokio::time::Instant::now();
    let mut rate_bytes: u64 = 0;
    loop {
        let (pooled, n) = read_pooled_or_flush(reader, writer, buf_size, &mut needs_flush).await?;
        if n == 0 {
            if needs_flush {
                writer.flush().await?;
            }
            let _ = writer.shutdown().await;
            return Ok(());
        }
        writer.write_all(&pooled.buf[..n]).await?;
        drop(pooled);
        needs_flush = true;
        count(n);
        activity.touch();
        if speed_limit_bps > 0 {
            rate_bytes = rate_bytes.saturating_add(n as u64);
            let elapsed = rate_start.elapsed();
            let expected = Duration::from_secs_f64(rate_bytes as f64 / speed_limit_bps as f64);
            if expected > elapsed {
                if needs_flush {
                    writer.flush().await?;
                    needs_flush = false;
                }
                tokio::time::sleep(expected - elapsed).await;
            }
            // Periodically re-anchor so long idle periods do not build unbounded burst debt.
            if elapsed >= Duration::from_secs(1) {
                rate_start = tokio::time::Instant::now();
                rate_bytes = 0;
            }
        }
    }
}

pub(crate) struct PrefixedStreamIo<S> {
    pub(crate) inner: S,
    pub(crate) prefix: Vec<u8>,
    pub(crate) pos: usize,
}

impl<S> PrefixedStreamIo<S> {
    pub(crate) fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            pos: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStreamIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.pos < this.prefix.len() {
            let to_copy = (this.prefix.len() - this.pos).min(output.remaining());
            output.put_slice(&this.prefix[this.pos..this.pos + to_copy]);
            this.pos += to_copy;
            if this.pos == this.prefix.len() {
                this.prefix = Vec::new();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, output)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStreamIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, input)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S: VisionStreamIo> VisionStreamIo for PrefixedStreamIo<S> {
    fn release_record_alignment(&mut self) {
        self.inner.release_record_alignment();
    }

    fn poll_read_direct(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.pos < this.prefix.len() {
            let to_copy = (this.prefix.len() - this.pos).min(output.remaining());
            output.put_slice(&this.prefix[this.pos..this.pos + to_copy]);
            this.pos += to_copy;
            if this.pos == this.prefix.len() {
                this.prefix = Vec::new();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read_direct(cx, output)
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_direct(cx, input)
    }

    fn poll_flush_direct(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush_direct(cx)
    }

    fn poll_shutdown_direct(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown_direct(cx)
    }
}

pub(crate) struct PrefixedReader<'a, R> {
    pub(crate) early: Vec<u8>,
    pub(crate) pos: usize,
    pub(crate) inner: &'a mut R,
}

/// Replays bytes read past the VLESS header before reading the stream.
impl<R: AsyncRead + Unpin> AsyncRead for PrefixedReader<'_, R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.pos < this.early.len() {
            let n = (this.early.len() - this.pos).min(buf.remaining());
            buf.put_slice(&this.early[this.pos..this.pos + n]);
            this.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut *this.inner).poll_read(cx, buf)
    }
}

pub(crate) struct CombinedStream<R, W> {
    pub(crate) r: R,
    pub(crate) w: W,
}

impl<R: AsyncRead + Unpin, W: Unpin> AsyncRead for CombinedStream<R, W> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().r).poll_read(cx, buf)
    }
}

impl<R: Unpin, W: AsyncWrite + Unpin> AsyncWrite for CombinedStream<R, W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().w).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().w).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().w).poll_shutdown(cx)
    }
}

pub(crate) struct DirectIoWrapper<T> {
    pub(crate) inner: T,
}

impl<T: AsyncRead + Unpin> AsyncRead for DirectIoWrapper<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for DirectIoWrapper<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> VisionStreamIo for DirectIoWrapper<T> {
    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, output)
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, input)
    }
}

pub enum MaybeEncrypted<S> {
    Plain(S),
    Encrypted(Box<xray_vless_encryption::EncryptedStream<S>>),
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for MaybeEncrypted<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Encrypted(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for MaybeEncrypted<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Encrypted(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Encrypted(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Encrypted(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

impl<S: VisionStreamIo + Send> VisionStreamIo for MaybeEncrypted<S> {
    fn close_on_error(
        &mut self,
        code: u16,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>>
    where
        Self: Send,
    {
        match self {
            Self::Plain(s) => s.close_on_error(code),
            Self::Encrypted(s) => s.get_mut().close_on_error(code),
        }
    }

    fn release_record_alignment(&mut self) {
        match self {
            Self::Plain(s) => s.release_record_alignment(),
            Self::Encrypted(s) => s.get_mut().release_record_alignment(),
        }
    }

    fn poll_read_direct(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.as_mut().get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read_direct(cx, output),
            Self::Encrypted(s) => s.poll_read_vision_direct(cx, output),
        }
    }

    fn poll_write_direct(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.as_mut().get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write_direct(cx, input),
            Self::Encrypted(s) => s.poll_write_vision_direct(cx, input),
        }
    }

    fn poll_flush_direct(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<io::Result<()>> {
        match self.as_mut().get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush_direct(cx),
            Self::Encrypted(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown_direct(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<io::Result<()>> {
        match self.as_mut().get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown_direct(cx),
            Self::Encrypted(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

async fn udp_up<R: AsyncRead + Unpin>(
    mut reader: PrefixedReader<'_, R>,
    link: &UdpLink,
    activity: &Activity,
    traffic: &Traffic,
) -> io::Result<()> {
    loop {
        let mut len = [0u8; 2];
        match reader.read_exact(&mut len).await {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            other => {
                other?;
            }
        }
        let len = u16::from_be_bytes(len) as usize;
        let mut pooled = PooledBuffer::acquire(len);
        reader.read_exact(&mut pooled.buf[..len]).await?;
        link.send(&pooled.buf[..len]).await?;
        drop(pooled);
        traffic.up(len);
        activity.touch();
    }
}

async fn udp_down<W: AsyncWrite + Unpin>(
    link: &UdpLink,
    writer: &mut W,
    activity: &Activity,
    traffic: &Traffic,
) -> io::Result<()> {
    loop {
        let (mut pooled, n) = link.recv_pooled().await?;
        traffic.down(n);
        pooled.buf[..2].copy_from_slice(&(n as u16).to_be_bytes());
        writer.write_all(&pooled.buf[..2 + n]).await?;
        drop(pooled);
        writer.flush().await?;
        activity.touch();
    }
}

async fn write_vision_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    version: u8,
) -> io::Result<()> {
    use rand::Rng;
    let pad_len = rand::thread_rng().gen_range(64..=128);
    let mut seed = vec![0u8; pad_len];
    rand::thread_rng().fill(&mut seed[..]);

    let addons = prost::Message::encode_to_vec(&Addons {
        flow: VISION_FLOW.to_owned(),
        seed,
    });
    let mut header = vec![version, addons.len() as u8];
    header.extend_from_slice(&addons);
    stream.write_all(&header).await?;
    stream.flush().await
}

/// Xray's flow rules: Vision only for users configured with it, only over
/// TLS 1.3, REALITY or VLESS encryption, never for plain UDP; and a Vision user without the
/// flow may only send UDP, directly or as XUDP over Mux.
fn check_flow(
    request: &Request,
    user: &User,
    vision_capable: bool,
    first: &[u8],
) -> io::Result<bool> {
    let reject = |msg: String| Err(io::Error::new(io::ErrorKind::PermissionDenied, msg));
    let account = uuid::Uuid::from_bytes(user.id);
    match request.flow.as_deref().unwrap_or("") {
        VISION_FLOW if user.flow == VISION_FLOW => {
            if request.command == Command::Udp {
                return reject(format!("{VISION_FLOW} doesn't support UDP"));
            }
            if !vision_capable {
                return reject("XTLS only supports TLS and REALITY directly for now.".into());
            }
            Ok(true)
        }
        VISION_FLOW => reject(format!(
            "account {account} is not able to use the flow {VISION_FLOW}"
        )),
        "" => {
            // Xray's isMuxAndNotXUDP: the first Mux frame opens session 0 over UDP.
            let mux_not_xudp = request.command == Command::Mux
                && !(first.len() >= 7 && first[2] == 0 && first[3] == 0 && first[6] == 2);
            if user.flow == VISION_FLOW && (request.command == Command::Tcp || mux_not_xudp) {
                return reject(format!(
                    "account {account} is rejected since the client flow is empty. Note that the pure TLS proxy has certain TLS in TLS characters."
                ));
            }
            Ok(false)
        }
        other => reject(format!("unknown request flow {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn users() -> Vec<User> {
        vec![User {
            id: [7; 16],
            hash: [0; 56],
            email: "u".into(),
            level: 0,
            flow: String::new(),
            reverse: None,
            testseed: DEFAULT_VISION_SEED,
        }]
    }

    fn header(addr: &[u8]) -> Vec<u8> {
        let mut h = vec![0];
        h.extend_from_slice(&[7; 16]);
        h.extend_from_slice(&[0, 1, 0x01, 0xbb]);
        h.extend_from_slice(addr);
        h
    }

    #[test]
    fn parses_domain_request_with_early_data() {
        let mut buf = header(&[2, 11]);
        buf.extend_from_slice(b"example.com");
        buf.extend_from_slice(b"GET");
        let (req, len) = parse_request(&buf, &users()).unwrap();
        assert_eq!(req.host, Host::Domain("example.com".into()));
        assert_eq!(req.port, 443);
        assert_eq!(&buf[len..], b"GET");
    }

    #[test]
    fn reports_incomplete_and_rejects_unknown_user() {
        let buf = header(&[1, 1, 2, 3]);
        assert_eq!(
            parse_request(&buf[..buf.len() - 1], &users()),
            Err(ParseError::Incomplete)
        );
        let mut bad = buf.clone();
        bad[1] = 0;
        assert_eq!(
            parse_request(&bad, &users()),
            Err(ParseError::Invalid("unknown user"))
        );
    }

    #[test]
    fn matches_uuid_with_any_version_and_variant_bytes() {
        let mut buf = header(&[2, 11]);
        buf.extend_from_slice(b"example.com");
        // The client sends route bytes where ProcessUUID zeroes them.
        buf[7] = 0x12;
        buf[8] = 0x34;
        let (req, _) = parse_request(&buf, &users()).expect("masked UUID should match");
        assert_eq!(req.user, 0);
        assert_eq!(req.vless_route, 0x1234);

        let mut other = buf.clone();
        other[1] = 0x11;
        assert_eq!(
            parse_request(&other, &users()),
            Err(ParseError::Invalid("unknown user"))
        );
    }

    #[test]
    fn sniff_waits_only_for_partial_tls_or_http() {
        let mut tls = vec![0x16, 0x03, 0x01, 0x00, 0x64];
        assert!(sniff_needs_more(&tls));
        tls.extend(std::iter::repeat_n(0u8, 100));
        assert!(!sniff_needs_more(&tls));

        let mut http = b"GET / HTTP/1.1\r\nHost: example".to_vec();
        assert!(sniff_needs_more(&http));
        http.extend_from_slice(b"\r\n\r\n");
        assert!(!sniff_needs_more(&http));

        assert!(!sniff_needs_more(b"\x13BitTorrent protocol"));
        let oversized_tls = [0x16, 0x03, 0x01, 0xff, 0xff];
        assert!(!sniff_needs_more(&oversized_tls));

        // ClientHello (body 60 bytes, total handshake 64 bytes) split across two TLS records.
        let mut multi = vec![0x16, 0x03, 0x01, 0x00, 0x20, 0x01, 0x00, 0x00, 0x3c];
        multi.extend(std::iter::repeat_n(0u8, 28)); // first record complete (32 bytes), 32 bytes missing
        assert!(sniff_needs_more(&multi));
        multi.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x20]);
        multi.extend(std::iter::repeat_n(0u8, 10)); // second record partial
        assert!(sniff_needs_more(&multi));
        multi.extend(std::iter::repeat_n(0u8, 22)); // second record completes ClientHello
        assert!(!sniff_needs_more(&multi));
    }

    #[test]
    fn private_ranges() {
        assert!(is_private("127.0.0.1".parse().unwrap()));
        assert!(is_private("10.1.2.3".parse().unwrap()));
        assert!(is_private("192.0.2.1".parse().unwrap()));
        assert!(is_private("198.18.0.1".parse().unwrap()));
        assert!(is_private("2001:db8::1".parse().unwrap()));
        assert!(is_private("2002:c000:0204::".parse().unwrap()));
        assert!(is_private("::ffff:192.168.1.1".parse().unwrap()));
        assert!(!is_private("1.1.1.1".parse().unwrap()));
        assert!(!is_private("2606:4700:4700::1111".parse().unwrap()));
    }

    #[tokio::test]
    async fn route_only_sniffing_keeps_ip_rules() {
        let config = serde_json::json!({
            "outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "blocked", "protocol": "blackhole"}],
            "routing": {"rules": [{"type": "field", "outboundTag": "blocked", "ip": ["10.0.0.0/8"]}]}
        });
        let router = Router::build(&config, &[]).unwrap();
        let host = Host::Ip("10.0.0.1".parse().unwrap());
        let payload = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let sniff_route_only = Sniffing {
            http: true,
            tls: false,
            route_only: true,
            ..Default::default()
        };
        let sniff_override = Sniffing {
            http: true,
            tls: false,
            route_only: false,
            ..Default::default()
        };
        let route = |sniffing| RouteRequest {
            ctx_tag: "in",
            inbound_protocol: Some("vless"),
            inbound_port: 443,
            email: "u",
            peer: "203.0.113.5:40000".parse().unwrap(),
            network: Network::Tcp,
            host: &host,
            port: 80,
            sniffing,
            vless_route: None,
            from_prefix: "",
        };
        // routeOnly still dials 10.0.0.1; without it the sniffed domain is dialed instead.
        assert!(route(&sniff_route_only)
            .allow(&router, payload)
            .await
            .is_none());
        let decision = route(&sniff_override)
            .allow(&router, payload)
            .await
            .unwrap();
        assert_eq!(decision.tag, "direct");
    }

    #[tokio::test]
    async fn sniffing_domains_excluded_and_metadata_only() {
        let sniffing = Sniffing {
            http: true,
            tls: true,
            quic: false,
            route_only: false,
            metadata_only: false,
            domains_excluded: std::sync::Arc::new(vec![
                ExcludedDomainRule::parse("example.com").unwrap(),
                ExcludedDomainRule::parse("test.org").unwrap(),
            ]),
            ..Default::default()
        };
        let http_excluded = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert_eq!(sniffing.domain(http_excluded), None);

        let sub_excluded = b"GET / HTTP/1.1\r\nHost: sub.example.com\r\n\r\n";
        assert_eq!(sniffing.domain(sub_excluded), None);

        let http_allowed = b"GET / HTTP/1.1\r\nHost: allowed.com\r\n\r\n";
        assert_eq!(
            sniffing.domain(http_allowed),
            Some("allowed.com".to_string())
        );

        let metadata_sniffing = Sniffing {
            metadata_only: true,
            ..sniffing
        };
        assert_eq!(metadata_sniffing.domain(http_allowed), None);
    }

    #[test]
    fn sniffing_domain_and_ip_rules_follow_xray() {
        let sniffing = Sniffing {
            domains_excluded: std::sync::Arc::new(vec![
                ExcludedDomainRule::parse("domain:example.com").unwrap(),
                ExcludedDomainRule::parse("full:only.example").unwrap(),
                ExcludedDomainRule::parse("keyword:tracker").unwrap(),
                ExcludedDomainRule::parse("regexp:^ads[0-9]+\\.example$").unwrap(),
                ExcludedDomainRule::parse("dotless:local").unwrap(),
                ExcludedDomainRule::parse("plain-substring").unwrap(),
            ]),
            ips_excluded: std::sync::Arc::new(vec![
                ExcludedIpRule::Cidr {
                    network: "10.0.0.0".parse().unwrap(),
                    prefix: 8,
                    inverted: false,
                },
                ExcludedIpRule::Cidr {
                    network: "2001:db8::".parse().unwrap(),
                    prefix: 32,
                    inverted: false,
                },
            ]),
            ..Default::default()
        };
        assert!(sniffing.is_excluded("sub.example.com"));
        assert!(sniffing.is_excluded("EXAMPLE.COM"));
        assert!(!sniffing.is_excluded("example.com.evil"));
        assert!(sniffing.is_excluded("only.example"));
        assert!(!sniffing.is_excluded("sub.only.example"));
        assert!(sniffing.is_excluded("my-tracker.example"));
        assert!(sniffing.is_excluded("ads12.example"));
        assert!(sniffing.is_excluded("localhost"));
        assert!(!sniffing.is_excluded("local.host"));
        assert!(sniffing.is_excluded("has-plain-substring-inside.example"));
        assert!(!sniffing.is_excluded("unrelated.example"));

        assert!(sniffing.is_ip_excluded("10.1.2.3".parse().unwrap()));
        assert!(!sniffing.is_ip_excluded("11.0.0.1".parse().unwrap()));
        assert!(sniffing.is_ip_excluded("2001:db8::1".parse().unwrap()));
        assert!(!sniffing.is_ip_excluded("2001:db9::1".parse().unwrap()));
        // "!" inverts the rule, as geodata's reverse match.
        let inverted = Sniffing {
            ips_excluded: std::sync::Arc::new(vec![ExcludedIpRule::Cidr {
                network: "192.0.2.0".parse().unwrap(),
                prefix: 24,
                inverted: true,
            }]),
            ..Default::default()
        };
        assert!(inverted.is_ip_excluded("198.51.100.1".parse().unwrap()));
        assert!(!inverted.is_ip_excluded("192.0.2.5".parse().unwrap()));
    }

    #[test]
    fn sniffing_quic_initial_honors_dest_override_and_exclusions() {
        let packet = crate::quic_sniff::tests::build_quic_initial_packet(1, "quic.example");
        let excluded_packet =
            crate::quic_sniff::tests::build_quic_initial_packet(1, "sub.blocked.example");
        let sniffing = Sniffing {
            quic: true,
            domains_excluded: std::sync::Arc::new(vec![ExcludedDomainRule::parse(
                "domain:blocked.example",
            )
            .unwrap()]),
            ..Default::default()
        };
        let mut host = Host::Ip("192.0.2.1".parse().unwrap());
        let out = sniffing.sniff(&packet, &host).unwrap();
        assert_eq!(out.domain, "quic.example");
        assert_eq!(out.protocol, "quic");
        sniffing.override_host(&packet, &mut host);
        assert_eq!(host, Host::Domain("quic.example".into()));

        assert!(sniffing
            .sniff(&excluded_packet, &Host::Ip("192.0.2.1".parse().unwrap()))
            .is_none());
    }

    #[tokio::test]
    async fn fakedns_sniffing_and_dest_override() {
        let pool = xray_transport::fake_dns::FakeDnsPoolConfig {
            ip_pool: "198.18.0.0/15".to_string(),
            pool_size: 1000,
        };
        let multi = xray_transport::fake_dns::FakeDnsMulti::from_configs(&[pool]).unwrap();
        crate::fakedns::init(multi);

        let fake_ips = crate::fakedns::get_fake_ip_for_domain("fakedomain.test", true, false);
        assert_eq!(fake_ips.len(), 1);
        let fake_ip = fake_ips[0];

        let sniff_fakedns = Sniffing {
            fakedns: true,
            route_only: true,
            ..Default::default()
        };

        let mut host = Host::Ip(fake_ip);
        let payload = b"";
        let sniffed = sniff_fakedns.sniff(payload, &host);
        assert!(sniffed.is_some());
        let res = sniffed.unwrap();
        assert_eq!(res.domain, "fakedomain.test");
        assert_eq!(res.protocol, "fakedns");
        assert!(res.is_fake_ip);

        // override_host turns host into Host::Domain("fakedomain.test") even with route_only: true
        sniff_fakedns.override_host(payload, &mut host);
        assert_eq!(host, Host::Domain("fakedomain.test".to_string()));

        // Test fakedns+others: unmapped IP in pool sniffs payload
        let unmapped_in_pool: std::net::IpAddr = "198.18.254.254".parse().unwrap();
        let sniff_fakedns_other = Sniffing {
            fakedns_other: true,
            ..Default::default()
        };
        let http_payload = b"GET / HTTP/1.1\r\nHost: unmapped.test\r\n\r\n";
        let sniffed = sniff_fakedns_other.sniff(http_payload, &Host::Ip(unmapped_in_pool));
        assert!(sniffed.is_some());
        let res = sniffed.unwrap();
        assert_eq!(res.domain, "unmapped.test");
        assert_eq!(res.protocol, "fakedns+others");
        assert!(res.is_fake_ip);

        // Test fakedns+others: IP outside pool is NOT sniffed
        let outside_pool: std::net::IpAddr = "1.2.3.4".parse().unwrap();
        let sniffed_outside = sniff_fakedns_other.sniff(http_payload, &Host::Ip(outside_pool));
        assert!(sniffed_outside.is_none());
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn handshake_times_out_when_client_sends_no_data() {
        let (_client, server) = tokio::io::duplex(64);
        let ctx = Context {
            tag: "vless-in".into(),
            protocol: "vless",
            port: 443,
            users: RwLock::new(vec![]),
            hysteria_users: RwLock::new(vec![]),
            tuic_users: RwLock::new(vec![]),
            anytls_users: RwLock::new(vec![]),
            socks_auth: RwLock::new(Arc::new(xray_proxy::inbound::SocksInboundAuth::NoAuth)),
            ss_users: RwLock::new(vec![]),
            ss_method: RwLock::new(None),
            ss_password: RwLock::new(None),
            router: Arc::new(Router::build(&serde_json::json!({}), &[]).unwrap()),
            sniffing: Sniffing::default(),
            fallbacks: vec![],
            fallback_index: Default::default(),
            vmess_filter: Arc::new(std::sync::Mutex::new(
                xray_proxy::vmess::server::AuthIdFilter::new(120, 65536),
            )),
            ss2022_salt_pool: Arc::new(std::sync::Mutex::new(
                xray_proxy::shadowsocks2022::SaltPool::new(60, 65536),
            )),
            vless_encryption: None,
            vmess_keys: Default::default(),
            user_index: Default::default(),
            ss_users_version: std::sync::atomic::AtomicU64::new(0),
        };

        let _lock = crate::policy::TEST_LOCK.lock().unwrap();
        crate::policy::init_single(crate::policy::PolicySettings {
            handshake: Duration::from_millis(50),
            ..Default::default()
        });

        let (r, w) = tokio::io::split(server);
        let err = serve(r, w, &ctx, "127.0.0.1:12345".parse().unwrap())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        crate::policy::init_single(crate::policy::PolicySettings::default());
    }

    #[test]
    fn pooled_buffer_reuses_64k_udp_and_large_tcp_buffers() {
        let first = PooledBuffer::acquire(65537);
        let ptr = first.buf.as_ptr();
        drop(first);

        let second = PooledBuffer::acquire(65537);
        assert_eq!(
            second.buf.as_ptr(),
            ptr,
            "65 KiB buffer must be returned to and reused from the thread-local pool"
        );
    }

    #[tokio::test]
    async fn copy_buf_flushes_on_pending_and_eof() {
        let (mut tx, mut rx) = tokio::io::duplex(4096);
        let (mut dst_tx, mut dst_rx) = tokio::io::duplex(4096);
        let activity = Activity::new();

        let copy_task =
            tokio::spawn(
                async move { copy_buf(&mut rx, &mut dst_tx, &activity, |_| {}, 4096).await },
            );

        tx.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        dst_rx.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");

        tx.write_all(b"pong").await.unwrap();
        tx.shutdown().await.unwrap();
        let mut rest = Vec::new();
        dst_rx.read_to_end(&mut rest).await.unwrap();
        assert_eq!(&rest, b"pong");

        copy_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn revocation_closes_active_relay_on_user_or_inbound_removal() {
        let mut user_tok = subscribe_revocation("rev-in", "alice@example.com");
        let activity = Activity::new();
        let relay_task = tokio::spawn(async move {
            relay_policy_revokable(
                std::future::pending(),
                std::future::pending(),
                &activity,
                crate::policy::PolicySettings::default(),
                &mut user_tok,
            )
            .await
        });
        tokio::task::yield_now().await;
        revoke_user("rev-in", "ALICE@example.com");
        timeout(Duration::from_secs(1), relay_task)
            .await
            .expect("relay must stop after user removal")
            .unwrap()
            .unwrap();

        let mut in_tok = subscribe_revocation("rev-in-2", "bob@example.com");
        let activity2 = Activity::new();
        let relay_task2 = tokio::spawn(async move {
            relay_policy_revokable(
                std::future::pending(),
                std::future::pending(),
                &activity2,
                crate::policy::PolicySettings::default(),
                &mut in_tok,
            )
            .await
        });
        tokio::task::yield_now().await;
        revoke_inbound("rev-in-2");
        timeout(Duration::from_secs(1), relay_task2)
            .await
            .expect("relay must stop after inbound removal")
            .unwrap()
            .unwrap();
    }
}
