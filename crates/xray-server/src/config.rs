//! Subset of the Xray JSON config that this server understands. Unknown or
//! unsupported entries are skipped with a warning so a full 3x-ui config loads.

use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use http::{HeaderName, HeaderValue};
use serde_json::Value;
use uuid::Uuid;

use crate::log;
use crate::policy;
use crate::routing::Router;
use crate::stats;

pub struct Config {
    pub log: log::Settings,
    /// gRPC API address from the inbound tagged like `api.tag` (or `api.listen`).
    pub api: Option<SocketAddr>,
    /// `api.services`, lowercased; Xray serves only the listed ones.
    pub api_services: Vec<String>,
    pub stats: stats::Policy,
    pub inbounds: Vec<Inbound>,
    pub router: Router,
    pub dns: Option<xray_config::DnsConfig>,
    pub policy: policy::PolicyManager,
    pub fakedns: Option<crate::fakedns::FakeDnsMulti>,
    pub observatory: Option<Arc<crate::observatory::Observatory>>,
    pub metrics_listen: Option<SocketAddr>,
    pub api_tag: Option<String>,
    pub env: HashMap<String, String>,
    pub geodata: Option<crate::geodata_updater::GeodataConfig>,
}

pub static ENV_TABLE: std::sync::LazyLock<std::sync::RwLock<HashMap<String, String>>> =
    std::sync::LazyLock::new(|| std::sync::RwLock::new(HashMap::new()));

pub fn get_env(key: &str) -> Option<String> {
    if let Ok(table) = ENV_TABLE.read() {
        if let Some(val) = table.get(key) {
            return Some(val.clone());
        }
    }
    std::env::var(key).ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundTransport {
    Tcp,
    Websocket(crate::ws::WsSettings),
    HttpUpgrade(crate::httpupgrade::HttpUpgradeSettings),
    Grpc(crate::grpc::GrpcSettings),
    Xhttp(Box<XhttpSettings>),
    Hysteria,
    Kcp(Arc<crate::kcp::KcpSettings>),
    Xdrive(Arc<crate::xdrive::XdriveConfig>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundProtocol {
    Vless,
    Trojan,
    Vmess,
    Socks,
    Http,
    Shadowsocks,
    Dokodemo,
    Hysteria,
    Wireguard,
    Masque,
    Tun,
    Tuic,
    AnyTls,
}

impl InboundProtocol {
    pub const fn as_xray_name(self) -> &'static str {
        match self {
            Self::Vless => "vless",
            Self::Trojan => "trojan",
            Self::Vmess => "vmess",
            Self::Socks => "socks",
            Self::Http => "http",
            Self::Shadowsocks => "shadowsocks",
            Self::Dokodemo => "dokodemo-door",
            Self::Hysteria => "hysteria",
            Self::Wireguard => "wireguard",
            Self::Masque => "masque",
            Self::Tun => "tun",
            Self::Tuic => "tuic",
            Self::AnyTls => "anytls",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum TproxyMode {
    #[default]
    Off,
    Tproxy,
    Redirect,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct SockoptSettings {
    pub mark: u32,
    /// As Xray builds it: 256 for `true`, -1 for `false`, else the number.
    pub tcp_fast_open: Option<i32>,
    pub tproxy: TproxyMode,
    pub tcp_keep_alive_interval: Option<i32>,
    pub tcp_keep_alive_idle: Option<i32>,
    pub tcp_congestion: Option<String>,
    pub tcp_user_timeout_ms: Option<u32>,
    pub tcp_max_seg: Option<u32>,
    pub v6only: bool,
    pub mptcp: bool,
    pub interface: Option<String>,
    pub trusted_x_forwarded_for: Vec<String>,
    pub penetrate: bool,
    pub address_port_strategy: AddressPortStrategy,
    pub happy_eyeballs: Option<HappyEyeballsSettings>,
    pub tcp_window_clamp: Option<u32>,
    pub custom_sockopt: Vec<CustomSockopt>,
    /// `sockopt.domainStrategy`: how the dialer resolves a domain target.
    pub domain_strategy: Option<crate::routing::FreedomStrategy>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomSockopt {
    pub system: Option<String>,
    pub network: Option<String>,
    pub level: i32,
    pub opt: i32,
    pub value: CustomSockoptValue,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CustomSockoptValue {
    Int(i32),
    Str(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AddressPortStrategy {
    #[default]
    None,
    SrvPortOnly,
    SrvAddressOnly,
    SrvPortAndAddress,
    TxtPortOnly,
    TxtAddressOnly,
    TxtPortAndAddress,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HappyEyeballsSettings {
    pub prioritize_ipv6: bool,
    pub interleave: u32,
    pub try_delay_ms: u32,
    pub max_concurrent_try: u32,
}

impl Default for HappyEyeballsSettings {
    fn default() -> Self {
        Self {
            prioritize_ipv6: false,
            interleave: 1,
            try_delay_ms: 0,
            max_concurrent_try: 4,
        }
    }
}

/// Xray's `portMap` value: the destination overrides for one local port.
pub type DokodemoPortMap = HashMap<u16, (Option<crate::vless::Host>, Option<u16>)>;

#[derive(Clone, Debug)]
pub struct DokodemoSettings {
    pub address: Option<crate::vless::Host>,
    pub port: Option<u16>,
    pub follow_redirect: bool,
    /// `portMap`: inbound local port to an overridden destination. Either half
    /// may be absent, leaving the corresponding rewrite field in place.
    pub port_map: DokodemoPortMap,
    pub user_level: u32,
    /// Whether "tcp" is among the networks; Xray opens no TCP listener otherwise.
    pub tcp: bool,
}

/// Xray's NetworkList: a comma-separated string or an array, "tcp" when absent.
/// Dokodemo also takes `allowedNetwork`, which `network` overrides.
fn network_list(settings: &Value, allowed_network: bool) -> Vec<String> {
    let value = settings
        .get("network")
        .filter(|v| !v.is_null())
        .or_else(|| {
            allowed_network
                .then(|| settings.get("allowedNetwork"))
                .flatten()
        })
        .filter(|v| !v.is_null());
    let names: Vec<&str> = match value {
        None => vec!["tcp"],
        Some(Value::String(s)) => s.split(',').collect(),
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        Some(_) => Vec::new(),
    };
    names
        .into_iter()
        .map(|n| n.trim().to_ascii_lowercase())
        .filter(|n| !n.is_empty())
        .collect()
}

#[derive(Clone, Debug)]
pub enum ShadowsocksMethod {
    Aead2017(Arc<xray_proxy::shadowsocks::aead2017::Method>),
    Ss2022(Arc<xray_proxy::shadowsocks2022::Method>),
}

#[derive(Clone, Debug)]
pub struct ShadowsocksUser {
    pub method: ShadowsocksMethod,
    pub email: String,
    pub level: u32,
}

#[derive(Clone, Debug)]
pub struct Fallback {
    pub name: String,
    pub alpn: String,
    pub path: String,
    pub dest: FallbackDest,
    pub xver: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FallbackDest {
    Tcp(crate::vless::Host, u16),
    /// A socket path; `@name` is abstract and `@@name` abstract padded like Xray.
    Unix(String),
    ServeWsNone,
}

impl std::fmt::Display for FallbackDest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FallbackDest::Tcp(crate::vless::Host::Ip(ip), port) => {
                if ip.is_ipv6() {
                    write!(f, "[{ip}]:{port}")
                } else {
                    write!(f, "{ip}:{port}")
                }
            }
            FallbackDest::Tcp(crate::vless::Host::Domain(d), port) => write!(f, "{d}:{port}"),
            FallbackDest::Unix(path) => write!(f, "{path}"),
            FallbackDest::ServeWsNone => write!(f, "serve-ws-none"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Inbound {
    pub tag: String,
    pub listen: String,
    pub port: u16,
    pub protocol: InboundProtocol,
    pub users: Vec<User>,
    pub shadowsocks_users: Vec<ShadowsocksUser>,
    pub shadowsocks_top_method: Option<String>,
    pub shadowsocks_top_password: Option<String>,
    pub fallbacks: Vec<Fallback>,
    pub socks_auth: xray_proxy::inbound::SocksInboundAuth,
    /// Xray's `settings.userLevel`: the policy level of the inbound's users.
    pub user_level: u32,
    pub udp: bool,
    pub sniffing: crate::vless::Sniffing,
    pub dokodemo: Option<DokodemoSettings>,
    pub http_obfs: Option<crate::http_obfs::HttpObfsSettings>,
    pub tls: Option<TlsSettings>,
    pub reality: Option<RealityInboundSettings>,
    pub transport: InboundTransport,
    pub accept_proxy_protocol: crate::proxy_proto::ProxyProtocolAccept,
    pub tcp_masks: Option<Arc<Vec<crate::tcp_mask::TcpMask>>>,
    pub hysteria_users: Vec<crate::vless::HysteriaUser>,
    pub tuic_users: Vec<crate::tuic::TuicUser>,
    pub anytls_users: Vec<crate::anytls::AnyTlsUser>,
    pub hysteria_salamander: Option<String>,
    pub hysteria_gecko: Option<xray_transport::hysteria::gecko::GeckoPacketSize>,
    pub hysteria_udp_idle_timeout: Option<u64>,
    pub hysteria_masq: Option<HysteriaMasqConfig>,
    pub has_udphop: bool,
    pub vless_encryption: Option<Arc<xray_vless_encryption::Server>>,
    pub sockopt: Option<SockoptSettings>,
    pub quic_params: Option<xray_config::QuicParamsSettings>,
    pub wireguard: Option<Arc<xray_wireguard::ServerConfig>>,
    pub masque: Option<Arc<crate::masque_inbound::MasqueServerConfig>>,
    pub tun: Option<crate::tun_inbound::TunSettings>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HysteriaMasqType {
    NotFound,
    File,
    Proxy,
    String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HysteriaMasqConfig {
    pub masq_type: HysteriaMasqType,
    pub masq_file: Option<String>,
    pub masq_url: Option<String>,
    pub masq_string: Option<String>,
    pub masq_string_headers: HashMap<String, String>,
    pub masq_string_status_code: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub id: [u8; 16],
    pub hash: [u8; 56],
    pub email: String,
    pub level: u32,
    /// VLESS: `xtls-rprx-vision` or empty.
    pub flow: String,
    pub reverse: Option<String>,
    pub testseed: [u32; 4],
}

pub fn parse_testseed(val: Option<&Value>, fallback: [u32; 4]) -> [u32; 4] {
    if let Some(Value::Array(arr)) = val {
        if arr.len() >= 4 {
            let mut res = [0u32; 4];
            let mut valid = true;
            for (i, item) in arr.iter().take(4).enumerate() {
                if let Some(n) = item.as_u64() {
                    res[i] = n as u32;
                } else {
                    valid = false;
                    break;
                }
            }
            if valid {
                return res;
            }
        }
    }
    fallback
}

pub const VISION_FLOW: &str = "xtls-rprx-vision";

/// Like Xray, a non-UUID id maps to UUIDv5 in the nil namespace.
pub fn user_id(id: &str) -> [u8; 16] {
    *Uuid::parse_str(id)
        .unwrap_or_else(|_| Uuid::new_v5(&Uuid::nil(), id.as_bytes()))
        .as_bytes()
}

/// Like Xray's uuid.ParseString: only ids of 1..=30 characters are hashed,
/// anything else must be a UUID.
fn parse_user_id(id: &str) -> Result<[u8; 16], String> {
    let n = id.len();
    if !(32..=36).contains(&n) {
        if n == 0 || n > 30 {
            return Err(format!("invalid UUID: {id}"));
        }
        return Ok(user_id(id));
    }
    let hex: String = id.chars().filter(|c| *c != '-').collect();
    Uuid::parse_str(&hex)
        .map(|u| *u.as_bytes())
        .map_err(|_| format!("invalid UUID: {id}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertUsage {
    Encipherment,
    Issue,
    Verify,
}

#[derive(Debug, Clone)]
pub struct CertConfig {
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub cert_file: Option<String>,
    pub key_file: Option<String>,
    pub usage: CertUsage,
    pub ocsp_stapling: u64,
    pub one_time_loading: bool,
    pub build_chain: bool,
}

#[derive(Debug, Clone)]
pub struct TlsSettings {
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub certificates: Vec<CertConfig>,
    pub alpn: Vec<String>,
    pub reject_unknown_sni: bool,
    pub server_names: Vec<String>,
    pub min_version: Option<String>,
    pub max_version: Option<String>,
    pub cipher_suites: Vec<String>,
    /// Xray's `curvePreferences`: TLS key exchange groups, in order.
    pub curve_preferences: Vec<String>,
    pub ech_server_keys: Option<String>,
    pub ech_config_list: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealityInboundSettings {
    pub dest: FallbackDest,
    pub server_names: Vec<String>,
    pub private_key: [u8; 32],
    pub short_ids: Vec<[u8; 8]>,
    pub min_client_ver: Option<[u8; 3]>,
    pub max_client_ver: Option<[u8; 3]>,
    pub max_time_diff: u64,
    pub xver: u8,
    pub show: bool,
    pub alpn: Vec<String>,
    pub mldsa65_seed: Option<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XhttpSettings {
    pub path: String,
    pub host: String,
    pub mode: String,
    pub padding: (usize, usize),
    /// `xPaddingObfsMode`; `None` keeps the legacy Referer/query `x_padding`.
    pub padding_obfs: Option<PaddingObfs>,
    pub session: Meta,
    pub seq: Meta,
    pub uplink_data: Meta,
    pub stream_up_secs: (u64, u64),
    pub no_sse_header: bool,
    pub max_each_post: usize,
    pub max_buffered_posts: usize,
    pub max_each_down_bytes: usize,
    pub down_window: usize,
    pub response_headers: Vec<(HeaderName, HeaderValue)>,
    /// `serverMaxHeaderBytes`, Go's http.Server MaxHeaderBytes.
    pub max_header_bytes: usize,
    /// `h2Params`, mapped onto hyper's HTTP/2 server builder.
    pub h2_params: Option<XhttpH2Params>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XhttpH2Params {
    pub max_concurrent_streams: Option<u32>,
    pub max_read_frame_size: Option<u32>,
    pub initial_connection_window_size: Option<u32>,
    pub initial_stream_window_size: Option<u32>,
    pub keep_alive_interval: Option<std::time::Duration>,
    pub keep_alive_timeout: Option<std::time::Duration>,
    pub max_header_list_size: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    Path,
    Query,
    Header,
    Cookie,
    QueryInHeader,
    Body,
    Auto,
}

/// Where a piece of XHTTP metadata travels and under which name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    pub placement: Placement,
    pub key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaddingObfs {
    pub key: String,
    pub header: String,
    pub placement: Placement,
    pub tokenish: bool,
}

pub fn load(path: &str) -> Result<Config, String> {
    load_merged(&[path.to_owned()]).map(|(config, _)| config)
}

fn read_config_source(path: &str) -> Result<String, String> {
    if path == "stdin:" {
        use std::io::Read;
        let mut raw = String::new();
        std::io::stdin()
            .read_to_string(&mut raw)
            .map_err(|e| format!("failed to read stdin: {e}"))?;
        Ok(raw)
    } else {
        fs::read_to_string(path).map_err(|e| format!("failed to read {path}: {e}"))
    }
}

fn parse_json_value(raw: &str) -> Result<Value, String> {
    let stripped = strip_json_comments(raw);
    let mut root: Value =
        serde_json::from_str(&stripped).map_err(|e| format!("invalid JSON: {e}"))?;
    normalize_sections(&mut root);
    Ok(root)
}

/// Merges `overlay` into `base` following Xray-core's `infra/conf/xray.go` `Override` rules.
fn merge_config_values(base: &mut Value, overlay: Value, file_name: &str) -> Result<(), String> {
    let Some(base_obj) = base.as_object_mut() else {
        return Err("config root must be a JSON object".into());
    };
    let Value::Object(overlay_obj) = overlay else {
        return Err(format!("config {file_name} root must be a JSON object"));
    };

    for (key, val) in overlay_obj {
        if val.is_null() {
            continue;
        }
        match key.as_str() {
            "env" => {
                if let Value::Object(new_env) = val {
                    if let Some(Value::Object(cur_env)) = base_obj.get_mut("env") {
                        cur_env.extend(new_env);
                    } else {
                        base_obj.insert(key, Value::Object(new_env));
                    }
                } else {
                    base_obj.insert(key, val);
                }
            }
            "inbounds" => {
                let Value::Array(items) = val else {
                    base_obj.insert(key, val);
                    continue;
                };
                let entry = base_obj
                    .entry("inbounds")
                    .or_insert_with(|| Value::Array(Vec::new()));
                if !entry.is_array() {
                    *entry = Value::Array(Vec::new());
                }
                let arr = entry.as_array_mut().expect("inbounds array");
                let mut tag_index: HashMap<String, usize> = arr
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, cur)| {
                        cur.get("tag")
                            .and_then(Value::as_str)
                            .filter(|t| !t.is_empty())
                            .map(|t| (t.to_owned(), idx))
                    })
                    .collect();
                for item in items {
                    let tag = item
                        .get("tag")
                        .and_then(Value::as_str)
                        .filter(|t| !t.is_empty())
                        .map(str::to_owned);
                    if let Some(tag) = tag {
                        if let Some(&pos) = tag_index.get(&tag) {
                            arr[pos] = item;
                            continue;
                        }
                        tag_index.insert(tag, arr.len());
                    }
                    arr.push(item);
                }
            }
            "outbounds" => {
                let Value::Array(items) = val else {
                    base_obj.insert(key, val);
                    continue;
                };
                let entry = base_obj
                    .entry("outbounds")
                    .or_insert_with(|| Value::Array(Vec::new()));
                if !entry.is_array() {
                    *entry = Value::Array(Vec::new());
                }
                let arr = entry.as_array_mut().expect("outbounds array");
                let mut tag_index: HashMap<String, usize> = arr
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, cur)| {
                        cur.get("tag")
                            .and_then(Value::as_str)
                            .filter(|t| !t.is_empty())
                            .map(|t| (t.to_owned(), idx))
                    })
                    .collect();
                let is_tail = file_name.to_ascii_lowercase().contains("tail");
                let mut prepends = Vec::new();
                for item in items {
                    let tag = item
                        .get("tag")
                        .and_then(Value::as_str)
                        .filter(|t| !t.is_empty())
                        .map(str::to_owned);
                    if let Some(tag) = tag {
                        if let Some(&pos) = tag_index.get(&tag) {
                            arr[pos] = item;
                            continue;
                        }
                    }
                    if is_tail {
                        if let Some(tag) = item
                            .get("tag")
                            .and_then(Value::as_str)
                            .filter(|t| !t.is_empty())
                        {
                            tag_index.insert(tag.to_owned(), arr.len());
                        }
                        arr.push(item);
                    } else {
                        prepends.push(item);
                    }
                }
                if !prepends.is_empty() {
                    prepends.extend(std::mem::take(arr));
                    *arr = prepends;
                }
            }
            _ => {
                base_obj.insert(key, val);
            }
        }
    }
    Ok(())
}

pub fn load_merged(paths: &[String]) -> Result<(Config, Value), String> {
    if paths.is_empty() {
        return Err("no config files specified".into());
    }
    let mut merged: Option<Value> = None;
    for path in paths {
        let raw = read_config_source(path)?;
        let doc = parse_json_value(&raw)?;
        match &mut merged {
            None => {
                if !doc.is_object() {
                    return Err(format!("config {path} root must be a JSON object"));
                }
                merged = Some(doc);
            }
            Some(base) => {
                merge_config_values(base, doc, path)?;
            }
        }
    }
    let root = merged.expect("paths is non-empty");
    let config = parse_value(root.clone())?;
    Ok((config, root))
}

/// Xray's top-level sections. Go matches JSON names without case, so
/// `fakeDns` and `fakedns` are the same section.
const SECTIONS: [&str; 17] = [
    "log",
    "api",
    "dns",
    "routing",
    "policy",
    "inbounds",
    "outbounds",
    "transport",
    "stats",
    "reverse",
    "fakedns",
    "metrics",
    "observatory",
    "burstObservatory",
    "version",
    "geodata",
    "env",
];

static XRAY_JSON_KEYS_MAP: std::sync::LazyLock<HashMap<String, &'static str>> =
    std::sync::LazyLock::new(|| {
        crate::xray_keys::XRAY_JSON_KEYS
            .iter()
            .map(|&k| (k.to_ascii_lowercase(), k))
            .collect()
    });

/// Gives nested keys Xray's spelling when they match one of its field names
/// without case, as Go's JSON decoding does. Maps whose keys are data, not
/// field names, are left alone.
fn normalize_keys(value: &mut Value) {
    const DATA_MAPS: [&str; 6] = [
        "headers",
        "responseHeaders",
        "hosts",
        "attrs",
        "levels",
        "env",
    ];
    match value {
        Value::Object(map) => {
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                if let Some(&canonical) = XRAY_JSON_KEYS_MAP.get(&key.to_ascii_lowercase()) {
                    if canonical != key && !map.contains_key(canonical) {
                        if let Some(child) = map.remove(&key) {
                            map.insert(canonical.to_owned(), child);
                        }
                    }
                }
            }
            for (key, child) in map.iter_mut() {
                if !DATA_MAPS.contains(&key.as_str()) {
                    normalize_keys(child);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(normalize_keys),
        _ => {}
    }
}

fn normalize_sections(root: &mut Value) {
    let Some(map) = root.as_object_mut() else {
        return;
    };
    for (key, section) in map.iter_mut() {
        if !key.eq_ignore_ascii_case("env") {
            normalize_keys(section);
        }
    }
    let keys: Vec<String> = map.keys().cloned().collect();
    for key in keys {
        if let Some(canonical) = SECTIONS
            .iter()
            .find(|s| s.eq_ignore_ascii_case(&key) && **s != key)
        {
            if !map.contains_key(*canonical) {
                if let Some(value) = map.remove(&key) {
                    map.insert((*canonical).to_owned(), value);
                }
            }
        }
    }
}

fn parse_geodata(geo: &Value) -> Result<crate::geodata_updater::GeodataConfig, String> {
    let cron = geo.get("cron").and_then(Value::as_str).unwrap_or("");
    if !cron.is_empty() {
        crate::geodata_updater::CronSchedule::parse(cron).map_err(|_| {
            "failed to build geodata configuration: invalid geodata cron".to_string()
        })?;
    }
    let outbound = str_field(geo, "outbound").to_owned();
    let mut parsed_assets = Vec::new();
    if let Some(assets) = geo.get("assets").and_then(Value::as_array) {
        for asset in assets {
            let url = str_field(asset, "url");
            if !url.starts_with("https://") || url.len() <= 8 {
                return Err(format!("failed to build geodata configuration: invalid geodata asset url: {url}: scheme must be https"));
            }
            let host_part = &url[8..];
            let host = host_part.split(['/', '?', '#']).next().unwrap_or("");
            if host.is_empty() {
                return Err(format!("failed to build geodata configuration: invalid geodata asset url: {url}: scheme must be https"));
            }
            parsed_assets.push(crate::geodata_updater::GeodataAsset {
                url: url.to_owned(),
                file: str_field(asset, "file").to_owned(),
            });
        }
        if !cron.is_empty() {
            if assets.len() > 100 {
                return Err(
                    "failed to build geodata configuration: geodata supports at most 100 assets"
                        .into(),
                );
            }
            for asset in assets {
                let file = str_field(asset, "file");
                if !file.is_empty() && !file.to_ascii_lowercase().ends_with(".dat") {
                    return Err("failed to build geodata configuration: geodata asset file extension must be .dat".into());
                }
            }
        }
    }
    Ok(crate::geodata_updater::GeodataConfig {
        cron: cron.to_owned(),
        outbound,
        assets: parsed_assets,
    })
}

/// `version.min` / `version.max` against the Xray version this core stands in for.
fn check_version(root: &Value) -> Result<(), String> {
    fn compare(a: &str, b: &str) -> Result<std::cmp::Ordering, String> {
        let parts = |v: &str| -> Result<Vec<i64>, String> {
            v.split('.')
                .map(|p| {
                    p.parse()
                        .map_err(|_| format!("invalid version component {p} in {v}"))
                })
                .collect()
        };
        let (mut a, mut b) = (parts(a)?, parts(b)?);
        let len = a.len().max(b.len());
        a.resize(len, 0);
        b.resize(len, 0);
        Ok(a.cmp(&b))
    }
    let section = root.get("version").unwrap_or(&Value::Null);
    let core = crate::COMPAT_VERSION;
    let min = str_field(section, "min");
    if !min.is_empty() && compare(min, core)?.is_gt() {
        return Err(format!(
            "this config must be run on version {min} or higher"
        ));
    }
    let max = str_field(section, "max");
    if !max.is_empty() && compare(max, core)?.is_lt() {
        return Err(format!(
            "this config should be run on version {max} or lower"
        ));
    }
    Ok(())
}

/// Strips `//`, `#` and `/* */` comments outside strings as Xray-core's
/// `infra/conf/json/reader.go` does, preserving newlines for error locations.
fn strip_json_comments(raw: &str) -> std::borrow::Cow<'_, str> {
    #[derive(Clone, Copy)]
    enum State {
        Content,
        Escape,
        DoubleQuote,
        DoubleQuoteEscape,
        SingleQuote,
        SingleQuoteEscape,
        Comment,
        Slash,
        MultilineComment,
        MultilineCommentStar,
    }

    struct Output<'a> {
        raw: &'a [u8],
        written: usize,
        owned: Option<Vec<u8>>,
    }

    impl Output<'_> {
        fn push(&mut self, byte: u8) {
            match &mut self.owned {
                Some(owned) => owned.push(byte),
                None => self.written += 1,
            }
        }

        fn diverge(&mut self) {
            if self.owned.is_none() {
                let mut owned = Vec::with_capacity(self.raw.len());
                owned.extend_from_slice(&self.raw[..self.written]);
                self.owned = Some(owned);
            }
        }
    }

    let mut output = Output {
        raw: raw.as_bytes(),
        written: 0,
        owned: None,
    };
    let mut state = State::Content;
    for &byte in raw.as_bytes() {
        state = match state {
            State::Content => match byte {
                b'"' => {
                    output.push(byte);
                    State::DoubleQuote
                }
                b'\'' => {
                    output.push(byte);
                    State::SingleQuote
                }
                b'\\' => State::Escape,
                b'#' => {
                    output.diverge();
                    State::Comment
                }
                b'/' => State::Slash,
                _ => {
                    output.push(byte);
                    State::Content
                }
            },
            State::Escape => {
                output.push(b'\\');
                output.push(byte);
                State::Content
            }
            State::DoubleQuote => match byte {
                b'"' => {
                    output.push(byte);
                    State::Content
                }
                b'\\' => State::DoubleQuoteEscape,
                _ => {
                    output.push(byte);
                    State::DoubleQuote
                }
            },
            State::DoubleQuoteEscape => {
                output.push(b'\\');
                output.push(byte);
                State::DoubleQuote
            }
            State::SingleQuote => match byte {
                b'\'' => {
                    output.push(byte);
                    State::Content
                }
                b'\\' => State::SingleQuoteEscape,
                _ => {
                    output.push(byte);
                    State::SingleQuote
                }
            },
            State::SingleQuoteEscape => {
                output.push(b'\\');
                output.push(byte);
                State::SingleQuote
            }
            State::Comment => {
                if byte == b'\n' {
                    output.push(byte);
                    State::Content
                } else {
                    State::Comment
                }
            }
            State::Slash => match byte {
                b'/' => {
                    output.diverge();
                    State::Comment
                }
                b'*' => {
                    output.diverge();
                    State::MultilineComment
                }
                _ => {
                    output.push(b'/');
                    output.push(byte);
                    State::Content
                }
            },
            State::MultilineComment => match byte {
                b'*' => State::MultilineCommentStar,
                b'\n' => {
                    output.push(byte);
                    State::MultilineComment
                }
                _ => State::MultilineComment,
            },
            State::MultilineCommentStar => match byte {
                b'/' => State::Content,
                b'*' => State::MultilineCommentStar,
                b'\n' => {
                    output.push(byte);
                    State::MultilineComment
                }
                _ => State::MultilineComment,
            },
        };
    }
    if matches!(
        state,
        State::Escape | State::DoubleQuoteEscape | State::SingleQuoteEscape | State::Slash
    ) {
        output.diverge();
    }
    match output.owned {
        None => std::borrow::Cow::Borrowed(raw),
        Some(owned) => std::borrow::Cow::Owned(
            String::from_utf8(owned)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
        ),
    }
}

#[cfg(test)]
pub fn parse(raw: &str) -> Result<Config, String> {
    let root = parse_json_value(raw)?;
    parse_value(root)
}

fn parse_value(root: Value) -> Result<Config, String> {
    let mut env_map = HashMap::new();
    if let Some(env_obj) = root.get("env").and_then(Value::as_object) {
        for (k, v) in env_obj {
            let val = match v {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                _ => continue,
            };
            std::env::set_var(k, &val);
            env_map.insert(k.clone(), val);
        }
    }
    if let Ok(mut table) = ENV_TABLE.write() {
        table.extend(env_map.clone());
    }
    if root.get("reverse").is_some_and(|v| !v.is_null()) {
        return Err("The feature \"legacy reverse\" has been removed and migrated to \"VLESS Reverse Proxy\". Please update your config(s) according to release note and documentation.".into());
    }
    if let Some(t) = root.get("transport") {
        if !t.is_null() && t.as_object().is_some_and(|o| !o.is_empty()) {
            return Err("The feature Global transport config has been removed and migrated to streamSettings in inbounds and outbounds. Please update your config(s) according to release note and documentation.".into());
        }
    }
    let geodata = match root.get("geodata") {
        Some(geo) if !geo.is_null() && geo.as_object().is_some() => Some(parse_geodata(geo)?),
        _ => None,
    };
    check_version(&root)?;
    for key in ["inbounds", "outbounds"] {
        match root.get(key) {
            None | Some(Value::Null) | Some(Value::Array(_)) => {}
            Some(_) => return Err(format!("{key} must be an array")),
        }
    }
    if let Some(routing) = root.get("routing").filter(|value| !value.is_null()) {
        if !routing.is_object() {
            return Err("routing must be an object".into());
        }
        if let Some(rules) = routing.get("rules").filter(|value| !value.is_null()) {
            if !rules.is_array() {
                return Err("routing.rules must be an array".into());
            }
        }
    }
    if root
        .get("api")
        .filter(|api| !api.is_null())
        .is_some_and(|api| str_field(api, "tag").is_empty())
    {
        return Err("API tag can't be empty.".into());
    }
    let api_tag = root
        .get("api")
        .filter(|api| !api.is_null())
        .map(|api| str_field(api, "tag"))
        .filter(|t| !t.is_empty());
    let mut seen_tags = std::collections::HashSet::new();
    let mut api = match root
        .get("api")
        .filter(|api| !api.is_null())
        .map(|a| str_field(a, "listen"))
    {
        Some(listen) if !listen.is_empty() => Some(
            listen
                .parse()
                .map_err(|_| format!("invalid api.listen {listen:?}"))?,
        ),
        _ => None,
    };
    let mut inbounds = Vec::new();
    for (index, item) in array(&root, "inbounds").iter().enumerate() {
        let tag = str_field(item, "tag").to_owned();
        if !tag.is_empty() && !seen_tags.insert(tag.clone()) {
            return Err(format!("existing tag found: {tag}"));
        }
        if api.is_none() && api_tag == Some(tag.as_str()) {
            let port = parse_port(item.get("port")).ok_or("api inbound: invalid port")?;
            if let Some(value) = item.get("listen") {
                if !value.is_null() && value.as_str().is_none() {
                    return Err(format!("inbound {tag:?}: listen must be a string"));
                }
            }
            let listen = match str_field(item, "listen") {
                "" => "127.0.0.1",
                addr => addr,
            };
            let ip = listen
                .parse()
                .map_err(|_| format!("api inbound: invalid listen {listen:?}"))?;
            api = Some(SocketAddr::new(ip, port));
            continue;
        }
        let label = if tag.is_empty() {
            format!("#{index}")
        } else {
            tag.clone()
        };
        match parse_inbound(item, tag) {
            Ok(Some(inbound)) => match inbound_port_list(item)? {
                Some(ports) if ports.len() > 1 => {
                    for port in ports {
                        let mut inbound = inbound.clone();
                        inbound.port = port;
                        inbounds.push(inbound);
                    }
                }
                _ => inbounds.push(inbound),
            },
            Ok(None) => {}
            Err(e) => return Err(format!("inbound {label}: {e}")),
        }
    }
    let router = Router::build(&root, &asset_dirs())?;
    if let Some(log_section) = root.get("log").filter(|value| !value.is_null()) {
        if !log_section.is_object() {
            return Err("log must be an object".into());
        }
        if let Some(level) = log_section.get("loglevel") {
            if !level.is_null() && level.as_str().is_none() {
                return Err("log.loglevel must be a string".into());
            }
        }
    }
    if let Some(stats_section) = root.get("stats").filter(|value| !value.is_null()) {
        if !stats_section.is_object() {
            return Err("stats must be an object".into());
        }
    }
    validate_policy(&root)?;
    let section = root.get("log").unwrap_or(&Value::Null);
    let dns_log = section
        .get("dnsLog")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let access_bytes = section
        .get("accessBytes")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let log = log::Settings {
        level: str_field(section, "loglevel").to_owned(),
        access: str_field(section, "access").to_owned(),
        error: str_field(section, "error").to_owned(),
        mask_address: str_field(section, "maskAddress").to_owned(),
        dns_log,
        access_bytes,
    };
    // The upstream parser is client-side and rejects server-only sections, so
    // it only sees `dns`.
    let dns = match root.get("dns").filter(|section| !section.is_null()) {
        Some(section) => {
            match section.get("script") {
                None | Some(Value::Null) => {}
                Some(Value::String(script)) if script.is_empty() => {}
                Some(Value::String(_)) => {
                    return Err(
                        "dns.script is not supported: the Lua DNS engine is not implemented".into(),
                    );
                }
                Some(_) => return Err("dns.script must be a string".into()),
            }
            let use_system_hosts = match section.get("useSystemHosts") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(enabled)) => *enabled,
                Some(_) => return Err("dns.useSystemHosts must be a boolean".into()),
            };
            let mut section = xray_dns_section(section);
            let mut fakedns_indices = Vec::new();
            if let Some(Value::Array(servers)) = section.get_mut("servers") {
                for (idx, server) in servers.iter_mut().enumerate() {
                    match server {
                        Value::String(addr) if addr.eq_ignore_ascii_case("fakedns") => {
                            *addr = "127.0.0.1".to_owned();
                            fakedns_indices.push(idx);
                        }
                        Value::Object(obj) => {
                            if let Some(Value::String(addr)) = obj.get_mut("address") {
                                if addr.eq_ignore_ascii_case("fakedns") {
                                    *addr = "127.0.0.1".to_owned();
                                    fakedns_indices.push(idx);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            let only_dns = serde_json::json!({ "dns": section }).to_string();
            let parsed = xray_config::parse_xray_json_with_geodata_dirs(&only_dns, &asset_dirs())
                .map_err(|e| {
                let messages: Vec<String> =
                    e.diagnostics.iter().map(|d| format!("{d:?}")).collect();
                format!("dns: {}", messages.join("; "))
            })?;
            let mut dns = parsed.config.dns;
            for idx in fakedns_indices {
                if let Some(slot) = dns.servers.get_mut(idx) {
                    let endpoint = xray_config::DnsServerEndpoint::Domain {
                        domain: "fakedns".to_owned(),
                        port: 53,
                    };
                    match slot {
                        xray_config::DnsServerConfig::Ip(_)
                        | xray_config::DnsServerConfig::Domain { .. } => {
                            *slot = xray_config::DnsServerConfig::Domain {
                                domain: "fakedns".to_owned(),
                                port: 53,
                            };
                        }
                        xray_config::DnsServerConfig::Policy(policy) => {
                            policy.endpoint = endpoint;
                        }
                    }
                }
            }
            if use_system_hosts {
                merge_system_hosts(&mut dns)
                    .map_err(|e| format!("failed to read system hosts: {e}"))?;
            }
            Some(dns)
        }
        None => None,
    };
    let policy = policy::PolicyManager::from_config(&root);
    let fakedns = parse_fakedns(&root, dns.as_ref(), &inbounds)?;
    let observatory = crate::observatory::Observatory::from_config(&root)?;
    if let Some(obs) = &observatory {
        router.set_observatory(obs.clone());
    }
    Ok(Config {
        log,
        api,
        stats: stats::Policy::from_config(&root),
        inbounds,
        router,
        dns,
        policy,
        fakedns,
        observatory,
        metrics_listen: crate::metrics::parse(&root)?.and_then(|m| m.listen),
        api_tag: api_tag.map(str::to_owned),
        geodata,
        api_services: root
            .get("api")
            .map(|api| array(api, "services"))
            .unwrap_or_default()
            .iter()
            .filter_map(|s| s.as_str().map(str::to_ascii_lowercase))
            .collect(),
        env: env_map,
    })
}

/// Xray decodes these settings into typed Go structs, so a wrong JSON type is
/// a config error rather than a silently defaulted value.
fn validate_inbound_settings(settings: &Value, tag: &str) -> Result<(), String> {
    if settings.is_null() {
        return Ok(());
    }
    if !settings.is_object() {
        return Err(format!("inbound {tag:?}: settings must be an object"));
    }
    let string_fields = ["auth", "method", "password", "email"];
    for field in ["clients", "users", "accounts"] {
        let Some(value) = settings.get(field).filter(|value| !value.is_null()) else {
            continue;
        };
        let Some(entries) = value.as_array() else {
            return Err(format!(
                "inbound {tag:?}: settings.{field} must be an array"
            ));
        };
        for (index, entry) in entries.iter().enumerate() {
            if !entry.is_object() {
                return Err(format!(
                    "inbound {tag:?}: settings.{field}[{index}] must be an object"
                ));
            }
            for key in [
                "email",
                "id",
                "password",
                "pass",
                "user",
                "flow",
                "method",
                "encryption",
                "auth",
            ] {
                if let Some(value) = entry.get(key) {
                    if !value.is_null() && !value.is_string() {
                        return Err(format!(
                            "inbound {tag:?}: settings.{field}[{index}].{key} must be a string"
                        ));
                    }
                }
            }
            if let Some(level) = entry.get("level").filter(|value| !value.is_null()) {
                let Some(level) = level.as_u64() else {
                    return Err(format!(
                        "inbound {tag:?}: settings.{field}[{index}].level must be a non-negative integer"
                    ));
                };
                if level > u64::from(u32::MAX) {
                    return Err(format!(
                        "inbound {tag:?}: settings.{field}[{index}].level is out of range"
                    ));
                }
            }
        }
    }
    for field in string_fields {
        if let Some(value) = settings.get(field) {
            if !value.is_null() && value.as_str().is_none() {
                return Err(format!(
                    "inbound {tag:?}: settings.{field} must be a string"
                ));
            }
        }
    }
    if let Some(level) = settings.get("userLevel").filter(|value| !value.is_null()) {
        let Some(level) = level.as_u64() else {
            return Err(format!(
                "inbound {tag:?}: settings.userLevel must be a non-negative integer"
            ));
        };
        if level > u64::from(u32::MAX) {
            return Err(format!(
                "inbound {tag:?}: settings.userLevel is out of range"
            ));
        }
    }
    for field in ["udp", "followRedirect"] {
        if let Some(value) = settings.get(field) {
            if !value.is_null() && value.as_bool().is_none() {
                return Err(format!(
                    "inbound {tag:?}: settings.{field} must be a boolean"
                ));
            }
        }
    }
    Ok(())
}

/// Xray's policy types: level names are numeric map keys and every field is a
/// typed Go scalar, so wrong JSON types reject the config.
fn validate_policy(root: &Value) -> Result<(), String> {
    let Some(policy) = root.get("policy").filter(|value| !value.is_null()) else {
        return Ok(());
    };
    if !policy.is_object() {
        return Err("policy must be an object".into());
    }
    if let Some(system) = policy.get("system").filter(|value| !value.is_null()) {
        if !system.is_object() {
            return Err("policy.system must be an object".into());
        }
    }
    let Some(levels) = policy.get("levels").filter(|value| !value.is_null()) else {
        return Ok(());
    };
    let Some(levels) = levels.as_object() else {
        return Err("policy.levels must be an object".into());
    };
    for (name, level) in levels {
        if name.parse::<u32>().is_err() {
            return Err(format!("policy.levels key {name:?} is not a number"));
        }
        if level.is_null() {
            continue;
        }
        if !level.is_object() {
            return Err(format!("policy.levels.{name} must be an object"));
        }
        for field in [
            "handshake",
            "connIdle",
            "uplinkOnly",
            "downlinkOnly",
            "maxIps",
            "maxConnections",
            "speedLimitKbps",
        ] {
            if let Some(value) = level.get(field).filter(|value| !value.is_null()) {
                let Some(value) = value.as_u64() else {
                    return Err(format!(
                        "policy.levels.{name}.{field} must be a non-negative integer"
                    ));
                };
                if value > u64::from(u32::MAX) {
                    return Err(format!("policy.levels.{name}.{field} is out of range"));
                }
            }
        }
        if let Some(value) = level.get("bufferSize").filter(|value| !value.is_null()) {
            let Some(value) = value.as_i64() else {
                return Err(format!(
                    "policy.levels.{name}.bufferSize must be an integer"
                ));
            };
            if i64::from(i32::MIN) > value || value > i64::from(i32::MAX) {
                return Err(format!("policy.levels.{name}.bufferSize is out of range"));
            }
        }
        for field in ["statsUserUplink", "statsUserDownlink", "statsUserOnline"] {
            if let Some(value) = level.get(field).filter(|value| !value.is_null()) {
                if value.as_bool().is_none() {
                    return Err(format!("policy.levels.{name}.{field} must be a boolean"));
                }
            }
        }
    }
    Ok(())
}

fn parse_inbound(item: &Value, tag: String) -> Result<Option<Inbound>, String> {
    crate::finalmask::warn_inbound_finalmask(
        item.get("streamSettings").unwrap_or(&Value::Null),
        str_field(item, "protocol"),
        &tag,
    );
    let protocol = match str_field(item, "protocol") {
        "vless" => InboundProtocol::Vless,
        "trojan" => InboundProtocol::Trojan,
        "vmess" => InboundProtocol::Vmess,
        "socks" | "mixed" => InboundProtocol::Socks,
        "http" => InboundProtocol::Http,
        "shadowsocks" => InboundProtocol::Shadowsocks,
        "dokodemo-door" | "dokodemo" | "tunnel" => InboundProtocol::Dokodemo,
        "hysteria" => InboundProtocol::Hysteria,
        "tuic" => InboundProtocol::Tuic,
        "anytls" => InboundProtocol::AnyTls,
        "tun" => {
            let tun_cfg = crate::tun_inbound::parse(&tag, item)?;
            let sniffing = parse_sniffing(item.get("sniffing").unwrap_or(&Value::Null), &tag)?;
            let user_level = tun_cfg.user_level;
            return Ok(Some(Inbound {
                tag,
                listen: String::new(),
                port: 0,
                protocol: InboundProtocol::Tun,
                users: Vec::new(),
                shadowsocks_users: Vec::new(),
                shadowsocks_top_method: None,
                shadowsocks_top_password: None,
                fallbacks: Vec::new(),
                socks_auth: xray_proxy::inbound::SocksInboundAuth::NoAuth,
                user_level,
                udp: true,
                sniffing,
                dokodemo: None,
                http_obfs: None,
                tls: None,
                reality: None,
                transport: InboundTransport::Tcp,
                accept_proxy_protocol: crate::proxy_proto::ProxyProtocolAccept::None,
                tcp_masks: None,
                hysteria_users: Vec::new(),
                tuic_users: Vec::new(),
                anytls_users: Vec::new(),
                hysteria_salamander: None,
                hysteria_gecko: None,
                hysteria_udp_idle_timeout: None,
                hysteria_masq: None,
                has_udphop: false,
                vless_encryption: None,
                sockopt: None,
                quic_params: None,
                wireguard: None,
                masque: None,
                tun: Some(tun_cfg),
            }));
        }
        "wireguard" => {
            let wg_cfg = crate::wg_inbound::parse(&tag, item)?;
            let port = parse_port(item.get("port")).unwrap_or(wg_cfg.listen_addr.port());
            if let Some(value) = item.get("listen") {
                if !value.is_null() && value.as_str().is_none() {
                    return Err(format!("inbound {tag:?}: listen must be a string"));
                }
            }
            let listen = match str_field(item, "listen") {
                "" => String::new(),
                addr if addr.starts_with('/') || addr.starts_with('@') => {
                    return Err("unix socket listen is not supported".into());
                }
                addr => addr.to_owned(),
            };
            let sniffing = parse_sniffing(item.get("sniffing").unwrap_or(&Value::Null), &tag)?;
            let stream = item.get("streamSettings").unwrap_or(&Value::Null);
            let sockopt_settings = parse_sockopt(
                stream.get("sockopt").unwrap_or(&Value::Null),
                &format!("inbound {tag:?}"),
            )?;
            return Ok(Some(Inbound {
                tag,
                listen,
                port,
                protocol: InboundProtocol::Wireguard,
                users: Vec::new(),
                shadowsocks_users: Vec::new(),
                shadowsocks_top_method: None,
                shadowsocks_top_password: None,
                fallbacks: Vec::new(),
                socks_auth: xray_proxy::inbound::SocksInboundAuth::NoAuth,
                user_level: 0,
                udp: true,
                sniffing,
                dokodemo: None,
                http_obfs: None,
                tls: None,
                reality: None,
                transport: InboundTransport::Tcp,
                accept_proxy_protocol: crate::proxy_proto::ProxyProtocolAccept::None,
                tcp_masks: None,
                hysteria_users: Vec::new(),
                tuic_users: Vec::new(),
                anytls_users: Vec::new(),
                hysteria_salamander: None,
                hysteria_gecko: None,
                hysteria_udp_idle_timeout: None,
                hysteria_masq: None,
                has_udphop: false,
                vless_encryption: None,
                sockopt: sockopt_settings,
                quic_params: None,
                wireguard: Some(Arc::new(wg_cfg)),
                masque: None,
                tun: None,
            }));
        }
        "masque" => {
            let masque_cfg = crate::masque_inbound::parse(&tag, item)?;
            let port = parse_port(item.get("port")).unwrap_or(443);
            if let Some(value) = item.get("listen") {
                if !value.is_null() && value.as_str().is_none() {
                    return Err(format!("inbound {tag:?}: listen must be a string"));
                }
            }
            let listen = match str_field(item, "listen") {
                "" => String::new(),
                addr if addr.starts_with('/') || addr.starts_with('@') => {
                    return Err("unix socket listen is not supported".into());
                }
                addr => addr.to_owned(),
            };
            let stream = item.get("streamSettings").unwrap_or(&Value::Null);
            let network = stream_network(stream);
            if network != "masque" {
                return Err("the masque transport can only be used by the masque inbound".into());
            }
            let security = str_field(stream, "security");
            if security != "tls" {
                return Err("MASQUE requires \"security\": \"tls\"".into());
            }
            let tls_settings = parse_tls(stream.get("tlsSettings").unwrap_or(&Value::Null))?;
            let sniffing = parse_sniffing(item.get("sniffing").unwrap_or(&Value::Null), &tag)?;
            let sockopt_settings = parse_sockopt(
                stream.get("sockopt").unwrap_or(&Value::Null),
                &format!("inbound {tag:?}"),
            )?;
            let quic_params = parse_quic_params_from_stream(stream, &tag)?;
            return Ok(Some(Inbound {
                tag,
                listen,
                port,
                protocol: InboundProtocol::Masque,
                users: Vec::new(),
                shadowsocks_users: Vec::new(),
                shadowsocks_top_method: None,
                shadowsocks_top_password: None,
                fallbacks: Vec::new(),
                socks_auth: xray_proxy::inbound::SocksInboundAuth::NoAuth,
                user_level: 0,
                udp: true,
                sniffing,
                dokodemo: None,
                http_obfs: None,
                tls: Some(tls_settings),
                reality: None,
                transport: InboundTransport::Tcp,
                accept_proxy_protocol: crate::proxy_proto::ProxyProtocolAccept::None,
                tcp_masks: None,
                hysteria_users: Vec::new(),
                tuic_users: Vec::new(),
                anytls_users: Vec::new(),
                hysteria_salamander: None,
                hysteria_gecko: None,
                hysteria_udp_idle_timeout: None,
                hysteria_masq: None,
                has_udphop: false,
                vless_encryption: None,
                sockopt: sockopt_settings,
                quic_params,
                wireguard: None,
                masque: Some(Arc::new(masque_cfg)),
                tun: None,
            }));
        }
        other => return Err(format!("unknown config id: {other}")),
    };
    let stream = match item.get("streamSettings") {
        None | Some(Value::Null) => &Value::Null,
        Some(stream) if stream.is_object() => stream,
        Some(_) => return Err(format!("inbound {tag:?}: streamSettings must be an object")),
    };
    if let Some(settings) = item.get("settings").filter(|value| !value.is_null()) {
        if !settings.is_object() {
            return Err(format!("inbound {tag:?}: settings must be an object"));
        }
    }
    let network = stream_network(stream);
    let security = str_field(stream, "security").to_ascii_lowercase();

    if network == "masque" {
        return Err("the masque transport can only be used by the masque inbound".into());
    }
    if network == "xdrive" {
        if protocol != InboundProtocol::Vless {
            return Err("the xdrive transport can only be used by VLESS".into());
        }
        let settings = item.get("settings").unwrap_or(&Value::Null);
        let decryption = str_field(settings, "decryption");
        if decryption == "none" {
            return Err(
                "the xdrive transport needs VLESS \"decryption\", run \"xray vlessenc\" to get one"
                    .into(),
            );
        }
        if let Some(clients) = settings.get("clients").and_then(Value::as_array) {
            for client in clients {
                if !str_field(client, "flow").is_empty() {
                    return Err("the xdrive transport doesn't support VLESS \"flow\"".into());
                }
            }
        }
        if let Some(port_val) = item.get("port") {
            if let Some(s) = port_val.as_str() {
                if s.contains('-') || s.contains(',') {
                    return Err("the xdrive transport can only listen on one port".into());
                }
            }
        }
    }
    if protocol == InboundProtocol::Hysteria {
        if network != "hysteria" {
            return Err("not hysteria transport".into());
        }
        let settings = item.get("settings").unwrap_or(&Value::Null);
        if settings.get("version").and_then(Value::as_i64) != Some(2) {
            return Err("version != 2".into());
        }
        let h_settings = stream.get("hysteriaSettings").unwrap_or(&Value::Null);
        let timeout_val = h_settings
            .get("udpIdleTimeout")
            .or_else(|| settings.get("udpIdleTimeout"))
            .and_then(Value::as_u64);
        if let Some(t) = timeout_val {
            if t != 0 && !(2..=600).contains(&t) {
                return Err("UdpIdleTimeout must be between 2 and 600".into());
            }
        }
        let _ = parse_hysteria_masq(h_settings, settings)?;
    }

    let is_hysteria = protocol == InboundProtocol::Hysteria || network == "hysteria";
    let is_tcp = matches!(network.as_str(), "" | "tcp" | "raw");
    let is_ws = matches!(network.as_str(), "ws" | "websocket");
    let is_httpupgrade = network == "httpupgrade";
    let is_grpc = matches!(network.as_str(), "grpc" | "gun");
    let is_xhttp = matches!(network.as_str(), "xhttp" | "splithttp");
    let is_kcp = matches!(network.as_str(), "kcp" | "mkcp");
    let is_xdrive = network == "xdrive";
    let supported_security = matches!(security.as_str(), "" | "none" | "tls" | "reality");

    let kcp_settings = if is_kcp {
        Some(Arc::new(parse_kcp(stream)?))
    } else {
        None
    };

    let xdrive_settings = if is_xdrive {
        let xs = stream.get("xdriveSettings").unwrap_or(&Value::Null);
        Some(Arc::new(crate::xdrive::parse_xdrive_settings(xs)?))
    } else {
        None
    };

    if is_hysteria {
        if let Some(h_settings) = stream
            .get("hysteriaSettings")
            .filter(|value| !value.is_null())
        {
            if h_settings.get("version").and_then(Value::as_i64) != Some(2) {
                return Err("Failed to build Hysteria config. > version != 2".into());
            }
        }
        if security != "tls" {
            crate::log::warn!("skipping inbound {tag:?}: Hysteria requires TLS");
            return Ok(None);
        }
    } else if (!is_tcp
        && !is_ws
        && !is_httpupgrade
        && !is_grpc
        && !is_xhttp
        && !is_kcp
        && !is_xdrive)
        || !supported_security
    {
        if matches!(network.as_str(), "h2" | "h3" | "http" | "quic") {
            return Err(
                "The feature HTTP transport (without header padding, etc.) has been removed and migrated to XHTTP stream-one H2 & H3. Please update your config(s) according to release note and documentation.".into(),
            );
        }
        if !supported_security {
            return Err(format!("unknown streamSettings.security {security:?}"));
        }
        return Err(format!("Config: unknown transport protocol: {network}"));
    }
    let raw = stream
        .get("rawSettings")
        .or_else(|| stream.get("tcpSettings"));
    let header = raw.and_then(|r| r.get("header")).unwrap_or(&Value::Null);
    let header_type = str_field(header, "type");
    let http_obfs = if is_tcp && header_type == "http" {
        Some(parse_http_obfs(header))
    } else if is_tcp && !matches!(header_type, "" | "none") {
        crate::log::warn!(
            "skipping inbound {tag:?}: tcp header obfuscation {header_type:?} is not supported yet"
        );
        return Ok(None);
    } else {
        None
    };

    if let Some(value) = item.get("listen") {
        if !value.is_null() && value.as_str().is_none() {
            return Err(format!("inbound {tag:?}: listen must be a string"));
        }
    }
    let listen = str_field(item, "listen").to_owned();
    let is_unix_listen = !is_xdrive && (listen.starts_with('/') || listen.starts_with('@'));
    if is_unix_listen && cfg!(not(unix)) {
        return Err("unix socket listen is not supported".into());
    }
    let ports = inbound_port_list(item)?;
    if is_xdrive && ports.as_ref().is_some_and(|ports| ports.len() > 1) {
        return Err("the xdrive transport can only listen on one port".into());
    }
    let port = if is_xdrive || is_unix_listen {
        parse_port(item.get("port")).unwrap_or(0)
    } else if let Some(ports) = &ports {
        ports
            .first()
            .copied()
            .ok_or_else(|| "invalid or missing port".to_owned())?
    } else {
        return Err("invalid or missing port".into());
    };

    let settings = item.get("settings").unwrap_or(&Value::Null);
    validate_inbound_settings(settings, &tag)?;
    let mut vless_encryption = None;
    if protocol == InboundProtocol::Vless {
        let decryption = str_field(settings, "decryption");
        if decryption.is_empty() {
            if settings.get("decryption").is_some() {
                return Err(
                    "VLESS settings: please add/set \"decryption\":\"none\" to every settings"
                        .into(),
                );
            }
        } else if decryption != "none" {
            if settings.get("fallbacks").is_some() {
                return Err(
                    "VLESS settings: \"fallbacks\" can not be used together with \"decryption\""
                        .into(),
                );
            }
            use std::str::FromStr;
            let server_cfg = xray_vless_encryption::ServerConfig::from_str(decryption)
                .map_err(|_| format!("VLESS settings: unsupported \"decryption\": {decryption}"))?;
            vless_encryption = Some(Arc::new(xray_vless_encryption::Server::new(server_cfg)));
        }
    }
    let mut users = Vec::new();
    let default_flow = str_field(settings, "flow");
    if protocol == InboundProtocol::Vless && !matches!(default_flow, "" | VISION_FLOW) {
        return Err(format!(
            r#"VLESS "settings.flow" doesn't support "{default_flow}" in this version"#
        ));
    }
    let default_testseed = parse_testseed(
        settings.get("testseed"),
        xray_proxy::vless::DEFAULT_VISION_SEED,
    );
    let client_entries = if settings
        .get("clients")
        .is_some_and(|value| !value.is_null())
    {
        array(settings, "clients")
    } else {
        // Xray's `users` is the same list under an older name; `clients` wins.
        array(settings, "users")
    };
    for client in client_entries {
        let testseed = parse_testseed(client.get("testseed"), default_testseed);
        let flow = match (protocol, str_field(client, "flow")) {
            (InboundProtocol::Vless, "") => default_flow,
            (InboundProtocol::Vless, VISION_FLOW) => VISION_FLOW,
            (InboundProtocol::Vless, other) => {
                return Err(format!(
                    r#"VLESS users: "flow" doesn't support "{other}" in this version"#
                ))
            }
            (InboundProtocol::Trojan, flow) if !flow.is_empty() => {
                return Err("The feature Flow for Trojan has been removed. Please update your config(s) according to release note and documentation.".into());
            }
            _ => "",
        };
        if protocol == InboundProtocol::Vless && !str_field(client, "encryption").is_empty() {
            return Err(r#"VLESS users: "encryption" should not be in inbound settings"#.into());
        }
        let reverse = if protocol == InboundProtocol::Vless {
            if let Some(rev) = client.get("reverse") {
                if !rev.is_null() {
                    let tag = str_field(rev, "tag");
                    if tag.is_empty() {
                        return Err(r#"VLESS users: "tag" can't be empty for "reverse""#.into());
                    }
                    if rev.get("sniffing").is_some_and(|s| !s.is_null()) {
                        return Err(
                            r#"VLESS users: inbound's "reverse" can't have "sniffing""#.into()
                        );
                    }
                    Some(tag.to_string())
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        let id_str = str_field(client, "id");
        let pass_str = str_field(client, "password");
        let key = match protocol {
            InboundProtocol::Trojan => pass_str,
            InboundProtocol::Vless | InboundProtocol::Vmess => id_str,
            _ if !pass_str.is_empty() => pass_str,
            _ => id_str,
        };
        let uuid = if matches!(protocol, InboundProtocol::Vless | InboundProtocol::Vmess) {
            parse_user_id(key)?
        } else {
            user_id(key)
        };
        let level = parse_user_level(
            client.get("level"),
            if protocol == InboundProtocol::Vless {
                u64::from(u32::MAX)
            } else {
                255
            },
        )?;
        users.push(User {
            id: uuid,
            hash: crate::trojan::trojan_password_hash(key),
            email: str_field(client, "email").to_owned(),
            level,
            flow: flow.to_owned(),
            reverse,
            testseed,
        });
    }

    let mut socks_accounts = Vec::new();
    // Xray reads `accounts` and `users` as the same list; `accounts` wins.
    let sock_entries = if settings
        .get("accounts")
        .is_some_and(|value| !value.is_null())
    {
        array(settings, "accounts")
    } else {
        array(settings, "users")
    };
    for account in sock_entries {
        let u = str_field(account, "user");
        let p = str_field(account, "pass");
        if let Some(acc) = xray_proxy::inbound::SocksAccount::new(u.as_bytes(), p.as_bytes()) {
            socks_accounts.push(acc);
        }
    }
    let user_level = settings
        .get("userLevel")
        .and_then(Value::as_u64)
        .unwrap_or(0) as u32;
    let auth_str = str_field(settings, "auth");
    let socks_auth = if auth_str == "password" || !socks_accounts.is_empty() {
        xray_proxy::inbound::SocksInboundAuth::Password(socks_accounts)
    } else {
        xray_proxy::inbound::SocksInboundAuth::NoAuth
    };
    let networks = network_list(settings, protocol == InboundProtocol::Dokodemo);
    let udp = settings
        .get("udp")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || networks.iter().any(|n| n == "udp");

    let mut shadowsocks_users = Vec::new();
    if protocol == InboundProtocol::Shadowsocks {
        let top_method = str_field(settings, "method");
        let top_password = str_field(settings, "password");
        // Xray's `clients` overrides `users`; both name the user list.
        let clients = if settings
            .get("clients")
            .is_some_and(|value| !value.is_null())
        {
            array(settings, "clients")
        } else {
            array(settings, "users")
        };
        let is_ss2022 = top_method.starts_with("2022-blake3-");

        if is_ss2022 {
            if clients.is_empty() {
                let m = ss2022_method(top_method, top_password)?;
                let level = parse_user_level(settings.get("level"), 255)?;
                shadowsocks_users.push(ShadowsocksUser {
                    method: ShadowsocksMethod::Ss2022(Arc::new(m)),
                    email: str_field(settings, "email").to_owned(),
                    level,
                });
            } else {
                for entry in clients {
                    let method = match str_field(entry, "method") {
                        "" => top_method,
                        m => m,
                    };
                    let password = str_field(entry, "password");
                    let full_password = if top_password.is_empty() {
                        password.to_string()
                    } else {
                        format!("{top_password}:{password}")
                    };
                    let m = ss2022_method(method, &full_password)?;
                    let level = parse_user_level(entry.get("level"), 255)?;
                    shadowsocks_users.push(ShadowsocksUser {
                        method: ShadowsocksMethod::Ss2022(Arc::new(m)),
                        email: str_field(entry, "email").to_owned(),
                        level,
                    });
                }
            }
        } else {
            let entries: Vec<&Value> = if clients.is_empty() {
                vec![settings]
            } else {
                clients.iter().collect()
            };
            for entry in entries {
                let method = match str_field(entry, "method") {
                    "" => top_method,
                    m => m,
                };
                let password = str_field(entry, "password");
                let m = match xray_proxy::shadowsocks::aead2017::Method::new(method, password) {
                    Ok(m) => m,
                    Err(_) => {
                        return Err(format!("unknown cipher method: {method}"));
                    }
                };
                let level = parse_user_level(entry.get("level"), 255)?;
                shadowsocks_users.push(ShadowsocksUser {
                    method: ShadowsocksMethod::Aead2017(Arc::new(m)),
                    email: str_field(entry, "email").to_owned(),
                    level,
                });
            }
        }
    }

    let tls_section = match stream.get("tlsSettings") {
        None | Some(Value::Null) => &Value::Null,
        Some(section) if section.is_object() => section,
        Some(_) => return Err(format!("inbound {tag:?}: tlsSettings must be an object")),
    };
    if let Some(certificates) = tls_section
        .get("certificates")
        .filter(|value| !value.is_null())
    {
        if !certificates.is_array() {
            return Err(format!(
                "inbound {tag:?}: tlsSettings.certificates must be an array"
            ));
        }
        if certificates
            .as_array()
            .is_some_and(|items| items.iter().any(|item| !item.is_object()))
        {
            return Err(format!(
                "inbound {tag:?}: tlsSettings.certificates entries must be objects"
            ));
        }
    }
    if security == "tls" && array(tls_section, "certificates").is_empty() {
        // Xray starts such an inbound and fails every handshake; the others
        // keep running there too, so only this one is left out.
        crate::log::warn!("skipping inbound {tag:?}: tlsSettings.certificates is empty");
        return Ok(None);
    }
    let tls = if security == "tls" {
        Some(parse_tls(tls_section)?)
    } else {
        None
    };
    let reality = if security == "reality" {
        let Some(settings) = stream.get("realitySettings") else {
            crate::log::warn!("skipping inbound {tag:?}: missing realitySettings");
            return Ok(None);
        };
        match parse_reality(settings, &tag)? {
            Some(r) => Some(r),
            None => return Ok(None),
        }
    } else {
        None
    };
    let transport = if is_hysteria {
        InboundTransport::Hysteria
    } else if let Some(kcp) = kcp_settings {
        InboundTransport::Kcp(kcp)
    } else if let Some(xdrive) = xdrive_settings {
        InboundTransport::Xdrive(xdrive)
    } else if is_tcp {
        InboundTransport::Tcp
    } else if is_ws {
        InboundTransport::Websocket(parse_ws(stream.get("wsSettings").unwrap_or(&Value::Null))?)
    } else if is_httpupgrade {
        InboundTransport::HttpUpgrade(parse_httpupgrade(
            stream.get("httpupgradeSettings").unwrap_or(&Value::Null),
        )?)
    } else if is_grpc {
        InboundTransport::Grpc(parse_grpc(
            stream
                .get("grpcSettings")
                .or_else(|| stream.get("gunSettings"))
                .unwrap_or(&Value::Null),
        )?)
    } else {
        InboundTransport::Xhttp(Box::new(parse_xhttp(
            stream
                .get("xhttpSettings")
                .or_else(|| stream.get("splithttpSettings"))
                .unwrap_or(&Value::Null),
        )?))
    };

    let sniffing = parse_sniffing(item.get("sniffing").unwrap_or(&Value::Null), &tag)?;

    let mut fallbacks = Vec::new();
    let fallback_owner = if protocol == InboundProtocol::Trojan {
        "Trojan"
    } else {
        "VLESS"
    };
    for fb in array(settings, "fallbacks") {
        fallbacks.push(parse_fallback(fb).map_err(|e| format!("{fallback_owner} fallbacks: {e}"))?);
    }

    let dokodemo = if protocol == InboundProtocol::Dokodemo {
        // Xray accepts both spellings; `address`/`port` win when set.
        let addr_str = match str_field(settings, "address") {
            "" => str_field(settings, "rewriteAddress"),
            address => address,
        };
        let address = if !addr_str.is_empty() {
            Some(match addr_str.parse::<std::net::IpAddr>() {
                Ok(ip) => crate::vless::Host::Ip(ip),
                Err(_) => crate::vless::Host::Domain(addr_str.to_owned()),
            })
        } else {
            None
        };
        let port_field = |key: &str| -> Result<Option<u16>, String> {
            match settings.get(key) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::Number(number)) => number
                    .as_u64()
                    .and_then(|port| u16::try_from(port).ok())
                    .map(Some)
                    .ok_or_else(|| format!("dokodemo {key} must be 0-65535")),
                Some(_) => Err(format!("dokodemo {key} must be a number")),
            }
        };
        let port = match port_field("port")? {
            Some(port) if port != 0 => Some(port),
            _ => port_field("rewritePort")?.filter(|port| *port != 0),
        };
        let follow_redirect = match settings.get("followRedirect") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(enabled)) => *enabled,
            Some(_) => return Err("dokodemo followRedirect must be a boolean".into()),
        };
        Some(DokodemoSettings {
            address,
            port,
            follow_redirect,
            port_map: parse_dokodemo_port_map(settings.get("portMap"))?,
            user_level: settings
                .get("userLevel")
                .and_then(Value::as_u64)
                .unwrap_or(0) as u32,
            tcp: networks.iter().any(|n| n == "tcp"),
        })
    } else {
        None
    };

    let sockopt = stream.get("sockopt").unwrap_or(&Value::Null);
    let accept_proxy_protocol =
        inbound_accept_proxy_protocol(stream, sockopt, is_tcp, is_ws, is_httpupgrade)
            .map_err(|e| format!("inbound {tag:?}: {e}"))?;
    let tcp_masks = crate::tcp_mask::parse(stream).map_err(|e| format!("inbound {tag:?}: {e}"))?;
    let mut sockopt_settings = parse_sockopt(sockopt, &format!("inbound {tag:?}"))?;

    // As in Go Xray-core (always.go:102-110), dokodemo followRedirect automatically
    // enables receiving original destination and defaults tproxy to Redirect if Off.
    if let Some(ref doko) = dokodemo {
        if doko.follow_redirect {
            if let Some(ref mut s) = sockopt_settings {
                if s.tproxy == TproxyMode::Off {
                    s.tproxy = TproxyMode::Redirect;
                }
            } else {
                sockopt_settings = Some(SockoptSettings {
                    tproxy: TproxyMode::Redirect,
                    ..Default::default()
                });
            }
        }
    }

    let (shadowsocks_top_method, shadowsocks_top_password) =
        if protocol == InboundProtocol::Shadowsocks {
            (
                Some(str_field(settings, "method").to_owned()).filter(|s| !s.is_empty()),
                Some(str_field(settings, "password").to_owned()).filter(|s| !s.is_empty()),
            )
        } else {
            (None, None)
        };

    let mut hysteria_users = Vec::new();
    let mut tuic_users = Vec::new();
    let mut anytls_users = Vec::new();
    let mut hysteria_salamander = None;
    let mut hysteria_gecko = None;
    let mut hysteria_udp_idle_timeout = None;
    let mut hysteria_masq = None;
    let mut has_udphop = false;

    if protocol == InboundProtocol::Tuic {
        let user_list = {
            let u = array(settings, "users");
            if !u.is_empty() {
                u
            } else {
                array(settings, "clients")
            }
        };
        for u in user_list {
            let uuid_str = {
                let s = str_field(u, "uuid");
                if !s.is_empty() {
                    s
                } else {
                    str_field(u, "id")
                }
            };
            if uuid_str.is_empty() {
                continue;
            }
            let uuid = parse_user_id(uuid_str)?;
            tuic_users.push(crate::tuic::TuicUser {
                uuid,
                password: str_field(u, "password").to_owned(),
                email: str_field(u, "email").to_owned(),
                level: u.get("level").and_then(Value::as_u64).unwrap_or(0) as u32,
            });
        }
    }

    if protocol == InboundProtocol::AnyTls {
        let user_list = {
            let u = array(settings, "users");
            if !u.is_empty() {
                u
            } else {
                array(settings, "clients")
            }
        };
        for u in user_list {
            let pass = str_field(u, "password");
            if pass.is_empty() {
                continue;
            }
            let email = {
                let e = str_field(u, "email");
                if !e.is_empty() {
                    e
                } else {
                    str_field(u, "name")
                }
            };
            anytls_users.push(crate::anytls::AnyTlsUser::from_password(
                pass,
                email.to_owned(),
                u.get("level").and_then(Value::as_u64).unwrap_or(0) as u32,
            ));
        }
    }

    if protocol == InboundProtocol::Tuic {
        let user_list = {
            let u = array(settings, "users");
            if !u.is_empty() {
                u
            } else {
                array(settings, "clients")
            }
        };
        for u in user_list {
            let uuid_str = {
                let s = str_field(u, "uuid");
                if !s.is_empty() {
                    s
                } else {
                    str_field(u, "id")
                }
            };
            if uuid_str.is_empty() {
                continue;
            }
            let uuid = parse_user_id(uuid_str)?;
            tuic_users.push(crate::tuic::TuicUser {
                uuid,
                password: str_field(u, "password").to_owned(),
                email: str_field(u, "email").to_owned(),
                level: u.get("level").and_then(Value::as_u64).unwrap_or(0) as u32,
            });
        }
    }

    if protocol == InboundProtocol::AnyTls {
        let user_list = {
            let u = array(settings, "users");
            if !u.is_empty() {
                u
            } else {
                array(settings, "clients")
            }
        };
        for u in user_list {
            let pass = str_field(u, "password");
            if pass.is_empty() {
                continue;
            }
            let email = {
                let e = str_field(u, "email");
                if !e.is_empty() {
                    e
                } else {
                    str_field(u, "name")
                }
            };
            anytls_users.push(crate::anytls::AnyTlsUser::from_password(
                pass,
                email.to_owned(),
                u.get("level").and_then(Value::as_u64).unwrap_or(0) as u32,
            ));
        }
    }

    if is_hysteria {
        let users_arr = array(settings, "users");
        let clients_arr = array(settings, "clients");
        let user_list = if !users_arr.is_empty() {
            users_arr
        } else {
            clients_arr
        };
        for u in user_list {
            let auth = str_field(u, "auth");
            if !auth.is_empty() {
                hysteria_users.push(crate::vless::HysteriaUser {
                    auth: auth.to_owned(),
                    email: str_field(u, "email").to_owned(),
                    level: u.get("level").and_then(Value::as_u64).unwrap_or(0) as u32,
                });
            }
        }
        let h_settings = stream.get("hysteriaSettings").unwrap_or(&Value::Null);
        let top_auth = str_field(settings, "auth");
        let stream_auth = str_field(h_settings, "auth");
        let single_auth = if !top_auth.is_empty() {
            top_auth
        } else {
            stream_auth
        };
        if !single_auth.is_empty() && hysteria_users.is_empty() {
            hysteria_users.push(crate::vless::HysteriaUser {
                auth: single_auth.to_owned(),
                email: String::new(),
                level: 0,
            });
        }
        let timeout_val = h_settings
            .get("udpIdleTimeout")
            .or_else(|| settings.get("udpIdleTimeout"))
            .and_then(Value::as_u64);
        if let Some(t) = timeout_val {
            if t != 0 && !(2..=600).contains(&t) {
                return Err("UdpIdleTimeout must be between 2 and 600".into());
            }
            hysteria_udp_idle_timeout = Some(t);
        }
        hysteria_masq = parse_hysteria_masq(h_settings, settings)?;

        if let Some(masks) = stream
            .get("finalmask")
            .and_then(|f| f.get("udp"))
            .and_then(Value::as_array)
        {
            for mask in masks {
                let mask_type = str_field(mask, "type");
                let m_settings = mask.get("settings").unwrap_or(&Value::Null);
                if mask_type.eq_ignore_ascii_case("udphop") {
                    has_udphop = true;
                } else if mask_type.eq_ignore_ascii_case("salamander") {
                    let pwd = str_field(m_settings, "password");
                    if !pwd.is_empty() {
                        hysteria_salamander = Some(pwd.to_owned());
                        if let Some((min, max)) = parse_packet_size(m_settings.get("packetSize"))? {
                            if max > 0 {
                                hysteria_gecko = Some(gecko_packet_size(min, max)?);
                            }
                        }
                    }
                }
            }
        }
        let obfs = stream.get("obfs").or_else(|| settings.get("obfs"));
        if let Some(obfs) = obfs {
            let obfs_type = str_field(obfs, "type");
            if obfs_type.eq_ignore_ascii_case("salamander") {
                let s_obj = obfs.get("salamander").unwrap_or(obfs);
                let pwd = str_field(s_obj, "password");
                if !pwd.is_empty() {
                    hysteria_salamander = Some(pwd.to_owned());
                }
            } else if obfs_type.eq_ignore_ascii_case("gecko") {
                let g_obj = obfs.get("gecko").unwrap_or(obfs);
                let pwd = str_field(g_obj, "password");
                if !pwd.is_empty() {
                    hysteria_salamander = Some(pwd.to_owned());
                    let min = g_obj
                        .get("minPacketSize")
                        .and_then(Value::as_u64)
                        .unwrap_or(512);
                    let max = g_obj
                        .get("maxPacketSize")
                        .and_then(Value::as_u64)
                        .unwrap_or(1200);
                    hysteria_gecko = Some(gecko_packet_size(min, max)?);
                }
            }
        }
    }

    let quic_params = parse_quic_params_from_stream(stream, &tag)?;

    Ok(Some(Inbound {
        tag,
        listen,
        port,
        protocol,
        users,
        shadowsocks_users,
        shadowsocks_top_method,
        shadowsocks_top_password,
        fallbacks,
        socks_auth,
        user_level,
        udp,
        sniffing,
        dokodemo,
        http_obfs,
        tls,
        reality,
        transport,
        accept_proxy_protocol,
        tcp_masks,
        hysteria_users,
        tuic_users,
        anytls_users,
        hysteria_salamander,
        hysteria_gecko,
        hysteria_udp_idle_timeout,
        hysteria_masq,
        has_udphop,
        vless_encryption,
        sockopt: sockopt_settings,
        quic_params,
        wireguard: None,
        masque: None,
        tun: None,
    }))
}

/// Xray's `portMap`: keys are inbound port numbers, values are `host:port`
/// where either half may be empty. `net.SplitHostPort` semantics are kept, so
/// an IPv6 host needs brackets; malformed entries reject the config.
fn parse_dokodemo_port_map(raw: Option<&Value>) -> Result<DokodemoPortMap, String> {
    let Some(raw) = raw.filter(|value| !value.is_null()) else {
        return Ok(HashMap::new());
    };
    let Some(entries) = raw.as_object() else {
        return Err("dokodemo settings: \"portMap\" must be an object".into());
    };
    let mut map = HashMap::new();
    for (key, value) in entries {
        let Some(value) = value.as_str() else {
            return Err(format!("invalid portMap: {value}"));
        };
        let (host, port) =
            split_host_port(value).ok_or_else(|| format!("invalid portMap: {value}"))?;
        // Xray accepts any key and only a decimal local port can ever match.
        if let Ok(local_port) = key.parse::<u16>() {
            if local_port != 0 {
                map.insert(local_port, (host, port));
            }
        }
    }
    Ok(map)
}

/// `net.SplitHostPort` as Xray's portMap validator uses it: the host may be
/// empty, the port must be numeric, and IPv6 hosts need brackets.
fn split_host_port(value: &str) -> Option<(Option<crate::vless::Host>, Option<u16>)> {
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let (host, rest) = rest.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        let port = rest.strip_prefix(':')?;
        (Some(host), port)
    } else {
        let (host, port) = value.rsplit_once(':')?;
        if host.contains(':') || host.contains(['[', ']']) {
            return None;
        }
        (if host.is_empty() { None } else { Some(host) }, port)
    };
    let host = host.map(|host| match host.parse::<std::net::IpAddr>() {
        Ok(ip) => crate::vless::Host::Ip(ip),
        Err(_) => crate::vless::Host::Domain(host.to_owned()),
    });
    let port = if port.is_empty() {
        None
    } else {
        Some(port.parse::<u16>().ok()?)
    };
    Some((host, port))
}

fn parse_quic_params_from_stream(
    stream: &Value,
    tag: &str,
) -> Result<Option<xray_config::QuicParamsSettings>, String> {
    if stream.pointer("/finalmask/quicParams").is_some() || stream.get("quicParams").is_some() {
        crate::finalmask::validate_inbound_quic_params(stream, tag)?;
        let mut qp_val = stream
            .pointer("/finalmask/quicParams")
            .or_else(|| stream.get("quicParams"))
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));
        if let Some(obj) = qp_val.as_object_mut() {
            obj.insert("disableChromeParrot".to_string(), serde_json::json!(true));
        }
        let synth_stream = serde_json::json!({
            "network": "xhttp",
            "xhttpSettings": { "path": "/" },
            "security": "tls",
            "tlsSettings": { "serverName": "a", "alpn": ["h3"] },
            "finalmask": {
                "quicParams": qp_val
            }
        });
        let synth = serde_json::json!({
            "inbounds": [],
            "outbounds": [{
                "protocol": "freedom",
                "streamSettings": synth_stream
            }]
        });
        let parsed = xray_config::parse_xray_json(&synth.to_string()).map_err(|e| {
            let messages: Vec<String> = e.diagnostics.iter().map(|d| d.message.clone()).collect();
            format!("inbound {tag:?}: {}", messages.join("; "))
        })?;
        Ok(parsed
            .config
            .outbounds
            .into_iter()
            .next()
            .and_then(|o| o.stream.quic_params))
    } else {
        Ok(None)
    }
}

fn parse_hysteria_masq(
    h_settings: &Value,
    settings: &Value,
) -> Result<Option<HysteriaMasqConfig>, String> {
    let masq = h_settings
        .get("masquerade")
        .or_else(|| settings.get("masquerade"));
    let Some(masq) = masq.filter(|m| !m.is_null()) else {
        return Ok(None);
    };
    let masq_type_str = str_field(masq, "type");
    let masq_type = match masq_type_str.to_ascii_lowercase().as_str() {
        "" | "404" => HysteriaMasqType::NotFound,
        "file" => HysteriaMasqType::File,
        "proxy" => {
            let url_str = str_field(masq, "url");
            if !url_str.is_empty() {
                let lower = url_str.to_ascii_lowercase();
                let valid = lower.starts_with("http://")
                    || lower.starts_with("https://")
                    || lower.starts_with("unix:")
                    || lower.starts_with('/');
                if !valid {
                    return Err("unknown scheme".into());
                }
            }
            HysteriaMasqType::Proxy
        }
        "string" => HysteriaMasqType::String,
        _ => return Err("unknown masq type".into()),
    };

    let masq_file = masq.get("dir").and_then(Value::as_str).map(String::from);
    let masq_url = masq.get("url").and_then(Value::as_str).map(String::from);
    let masq_string = masq
        .get("content")
        .and_then(Value::as_str)
        .map(String::from);
    let masq_string_status_code =
        masq.get("statusCode").and_then(Value::as_u64).unwrap_or(0) as u16;
    let mut masq_string_headers = HashMap::new();
    if let Some(headers) = masq.get("headers").and_then(Value::as_object) {
        for (k, v) in headers {
            if let Some(val_str) = v.as_str() {
                masq_string_headers.insert(k.clone(), val_str.to_string());
            }
        }
    }

    Ok(Some(HysteriaMasqConfig {
        masq_type,
        masq_file,
        masq_url,
        masq_string,
        masq_string_headers,
        masq_string_status_code,
    }))
}

fn parse_http_obfs(header: &Value) -> crate::http_obfs::HttpObfsSettings {
    let response = header.get("response").unwrap_or(&Value::Null);
    if response.is_null() {
        return crate::http_obfs::HttpObfsSettings::default();
    }
    let version = match str_field(response, "version") {
        "" => "1.1",
        v => v,
    };
    let status = match str_field(response, "status") {
        "" => "200",
        s => s,
    };
    let reason = match str_field(response, "reason") {
        "" => "OK",
        r => r,
    };
    let mut resp = format!("HTTP/{version} {status} {reason}\r\n");
    if let Some(headers) = response.get("headers").and_then(Value::as_object) {
        for (k, v) in headers {
            if let Some(arr) = v.as_array() {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        resp.push_str(&format!("{k}: {s}\r\n"));
                    }
                }
            } else if let Some(s) = v.as_str() {
                resp.push_str(&format!("{k}: {s}\r\n"));
            }
        }
    } else {
        resp.push_str("Content-Type: application/octet-stream\r\nConnection: keep-alive\r\nPragma: no-cache\r\n");
    }
    resp.push_str("\r\n");
    crate::http_obfs::HttpObfsSettings {
        response: resp.into_bytes(),
    }
}

fn parse_accept_proxy_protocol(
    value: Option<&Value>,
) -> Result<crate::proxy_proto::ProxyProtocolAccept, String> {
    use crate::proxy_proto::ProxyProtocolAccept;
    match value {
        None | Some(Value::Null) | Some(Value::Bool(false)) => Ok(ProxyProtocolAccept::None),
        Some(Value::Bool(true)) => Ok(ProxyProtocolAccept::Any),
        Some(_) => Err("acceptProxyProtocol must be a boolean".into()),
    }
}

/// Xray ORs the transport's flag with `sockopt.acceptProxyProtocol`. Go's
/// decoder rejects a non-boolean wherever the field appears, even in a
/// transport section the inbound does not use.
fn inbound_accept_proxy_protocol(
    stream: &Value,
    sockopt: &Value,
    is_tcp: bool,
    is_ws: bool,
    is_httpupgrade: bool,
) -> Result<crate::proxy_proto::ProxyProtocolAccept, String> {
    use crate::proxy_proto::ProxyProtocolAccept;
    for section in [
        "rawSettings",
        "tcpSettings",
        "wsSettings",
        "httpupgradeSettings",
    ] {
        if let Some(value) = stream
            .get(section)
            .and_then(|section| section.get("acceptProxyProtocol"))
        {
            parse_accept_proxy_protocol(Some(value))?;
        }
    }
    let mut enabled = parse_accept_proxy_protocol(sockopt.get("acceptProxyProtocol"))?
        == ProxyProtocolAccept::Any;
    let section = if is_tcp {
        stream
            .get("rawSettings")
            .or_else(|| stream.get("tcpSettings"))
    } else if is_ws {
        stream.get("wsSettings")
    } else if is_httpupgrade {
        stream.get("httpupgradeSettings")
    } else {
        None
    };
    if section
        .and_then(|section| section.get("acceptProxyProtocol"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        enabled = true;
    }
    Ok(if enabled {
        ProxyProtocolAccept::Any
    } else {
        ProxyProtocolAccept::None
    })
}

pub fn parse_sockopt(sockopt: &Value, _owner: &str) -> Result<Option<SockoptSettings>, String> {
    let Some(map) = sockopt.as_object() else {
        return Ok(None);
    };
    for key in [
        "mark",
        "tcpKeepAliveInterval",
        "tcpKeepAliveIdle",
        "tcpUserTimeout",
        "tcpMaxSeg",
        "tcpWindowClamp",
    ] {
        if let Some(value) = map.get(key).filter(|value| !value.is_null()) {
            if !value.is_number() {
                return Err(format!("sockopt.{key} must be a number"));
            }
        }
    }
    for key in ["v6only", "tcpMptcp", "penetrate"] {
        if let Some(value) = map.get(key).filter(|value| !value.is_null()) {
            if !value.is_boolean() {
                return Err(format!("sockopt.{key} must be a boolean"));
            }
        }
    }
    for key in [
        "tproxy",
        "tcpCongestion",
        "interface",
        "dialerProxy",
        "addressPortStrategy",
    ] {
        if let Some(value) = map.get(key).filter(|value| !value.is_null()) {
            if !value.is_string() {
                return Err(format!("sockopt.{key} must be a string"));
            }
        }
    }
    if let Some(value) = map
        .get("trustedXForwardedFor")
        .filter(|value| !value.is_null())
    {
        let Some(items) = value.as_array() else {
            return Err("sockopt.trustedXForwardedFor must be an array".into());
        };
        if items.iter().any(|item| !item.is_string()) {
            return Err("sockopt.trustedXForwardedFor must hold strings".into());
        }
    }
    if let Some(value) = map.get("happyEyeballs").filter(|value| !value.is_null()) {
        if !value.is_object() {
            return Err("sockopt.happyEyeballs must be an object".into());
        }
    }
    if let Some(value) = map.get("customSockopt").filter(|value| !value.is_null()) {
        if !value.is_array() {
            return Err("sockopt.customSockopt must be an array".into());
        }
    }
    let parse_i32_val = |v: Option<&Value>| {
        v.and_then(|val| match val {
            Value::Number(n) => n.as_i64().map(|x| x as i32),
            Value::String(s) => {
                if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                    i32::from_str_radix(hex, 16).ok()
                } else {
                    s.parse::<i32>().ok()
                }
            }
            _ => None,
        })
    };
    let mut custom_sockopt = Vec::new();
    if let Some(Value::Array(items)) = map.get("customSockopt") {
        for item in items {
            if let Some(obj) = item.as_object() {
                let system = obj
                    .get("system")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let network = obj
                    .get("network")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                // IPPROTO_TCP, which Windows' libc does not export.
                let level = parse_i32_val(obj.get("level")).unwrap_or(6);
                // Xray fails the socket setup for entries that apply to this system.
                let applies = system
                    .as_deref()
                    .is_none_or(|s| s.is_empty() || s == "linux");
                let typ = obj.get("type").and_then(Value::as_str).unwrap_or("");
                if !matches!(typ, "int" | "str") {
                    if applies {
                        crate::log::warn!("customSockopt: unsupported type {typ:?}, ignored");
                    }
                    continue;
                }
                let Some(opt) = parse_i32_val(obj.get("opt")) else {
                    if applies {
                        crate::log::warn!("customSockopt: missing \"opt\", ignored");
                    }
                    continue;
                };
                let value = match typ {
                    "str" => {
                        let s = obj
                            .get("value")
                            .and_then(|v| match v {
                                Value::String(s) => Some(s.clone()),
                                Value::Number(n) => Some(n.to_string()),
                                _ => None,
                            })
                            .unwrap_or_default();
                        CustomSockoptValue::Str(s)
                    }
                    _ => {
                        let v = parse_i32_val(obj.get("value")).unwrap_or(0);
                        CustomSockoptValue::Int(v)
                    }
                };
                custom_sockopt.push(CustomSockopt {
                    system,
                    network,
                    level,
                    opt,
                    value,
                });
            }
        }
    }
    let penetrate = map
        .get("penetrate")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let address_port_strategy = match map.get("addressPortStrategy").and_then(Value::as_str) {
        None | Some("") | Some("none") => AddressPortStrategy::None,
        Some(s) => match s.to_ascii_lowercase().as_str() {
            "srvportonly" => AddressPortStrategy::SrvPortOnly,
            "srvaddressonly" => AddressPortStrategy::SrvAddressOnly,
            "srvportandaddress" => AddressPortStrategy::SrvPortAndAddress,
            "txtportonly" => AddressPortStrategy::TxtPortOnly,
            "txtaddressonly" => AddressPortStrategy::TxtAddressOnly,
            "txtportandaddress" => AddressPortStrategy::TxtPortAndAddress,
            _ => return Err(format!("unknown addressPortStrategy: {s}")),
        },
    };
    let happy_eyeballs = if let Some(he) = map.get("happyEyeballs").and_then(Value::as_object) {
        let prioritize_ipv6 = he
            .get("prioritizeIPv6")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let interleave = he.get("interleave").and_then(Value::as_u64).unwrap_or(1) as u32;
        let try_delay_ms = he.get("tryDelayMs").and_then(Value::as_u64).unwrap_or(0) as u32;
        let max_concurrent_try = he
            .get("maxConcurrentTry")
            .and_then(Value::as_u64)
            .unwrap_or(4) as u32;
        Some(HappyEyeballsSettings {
            prioritize_ipv6,
            interleave,
            try_delay_ms,
            max_concurrent_try,
        })
    } else {
        None
    };
    let trusted_x_forwarded_for = match map.get("trustedXForwardedFor") {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        Some(Value::String(s)) if !s.is_empty() => vec![s.clone()],
        _ => Vec::new(),
    };
    let int = |key: &str| map.get(key).and_then(Value::as_i64);
    let tcp_fast_open = match map.get("tcpFastOpen") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(true)) => Some(256),
        Some(Value::Bool(false)) => Some(-1),
        Some(Value::Number(n)) => Some(n.as_f64().unwrap_or(0.0).min(i32::MAX as f64) as i32),
        Some(_) => return Err("tcpFastOpen: only boolean and integer value is acceptable".into()),
    };
    let tproxy = match str_field(sockopt, "tproxy").to_ascii_lowercase().as_str() {
        "tproxy" => TproxyMode::Tproxy,
        "redirect" => TproxyMode::Redirect,
        _ => TproxyMode::Off,
    };
    let domain_strategy = match sockopt
        .get("domainStrategy")
        .filter(|value| !value.is_null())
    {
        None => None,
        Some(Value::String(name)) => Some(
            crate::routing::FreedomStrategy::parse(name)
                .ok_or_else(|| format!("unsupported domain strategy: {name}"))?,
        ),
        Some(_) => return Err("sockopt.domainStrategy must be a string".into()),
    };
    let tcp_keep_alive_interval = int("tcpKeepAliveInterval").map(|v| v as i32);
    let tcp_keep_alive_idle = int("tcpKeepAliveIdle").map(|v| v as i32);
    if let (Some(idle), Some(interval)) = (tcp_keep_alive_idle, tcp_keep_alive_interval) {
        if i64::from(idle) * i64::from(interval) < 0 {
            return Err(format!(
                "invalid TcpKeepAliveIdle or TcpKeepAliveInterval value: {idle} {interval}"
            ));
        }
    }
    let positive = |key: &str| int(key).filter(|v| *v > 0).map(|v| v as u32);
    let settings = SockoptSettings {
        mark: int("mark").unwrap_or(0) as u32,
        tcp_fast_open,
        tproxy,
        tcp_keep_alive_interval,
        tcp_keep_alive_idle,
        tcp_congestion: Some(str_field(sockopt, "tcpCongestion"))
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        tcp_user_timeout_ms: positive("tcpUserTimeout"),
        tcp_max_seg: positive("tcpMaxSeg"),
        v6only: map.get("v6only").and_then(Value::as_bool).unwrap_or(false),
        mptcp: map
            .get("tcpMptcp")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        interface: Some(str_field(sockopt, "interface"))
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        trusted_x_forwarded_for,
        penetrate,
        address_port_strategy,
        happy_eyeballs,
        tcp_window_clamp: positive("tcpWindowClamp"),
        custom_sockopt,
        domain_strategy,
    };
    let unset = SockoptSettings {
        mark: 0,
        tcp_fast_open: None,
        tproxy: TproxyMode::Off,
        tcp_keep_alive_interval: None,
        tcp_keep_alive_idle: None,
        tcp_congestion: None,
        tcp_user_timeout_ms: None,
        tcp_max_seg: None,
        v6only: false,
        mptcp: false,
        interface: None,
        trusted_x_forwarded_for: Vec::new(),
        penetrate: false,
        address_port_strategy: AddressPortStrategy::None,
        happy_eyeballs: None,
        tcp_window_clamp: None,
        custom_sockopt: Vec::new(),
        domain_strategy: None,
    };
    Ok((settings != unset).then_some(settings))
}

fn parse_tls(tls: &Value) -> Result<TlsSettings, String> {
    if tls
        .get("allowInsecure")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Err("The feature \"allowInsecure\" has been removed and migrated to \"pinnedPeerCertSha256\"(pcs) and \"verifyPeerCertByName\"(vcn). Please update your config(s) according to release note and documentation.".into());
    }
    let cert_array = array(tls, "certificates");
    if cert_array.is_empty() {
        return Err("tlsSettings.certificates is empty".into());
    }
    let mut certificates = Vec::new();
    for cert in cert_array {
        let cert_pem = inline_or_file(cert, "certificate", "certificateFile")?;
        let key_pem = inline_or_file(cert, "key", "keyFile")?;
        let cert_file = str_field(cert, "certificateFile");
        let cert_file = (!cert_file.is_empty()).then(|| cert_file.to_string());
        let key_file = str_field(cert, "keyFile");
        let key_file = (!key_file.is_empty()).then(|| key_file.to_string());
        let usage = match str_field(cert, "usage").to_ascii_lowercase().as_str() {
            "verify" => CertUsage::Verify,
            "issue" => CertUsage::Issue,
            _ => CertUsage::Encipherment,
        };
        let ocsp_stapling = cert
            .get("ocspStapling")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let one_time_loading = cert
            .get("oneTimeLoading")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let build_chain = cert
            .get("buildChain")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        certificates.push(CertConfig {
            cert_pem,
            key_pem,
            cert_file,
            key_file,
            usage,
            ocsp_stapling,
            one_time_loading,
            build_chain,
        });
    }
    let first_cert = &certificates[0];
    let cert_pem = first_cert.cert_pem.clone();
    let key_pem = first_cert.key_pem.clone();
    let alpn = array(tls, "alpn")
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    let reject_unknown_sni = tls
        .get("rejectUnknownSni")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut server_names = Vec::new();
    if let Some(sn) = tls.get("serverName").and_then(Value::as_str) {
        if !sn.is_empty() {
            server_names.push(sn.to_ascii_lowercase());
        }
    }
    for name in array(tls, "serverNames").iter().filter_map(Value::as_str) {
        if !name.is_empty() {
            server_names.push(name.to_ascii_lowercase());
        }
    }
    let min_version = tls
        .get("minVersion")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let max_version = tls
        .get("maxVersion")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let mut cipher_suites = Vec::new();
    if let Some(cs) = tls.get("cipherSuites").and_then(Value::as_str) {
        for s in cs.split(':').map(str::trim).filter(|s| !s.is_empty()) {
            cipher_suites.push(s.to_owned());
        }
    } else if let Some(arr) = tls.get("cipherSuites").and_then(Value::as_array) {
        for item in arr.iter().filter_map(Value::as_str) {
            cipher_suites.push(item.to_owned());
        }
    }
    let mut curve_preferences = Vec::new();
    match tls.get("curvePreferences") {
        Some(Value::String(list)) => {
            curve_preferences.extend(
                list.split(',')
                    .map(str::trim)
                    .filter(|name| !name.is_empty())
                    .map(str::to_owned),
            );
        }
        Some(Value::Array(items)) => {
            curve_preferences.extend(
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|name| !name.is_empty())
                    .map(str::to_owned),
            );
        }
        None | Some(Value::Null) => {}
        Some(_) => return Err("tlsSettings.curvePreferences must be a string or an array".into()),
    }
    let ech_server_keys = if let Some(ech_keys) = tls.get("echServerKeys").and_then(Value::as_str) {
        if !ech_keys.is_empty() {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(ech_keys)
                .map_err(|_| format!("invalid ECH Config{ech_keys}"))?;
            Some(ech_keys.to_owned())
        } else {
            None
        }
    } else {
        None
    };
    let ech_config_list = tls
        .get("echConfigList")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(TlsSettings {
        cert_pem,
        key_pem,
        certificates,
        alpn,
        reject_unknown_sni,
        server_names,
        min_version,
        max_version,
        cipher_suites,
        curve_preferences,
        ech_server_keys,
        ech_config_list,
    })
}

fn inline_or_file(cert: &Value, inline_key: &str, file_key: &str) -> Result<Vec<u8>, String> {
    let lines: Vec<&str> = array(cert, inline_key)
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if !lines.is_empty() {
        return Ok(lines.join("\n").into_bytes());
    }
    let path = str_field(cert, file_key);
    if path.is_empty() {
        return Err(format!("certificate needs {inline_key} or {file_key}"));
    }
    fs::read(path).map_err(|e| format!("failed to read {path}: {e}"))
}

fn parse_fakedns_pool(item: &Value) -> Result<Option<crate::fakedns::FakeDnsPoolConfig>, String> {
    let ip_pool = match item.get("ipPool") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(value)) => value.clone(),
        Some(_) => return Err("invalid fakeDNS setting".into()),
    };
    let pool_size = match item.get("poolSize") {
        None | Some(Value::Null) => 65535,
        Some(value) => value
            .as_i64()
            .ok_or_else(|| "invalid fakeDNS setting".to_owned())?,
    };
    // Xray refuses to start with an empty pool or a zero LRU size.
    if ip_pool.is_empty() || pool_size == 0 {
        return Err("invalid fakeDNS setting".into());
    }
    let pool_size = usize::try_from(pool_size).map_err(|_| "invalid fakeDNS setting".to_owned())?;
    Ok(Some(crate::fakedns::FakeDnsPoolConfig {
        ip_pool,
        pool_size,
    }))
}

/// Int32Range as in Xray: a number, or "from-to" in a string.
fn parse_packet_size(v: Option<&Value>) -> Result<Option<(u64, u64)>, String> {
    let invalid = || "gecko: invalid min/max packet size".to_owned();
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n.as_u64().map(|n| Some((n, n))).ok_or_else(invalid),
        Some(Value::String(s)) => {
            let (l, r) = s.split_once('-').unwrap_or((s, s));
            let l: u64 = l.trim().parse().map_err(|_| invalid())?;
            let r: u64 = r.trim().parse().map_err(|_| invalid())?;
            Ok(Some((l.min(r), l.max(r))))
        }
        Some(_) => Err(invalid()),
    }
}

fn gecko_packet_size(
    min: u64,
    max: u64,
) -> Result<xray_transport::hysteria::gecko::GeckoPacketSize, String> {
    let min = u16::try_from(min).ok();
    let max = u16::try_from(max).ok();
    min.zip(max)
        .and_then(|(min, max)| xray_transport::hysteria::gecko::GeckoPacketSize::new(min, max))
        .ok_or_else(|| "gecko: invalid min/max packet size".to_owned())
}

/// Xray's `dns.useSystemHosts`: `/etc/hosts` entries appended to `dns.hosts`,
/// configured entries first. Comments, non-IP rules and empty names are
/// skipped, as in Xray's reader.
fn merge_system_hosts(dns: &mut xray_config::DnsConfig) -> std::io::Result<()> {
    let text = fs::read_to_string("/etc/hosts")?;
    merge_system_hosts_text(dns, &text);
    Ok(())
}

fn merge_system_hosts_text(dns: &mut xray_config::DnsConfig, text: &str) {
    let mut by_name: HashMap<String, Vec<std::net::IpAddr>> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let mut fields = line.split_whitespace();
        let Some(address) = fields.next() else {
            continue;
        };
        let Ok(ip) = address.parse::<std::net::IpAddr>() else {
            continue;
        };
        for name in fields {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            if name.is_empty() {
                continue;
            }
            if !by_name.contains_key(&name) {
                order.push(name.clone());
            }
            by_name.entry(name).or_default().push(ip);
        }
    }
    for name in order {
        let ips = by_name.remove(&name).unwrap_or_default();
        if ips.is_empty() {
            continue;
        }
        // `insert` keeps the first full match, so `dns.hosts` wins.
        dns.hosts.insert(
            xray_config::DomainMatcher::Full(name),
            xray_config::DnsHostTarget::Ips(ips),
        );
    }
}

// `dns` fields as Xray's DNSConfig and NameServerConfig name them, and whether
// this core implements them. Go's JSON decoding matches keys case-insensitively
// and drops unknown ones, so Xray starts with fields it does not know.
const DNS_FIELDS: &[&str] = &[
    "servers",
    "hosts",
    "clientIp",
    "tag",
    "queryStrategy",
    "disableCache",
    "serveStale",
    "serveExpiredTTL",
    "disableFallback",
    "disableFallbackIfMatch",
    "enableParallelQuery",
    "script",
    "useSystemHosts",
];
const DNS_SERVER_FIELDS: &[&str] = &[
    "address",
    "port",
    "domains",
    "expectedIPs",
    "expectIPs",
    "unexpectedIPs",
    "tag",
    "timeoutMs",
    "skipFallback",
    "queryStrategy",
    "finalQuery",
    "clientIp",
    "id",
    "disableCache",
    "serveStale",
    "serveExpiredTTL",
];
const DNS_QUERY_STRATEGIES: &[&str] = &[
    "useip",
    "use_ip",
    "use-ip",
    "useip4",
    "useipv4",
    "use_ip4",
    "use_ipv4",
    "use_ip_v4",
    "use-ip4",
    "use-ipv4",
    "use-ip-v4",
    "useip6",
    "useipv6",
    "use_ip6",
    "use_ipv6",
    "use_ip_v6",
    "use-ip6",
    "use-ipv6",
    "use-ip-v6",
    "usesys",
    "usesystem",
    "use_sys",
    "use_system",
    "use-sys",
    "use-system",
];

/// Reads `dns` as Xray does before the stricter upstream parser sees it:
/// keys are matched case-insensitively, unknown and unimplemented fields are
/// dropped with a warning, and an unknown `queryStrategy` becomes UseIP.
fn xray_dns_section(section: &Value) -> Value {
    fn keep(object: &Value, fields: &[&str], path: &str) -> Value {
        let Value::Object(map) = object else {
            return object.clone();
        };
        let mut out = serde_json::Map::new();
        for (key, value) in map {
            match fields.iter().find(|name| name.eq_ignore_ascii_case(key)) {
                Some(name) => {
                    out.insert((*name).to_owned(), value.clone());
                }
                None => crate::log::warn!("unknown field {path}.{key} ignored"),
            }
        }
        if let Some(Value::String(strategy)) = out.get("queryStrategy") {
            if !DNS_QUERY_STRATEGIES.contains(&strategy.to_ascii_lowercase().as_str()) {
                crate::log::warn!(
                    "{path}.queryStrategy {strategy:?} is unknown, using UseIP as Xray does"
                );
                out.insert("queryStrategy".to_owned(), Value::from("UseIP"));
            }
        }
        Value::Object(out)
    }
    let mut dns = keep(section, DNS_FIELDS, "dns");
    if let Some(Value::Array(servers)) = dns.get_mut("servers") {
        for server in servers.iter_mut() {
            *server = keep(server, DNS_SERVER_FIELDS, "dns.servers[]");
        }
        drop_trailing_localhost(servers);
        map_remaining_localhost(servers);
    }
    dns
}

/// Xray's `localhost` server is the system resolver. Without domains or IP
/// filters and with no plain server after it, it only answers what the others
/// do not, which the system fallback here already does, so it is dropped.
/// Any other `localhost` entry is mapped to 127.0.0.1 for local resolution.
fn drop_trailing_localhost(servers: &mut Vec<Value>) {
    let address = |server: &Value| match server {
        Value::String(s) => Some(s.clone()),
        Value::Object(o) => o.get("address").and_then(Value::as_str).map(str::to_owned),
        _ => None,
    };
    let filtered = |server: &Value| {
        ["domains", "expectIPs", "expectedIPs", "unexpectedIPs"]
            .iter()
            .any(|key| {
                server
                    .get(key)
                    .is_some_and(|v| v.as_array().is_some_and(|a| !a.is_empty()))
            })
    };
    let is_plain_localhost = |server: &Value| {
        address(server).is_some_and(|a| a.eq_ignore_ascii_case("localhost")) && !filtered(server)
    };
    let mut keep = vec![true; servers.len()];
    let mut later_plain = false;
    for (i, server) in servers.iter().enumerate().rev() {
        if is_plain_localhost(server) {
            if !later_plain {
                keep[i] = false;
                crate::log::warn!(
                    "dns.servers[]: localhost is answered by the system resolver fallback"
                );
            }
        } else if !filtered(server) {
            later_plain = true;
        }
    }
    let mut keep = keep.into_iter();
    servers.retain(|_| keep.next().unwrap_or(true));
}

/// Maps any remaining `localhost` server address to `127.0.0.1`.
/// In Xray-core, `localhost` queries the system/local resolver.
/// On platforms where a local resolver (such as dnsmasq or unbound) runs
/// at 127.0.0.1:53, mapping to 127.0.0.1 allows xray-config to parse
/// it with its domain/IP filters rather than rejecting it as unsupported.
fn map_remaining_localhost(servers: &mut [Value]) {
    for server in servers {
        match server {
            Value::String(s) if s.eq_ignore_ascii_case("localhost") => {
                *s = "127.0.0.1".to_owned();
            }
            Value::Object(map) => {
                if let Some(Value::String(addr)) = map.get_mut("address") {
                    if addr.eq_ignore_ascii_case("localhost") {
                        *addr = "127.0.0.1".to_owned();
                    }
                }
            }
            _ => {}
        }
    }
}

/// Xray's effective transport: `method` overrides `network`, and names are
/// matched without case (`StreamConfig.Build` lowercases them).
fn stream_network(stream: &Value) -> String {
    stream
        .get("method")
        .or_else(|| stream.get("network"))
        .or_else(|| stream.get("transport"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_ascii_lowercase()
}

/// Xray's shadowsocks_2022 server takes only keys of the cipher's exact
/// length and fails to start otherwise; the upstream client hashes longer ones.
fn ss2022_method(
    method: &str,
    password: &str,
) -> Result<xray_proxy::shadowsocks2022::Method, String> {
    use base64::Engine;
    let key_len = if method == "2022-blake3-aes-128-gcm" {
        16
    } else {
        32
    };
    for part in password.split(':') {
        let key = base64::engine::general_purpose::STANDARD
            .decode(part)
            .map_err(|_| "proxy/shadowsocks_2022: bad key".to_owned())?;
        if key.len() != key_len {
            return Err("proxy/shadowsocks_2022: bad key".into());
        }
    }
    xray_proxy::shadowsocks2022::Method::new(method, password)
        .map_err(|e| format!("shadowsocks 2022 {method:?}: {e}"))
}

fn parse_fakedns(
    root: &Value,
    dns: Option<&xray_config::DnsConfig>,
    inbounds: &[Inbound],
) -> Result<Option<crate::fakedns::FakeDnsMulti>, String> {
    let mut pools = Vec::new();
    if let Some(fakedns_val) = root.get("fakedns").filter(|v| !v.is_null()) {
        match fakedns_val {
            Value::Object(_) => {
                if let Some(pool) = parse_fakedns_pool(fakedns_val)? {
                    pools.push(pool);
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    if let Some(pool) = parse_fakedns_pool(item)? {
                        pools.push(pool);
                    }
                }
            }
            _ => return Err("invalid fakedns config".to_owned()),
        }
    } else {
        let fake_dns_in_use = dns.is_some_and(|d| {
            d.servers.iter().any(|s| match s.endpoint() {
                xray_config::DnsServerEndpoint::Domain { domain, .. } => {
                    domain.eq_ignore_ascii_case("fakedns")
                }
                _ => false,
            })
        });
        if fake_dns_in_use {
            let strategy = dns
                .map(|d| d.query_strategy)
                .unwrap_or(xray_config::DnsQueryStrategy::UseIp);
            match strategy {
                xray_config::DnsQueryStrategy::UseIp => {
                    pools.push(crate::fakedns::FakeDnsPoolConfig {
                        ip_pool: "198.18.0.0/15".to_owned(),
                        pool_size: 32768,
                    });
                    pools.push(crate::fakedns::FakeDnsPoolConfig {
                        ip_pool: "fc00::/18".to_owned(),
                        pool_size: 32768,
                    });
                }
                xray_config::DnsQueryStrategy::UseIpv4 => {
                    pools.push(crate::fakedns::FakeDnsPoolConfig {
                        ip_pool: "198.18.0.0/15".to_owned(),
                        pool_size: 65535,
                    });
                }
                xray_config::DnsQueryStrategy::UseIpv6 => {
                    pools.push(crate::fakedns::FakeDnsPoolConfig {
                        ip_pool: "fc00::/18".to_owned(),
                        pool_size: 65535,
                    });
                }
            }
        }
    }

    if pools.is_empty() {
        return Ok(None);
    }

    let has_fakedns_sniffer = inbounds.iter().any(|inbound| {
        inbound.sniffing.enabled() && (inbound.sniffing.fakedns || inbound.sniffing.fakedns_other)
    });
    if !has_fakedns_sniffer {
        crate::log::warn!(
            "Defined FakeDNS but haven't enabled FakeDNS destOverride at any inbound."
        );
    }

    let multi = crate::fakedns::FakeDnsMulti::from_configs(&pools)?;
    Ok(Some(multi))
}

fn parse_sniffing(item: &Value, tag: &str) -> Result<crate::vless::Sniffing, String> {
    let mut sniffing = crate::vless::Sniffing::default();
    if item.is_null() {
        return Ok(sniffing);
    }
    let Some(object) = item.as_object() else {
        return Err(format!("inbound {tag:?}: sniffing must be an object"));
    };
    let flag = |key: &str| match object.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(enabled)) => Ok(*enabled),
        Some(_) => Err(format!("inbound {tag:?}: sniffing.{key} must be a boolean")),
    };
    if !flag("enabled")? {
        return Ok(sniffing);
    }
    sniffing.metadata_only = flag("metadataOnly")?;
    sniffing.route_only = flag("routeOnly")?;
    let names = match object.get("destOverride") {
        None | Some(Value::Null) => &[][..],
        Some(Value::Array(names)) => names.as_slice(),
        Some(_) => {
            return Err(format!(
                "inbound {tag:?}: sniffing.destOverride must be an array"
            ))
        }
    };
    for name in names {
        let Some(name) = name.as_str() else {
            return Err(format!(
                "inbound {tag:?}: sniffing.destOverride must hold strings"
            ));
        };
        match name.to_ascii_lowercase().as_str() {
            "http" => sniffing.http = true,
            "tls" | "https" | "ssl" => sniffing.tls = true,
            "quic" => sniffing.quic = true,
            "fakedns" => sniffing.fakedns = true,
            "fakedns+others" => {
                sniffing.fakedns = true;
                sniffing.fakedns_other = true;
            }
            other => return Err(format!("inbound {tag:?}: unknown protocol: {other}")),
        }
    }
    if let Some(entries) = object
        .get("domainsExcluded")
        .filter(|value| !value.is_null())
    {
        let Some(entries) = entries.as_array() else {
            return Err(format!(
                "inbound {tag:?}: sniffing.domainsExcluded must be an array"
            ));
        };
        let mut excluded = Vec::new();
        for entry in entries {
            let Some(rule) = entry.as_str() else {
                return Err(format!(
                    "inbound {tag:?}: sniffing.domainsExcluded must hold strings"
                ));
            };
            if rule.starts_with("geosite:")
                || rule.starts_with("ext:")
                || rule.starts_with("ext-domain:")
                || rule.starts_with("ext-site:")
            {
                let compiled = crate::vless::ExcludedDomainRule::parse_geodata(rule, &asset_dirs())
                    .map_err(|e| format!("inbound {tag:?}: {e}"))?;
                excluded.push(compiled);
                continue;
            }
            let compiled = crate::vless::ExcludedDomainRule::parse(rule)
                .map_err(|e| format!("inbound {tag:?}: {e}"))?;
            excluded.push(compiled);
        }
        sniffing.domains_excluded = std::sync::Arc::new(excluded);
    }
    if let Some(entries) = object.get("ipsExcluded").filter(|value| !value.is_null()) {
        let Some(entries) = entries.as_array() else {
            return Err(format!(
                "inbound {tag:?}: sniffing.ipsExcluded must be an array"
            ));
        };
        let mut excluded = Vec::new();
        for entry in entries {
            let Some(rule) = entry.as_str() else {
                return Err(format!(
                    "inbound {tag:?}: sniffing.ipsExcluded must hold strings"
                ));
            };
            let mut rule = rule;
            let mut inverted = false;
            while let Some(stripped) = rule.strip_prefix('!') {
                rule = stripped;
                inverted = !inverted;
            }
            if rule.starts_with("geoip:") || rule.starts_with("ext:") || rule.starts_with("ext-ip:")
            {
                let compiled =
                    crate::vless::ExcludedIpRule::parse_geodata(rule, inverted, &asset_dirs())
                        .map_err(|e| format!("inbound {tag:?}: {e}"))?;
                excluded.push(compiled);
                continue;
            }
            let (address, prefix) = rule.split_once('/').unwrap_or((rule, ""));
            let address = address
                .trim_matches(|c: char| !c.is_alphanumeric() && c != ':' && c != '.')
                .trim_start_matches('[')
                .trim_end_matches(']');
            let ip: std::net::IpAddr = address.parse().map_err(|_| {
                format!("inbound {tag:?}: illegal ip rule in sniffing.ipsExcluded: {rule}")
            })?;
            let ip = match ip {
                std::net::IpAddr::V6(v6) => v6
                    .to_ipv4_mapped()
                    .map_or(std::net::IpAddr::V6(v6), std::net::IpAddr::V4),
                ip => ip,
            };
            let max = match ip {
                std::net::IpAddr::V4(_) => 32u32,
                std::net::IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some() => 32,
                std::net::IpAddr::V6(_) => 128,
            };
            let prefix = if prefix.is_empty() {
                max
            } else {
                prefix
                    .parse::<u32>()
                    .ok()
                    .filter(|prefix| *prefix <= max)
                    .ok_or_else(|| {
                        format!("inbound {tag:?}: invalid CIDR prefix in sniffing.ipsExcluded")
                    })?
            };
            excluded.push(crate::vless::ExcludedIpRule::Cidr {
                network: ip,
                prefix: prefix as u8,
                inverted,
            });
        }
        sniffing.ips_excluded = std::sync::Arc::new(excluded);
    }
    Ok(sniffing)
}

fn parse_fallback(item: &Value) -> Result<Fallback, String> {
    let path = str_field(item, "path");
    if !path.is_empty() && !path.starts_with('/') {
        return Err(r#""path" must be empty or start with "/""#.into());
    }
    let dest = parse_dest(item.get("dest"))
        .map_err(|_| r#"please fill in a valid value for every "dest""#.to_string())?;
    let xver = match item.get("xver") {
        None | Some(Value::Null) => 0,
        Some(Value::Number(number)) => number
            .as_u64()
            .filter(|version| *version <= 2)
            .map(|version| version as u8)
            .ok_or_else(|| {
                r#"invalid PROXY protocol version, "xver" only accepts 0, 1, 2"#.to_string()
            })?,
        Some(_) => {
            return Err(r#"invalid PROXY protocol version, "xver" only accepts 0, 1, 2"#.into())
        }
    };
    Ok(Fallback {
        name: str_field(item, "name").to_owned(),
        alpn: str_field(item, "alpn").to_owned(),
        path: path.to_owned(),
        dest,
        xver,
    })
}

/// User levels are `uint32` for VLESS and `byte` for VMess/Trojan/Shadowsocks.
fn parse_user_level(value: Option<&Value>, max: u64) -> Result<u32, String> {
    match value {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(number)) => number
            .as_u64()
            .filter(|level| *level <= max)
            .map(|level| level as u32)
            .ok_or_else(|| "user level is out of range".to_string()),
        Some(_) => Err("user level must be a number".to_string()),
    }
}

pub(crate) fn parse_dest(dest: Option<&Value>) -> Result<FallbackDest, String> {
    let localhost = |port| FallbackDest::Tcp(crate::vless::Host::Domain("localhost".into()), port);
    match dest {
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .map(localhost)
            .ok_or_else(|| "invalid dest port".to_string()),
        Some(Value::String(s)) if s == "serve-ws-none" => Ok(FallbackDest::ServeWsNone),
        Some(Value::String(s)) if s.starts_with('/') || s.starts_with('@') => {
            if cfg!(unix) {
                Ok(FallbackDest::Unix(s.clone()))
            } else {
                Err("unix sockets are not supported on this platform".into())
            }
        }
        Some(Value::String(s)) => match s.parse::<u16>() {
            Ok(port) => Ok(localhost(port)),
            Err(_) => {
                let (host, port) = s.rsplit_once(':').ok_or("dest needs host:port")?;
                let port = port.parse::<u16>().map_err(|_| "invalid dest port")?;
                let host = host.trim_start_matches('[').trim_end_matches(']');
                let host = match host.parse::<std::net::IpAddr>() {
                    Ok(ip) => crate::vless::Host::Ip(ip),
                    Err(_) => crate::vless::Host::Domain(host.to_owned()),
                };
                Ok(FallbackDest::Tcp(host, port))
            }
        },
        _ => Err("missing dest".into()),
    }
}

pub fn decode_base64_32(s: &str) -> Result<[u8; 32], String> {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
    use base64::Engine;
    let s = s.trim();
    let bytes = URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| URL_SAFE.decode(s))
        .or_else(|_| STANDARD.decode(s))
        .map_err(|e| format!("invalid base64: {e}"))?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| "key must be 32 bytes".to_string())
}

fn parse_short_id(s: &str) -> Result<[u8; 8], String> {
    let s = s.trim();
    if s.is_empty() {
        return Ok([0u8; 8]);
    }
    if s.len() > 16 {
        return Err(format!(
            "shortId {s:?} cannot exceed 16 hex characters (8 bytes)"
        ));
    }
    if !s.len().is_multiple_of(2) {
        return Err(format!("shortId {s:?} has odd hex string length"));
    }
    let mut out = [0u8; 8];
    for (i, chunk) in s.as_bytes().chunks_exact(2).enumerate() {
        let hex_chunk = match std::str::from_utf8(chunk) {
            Ok(c) => c,
            Err(e) => return Err(e.to_string()),
        };
        out[i] = u8::from_str_radix(hex_chunk, 16)
            .map_err(|e| format!("invalid hex in shortId {s:?}: {e}"))?;
    }
    Ok(out)
}

fn parse_version_opt(v: &Value) -> Option<Result<[u8; 3], String>> {
    match v {
        Value::String(s) if !s.is_empty() => {
            let parts: Vec<&str> = s.split('.').collect();
            if parts.len() != 3 {
                return Some(Err(format!("invalid version {s:?}, expected x.y.z")));
            }
            let a = match parts[0].parse::<u8>() {
                Ok(n) => n,
                Err(e) => return Some(Err(e.to_string())),
            };
            let b = match parts[1].parse::<u8>() {
                Ok(n) => n,
                Err(e) => return Some(Err(e.to_string())),
            };
            let c = match parts[2].parse::<u8>() {
                Ok(n) => n,
                Err(e) => return Some(Err(e.to_string())),
            };
            Some(Ok([a, b, c]))
        }
        Value::Array(arr) if arr.len() == 3 => {
            let a = match arr[0].as_u64().and_then(|n| u8::try_from(n).ok()) {
                Some(n) => n,
                None => return Some(Err("invalid version array".into())),
            };
            let b = match arr[1].as_u64().and_then(|n| u8::try_from(n).ok()) {
                Some(n) => n,
                None => return Some(Err("invalid version array".into())),
            };
            let c = match arr[2].as_u64().and_then(|n| u8::try_from(n).ok()) {
                Some(n) => n,
                None => return Some(Err("invalid version array".into())),
            };
            Some(Ok([a, b, c]))
        }
        _ => None,
    }
}

fn parse_reality(reality: &Value, _tag: &str) -> Result<Option<RealityInboundSettings>, String> {
    // Go's REALITYConfig lets `target` override `dest`; 3x-ui v3 writes `target`.
    let dest_value = reality
        .get("target")
        .filter(|value| !value.is_null())
        .or_else(|| reality.get("dest"));
    let dest = parse_dest(dest_value)?;

    let mut server_names = Vec::new();
    for name in array(reality, "serverNames") {
        if let Some(s) = name.as_str() {
            if !s.is_empty() {
                server_names.push(s.to_ascii_lowercase());
            }
        }
    }
    if server_names.is_empty() {
        if let Some(s) = reality.get("serverName").and_then(Value::as_str) {
            if !s.is_empty() {
                server_names.push(s.to_ascii_lowercase());
            }
        }
    }
    if server_names.is_empty() {
        return Err("realitySettings: serverNames is empty".into());
    }

    let priv_str = str_field(reality, "privateKey");
    if priv_str.is_empty() {
        return Err("realitySettings: missing privateKey".into());
    }
    let private_key = decode_base64_32(priv_str)?;

    let mldsa65_seed_str = reality
        .get("mldsa65Seed")
        .or_else(|| reality.get("mldsa65_seed"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let mldsa65_seed = if !mldsa65_seed_str.is_empty() {
        if mldsa65_seed_str == priv_str {
            return Err(format!(
                "\"mldsa65Seed\" and \"privateKey\" can not be the same value: {mldsa65_seed_str}"
            ));
        }
        let decoded = base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            mldsa65_seed_str,
        )
        .map_err(|_| format!("invalid \"mldsa65Seed\": {mldsa65_seed_str}"))?;
        if decoded.len() != 32 {
            return Err(format!("invalid \"mldsa65Seed\": {mldsa65_seed_str}"));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&decoded);
        Some(arr)
    } else {
        None
    };

    let mut short_ids = Vec::new();
    let short_id_arr = array(reality, "shortIds");
    if !short_id_arr.is_empty() {
        for sid in short_id_arr {
            let s = sid
                .as_str()
                .ok_or_else(|| format!("realitySettings: invalid shortIds entry {sid}"))?;
            short_ids.push(parse_short_id(s)?);
        }
    } else if let Some(s) = reality.get("shortId").and_then(Value::as_str) {
        short_ids.push(parse_short_id(s)?);
    }
    if short_ids.is_empty() {
        return Err("realitySettings: empty \"shortIds\"".into());
    }

    let min_client_ver = reality
        .get("minClientVer")
        .and_then(parse_version_opt)
        .transpose()?;
    let max_client_ver = reality
        .get("maxClientVer")
        .and_then(parse_version_opt)
        .transpose()?;

    let max_time_diff = reality
        .get("maxTimeDiff")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let xver = match reality.get("xver").and_then(Value::as_u64).unwrap_or(0) {
        x @ 0..=2 => x as u8,
        x => return Err(format!("realitySettings: xver {x} is not 0, 1 or 2")),
    };
    let show = reality
        .get("show")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut alpn = Vec::new();
    for a in array(reality, "alpn") {
        if let Some(s) = a.as_str() {
            alpn.push(s.to_string());
        }
    }

    Ok(Some(RealityInboundSettings {
        dest,
        server_names,
        private_key,
        short_ids,
        min_client_ver,
        max_client_ver,
        max_time_diff,
        xver,
        show,
        alpn,
        mldsa65_seed,
    }))
}

pub fn parse_kcp(stream: &Value) -> Result<crate::kcp::KcpSettings, String> {
    let k = stream.get("kcpSettings").unwrap_or(&Value::Null);
    let mut settings = crate::kcp::KcpSettings::default();

    if let Some(mtu) = k.get("mtu").and_then(Value::as_u64) {
        settings.mtu = mtu as u32;
    }
    if let Some(tti) = k.get("tti").and_then(Value::as_u64) {
        settings.tti = tti as u32;
    }
    if let Some(up) = k.get("uplinkCapacity").and_then(Value::as_u64) {
        settings.uplink_capacity = up as u32;
    }
    if let Some(down) = k.get("downlinkCapacity").and_then(Value::as_u64) {
        settings.downlink_capacity = down as u32;
    }
    if let Some(c) = k.get("congestion").and_then(Value::as_bool) {
        settings.congestion = c;
        if c && k.get("cwndMultiplier").is_none() {
            settings.cwnd_multiplier = 20;
        }
    }
    if let Some(cwnd) = k.get("cwndMultiplier").and_then(Value::as_u64) {
        settings.cwnd_multiplier = cwnd as u32;
    }
    if let Some(r) = k.get("readBufferSize").and_then(Value::as_u64) {
        settings.read_buffer_size = r as u32;
    }
    if let Some(w) = k.get("writeBufferSize").and_then(Value::as_u64) {
        settings.write_buffer_size = w as u32;
    }
    if let Some(m) = k.get("maxSendingWindow").and_then(Value::as_u64) {
        settings.max_sending_window = m as u32;
    }

    // kcpSettings.header and kcpSettings.seed are ignored by Xray; obfuscation
    // comes only from finalmask.udp mkcp-legacy, first entry next to KCP.
    if let Some(udp_masks) = stream
        .get("finalmask")
        .and_then(|f| f.get("udp"))
        .and_then(Value::as_array)
    {
        for mask in udp_masks {
            if mask.get("type").and_then(Value::as_str) != Some("mkcp-legacy") {
                continue;
            }
            let s = mask.get("settings").unwrap_or(&Value::Null);
            let h = s.get("header").and_then(Value::as_str).unwrap_or("");
            let val = s.get("value").and_then(Value::as_str).unwrap_or("");
            settings.masks.push(if h.is_empty() {
                if val.is_empty() {
                    crate::kcp::KcpMask::Original
                } else {
                    crate::kcp::KcpMask::Aes(val.to_string())
                }
            } else {
                let kind = crate::kcp::KcpHeaderType::parse(h)
                    .ok_or_else(|| format!("invalid mkcp-legacy header {h:?}"))?;
                let domain = if kind == crate::kcp::KcpHeaderType::Dns && !val.is_empty() {
                    val.to_string()
                } else {
                    "www.baidu.com".to_string()
                };
                crate::kcp::KcpMask::Header { kind, domain }
            });
        }
    }

    settings.validate()?;
    Ok(settings)
}

fn parse_xhttp(x: &Value) -> Result<XhttpSettings, String> {
    // Like Xray, `extra` replaces everything except host, path and mode.
    let merged;
    let x = match x.get("extra").filter(|e| e.is_object()) {
        Some(extra) => {
            let mut extra = extra.clone();
            for key in ["host", "path", "mode"] {
                extra[key] = x.get(key).cloned().unwrap_or(Value::Null);
            }
            merged = extra;
            &merged
        }
        None => x,
    };
    let mut path = str_field(x, "path")
        .split('?')
        .next()
        .unwrap_or_default()
        .to_owned();
    if !path.starts_with('/') {
        path.insert(0, '/');
    }
    let mode = match str_field(x, "mode") {
        "" => "auto",
        m @ ("auto" | "packet-up" | "packet-down" | "stream-up" | "stream-one") => m,
        other => return Err(format!("unknown xhttp mode {other:?}")),
    };
    let padding = match parse_range(x.get("xPaddingBytes")) {
        Some((from, to)) if from == 0 && to == 0 => (100, 1000),
        Some((from, to)) if from == 0 || to == 0 => {
            return Err("xPaddingBytes cannot be disabled".into())
        }
        Some(range) => range,
        None => (100, 1000),
    };
    let text = |key: &str, default: &str| match str_field(x, key) {
        "" => default.to_owned(),
        value => value.to_owned(),
    };
    let placement = |key: &str, default: &str, allowed: &[&str]| {
        let value = text(key, default);
        allowed
            .contains(&value.as_str())
            .then(|| placement_of(&value))
            .ok_or_else(|| format!("xhttpSettings.{key}: unsupported placement {value:?}"))
    };
    let padding_obfs = if x
        .get("xPaddingObfsMode")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let tokenish = match text("xPaddingMethod", "repeat-x").as_str() {
            "repeat-x" => false,
            "tokenish" => true,
            other => {
                return Err(format!(
                    "xhttpSettings.xPaddingMethod: unsupported method {other:?}"
                ))
            }
        };
        Some(PaddingObfs {
            key: text("xPaddingKey", "x_padding"),
            header: header_name(text("xPaddingHeader", "X-Padding"))?,
            placement: placement(
                "xPaddingPlacement",
                "queryInHeader",
                &["cookie", "header", "query", "queryInHeader"],
            )?,
            tokenish,
        })
    } else {
        None
    };
    let meta = |placement_key: &str, key_key: &str, names: (&str, &str)| -> Result<Meta, String> {
        let placement = placement(
            placement_key,
            "path",
            &["path", "cookie", "header", "query"],
        )?;
        let key = match (placement, str_field(x, key_key)) {
            (Placement::Path, _) => String::new(),
            (Placement::Header, "") => names.0.to_owned(),
            (_, "") => names.1.to_owned(),
            (_, key) => key.to_owned(),
        };
        let key = if placement == Placement::Header {
            header_name(key)?
        } else {
            key
        };
        Ok(Meta { placement, key })
    };
    let session = meta(
        "sessionIDPlacement",
        "sessionIDKey",
        ("X-Session", "x_session"),
    )?;
    let seq = meta("seqPlacement", "seqKey", ("X-Seq", "x_seq"))?;
    // Xray adds the trailing slash only when a path segment carries metadata.
    if (session.placement == Placement::Path || seq.placement == Placement::Path)
        && !path.ends_with('/')
    {
        path.push('/');
    }
    let data_placement = placement(
        "uplinkDataPlacement",
        "auto",
        &["auto", "body", "cookie", "header"],
    )?;
    if matches!(data_placement, Placement::Cookie | Placement::Header)
        && !matches!(mode, "packet-up" | "packet-down")
    {
        return Err(
            "xhttpSettings.uplinkDataPlacement can be cookie or header only in packet-up or packet-down mode"
                .into(),
        );
    }
    let data_key = match (data_placement, str_field(x, "uplinkDataKey")) {
        (Placement::Cookie, "") => "x_data".to_owned(),
        (_, "") => "X-Data".to_owned(),
        (_, key) => key.to_owned(),
    };
    let data_key = if data_placement == Placement::Cookie {
        data_key
    } else {
        header_name(data_key)?
    };
    let stream_up_secs = parse_range(x.get("scStreamUpServerSecs"))
        .filter(|r| r.1 > 0)
        .map_or((20, 80), |(a, b)| (a as u64, b as u64));
    let h2_params = match x.get("h2Params").filter(|v| !v.is_null()) {
        Some(v) => Some(parse_h2_params(v)?),
        None => None,
    };
    let max_each_post = parse_range(x.get("scMaxEachPostBytes"))
        .filter(|r| r.1 > 0)
        .map_or(1_000_000, |r| r.1);
    let max_each_down_bytes = parse_range(x.get("scMaxEachDownBytes"))
        .filter(|r| r.1 > 0)
        .map_or(12_288, |r| r.1.clamp(1024, 1_048_576));
    let down_window = x
        .get("scDownWindow")
        .and_then(Value::as_u64)
        .filter(|n| *n > 0)
        .map_or(16, |n| n.clamp(1, 64) as usize);
    let max_buffered_posts = x
        .get("scMaxBufferedPosts")
        .and_then(Value::as_u64)
        .filter(|n| *n > 0)
        .unwrap_or(30) as usize;
    let mut response_headers = Vec::new();
    if let Some(headers) = x.get("responseHeaders").and_then(Value::as_object) {
        for (name, val) in headers {
            let Ok(header_name) = HeaderName::try_from(name.as_str()) else {
                return Err(format!("invalid header name in responseHeaders: {name:?}"));
            };
            let Some(val_str) = val.as_str() else {
                return Err(format!("header value for {name:?} must be a string"));
            };
            let Ok(header_value) = HeaderValue::try_from(val_str) else {
                return Err(format!(
                    "invalid header value in responseHeaders for {name:?}"
                ));
            };
            response_headers.push((header_name, header_value));
        }
    }
    Ok(XhttpSettings {
        path,
        host: str_field(x, "host").to_owned(),
        mode: mode.to_owned(),
        padding,
        padding_obfs,
        session,
        seq,
        uplink_data: Meta {
            placement: data_placement,
            key: data_key,
        },
        stream_up_secs,
        no_sse_header: x
            .get("noSSEHeader")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        max_each_post,
        max_buffered_posts,
        max_each_down_bytes,
        down_window,
        response_headers,
        max_header_bytes: x
            .get("serverMaxHeaderBytes")
            .and_then(Value::as_i64)
            .filter(|n| *n > 0)
            .unwrap_or(8192) as usize,
        h2_params,
    })
}

fn parse_go_duration_val(val: &Value, key: &str) -> Result<Option<std::time::Duration>, String> {
    match val {
        Value::Null => Ok(None),
        Value::Number(n) => {
            let ns = n
                .as_i64()
                .ok_or_else(|| format!("xhttpSettings.h2Params.{key}: invalid duration number"))?;
            if ns <= 0 {
                Ok(None)
            } else {
                Ok(Some(std::time::Duration::from_nanos(ns as u64)))
            }
        }
        Value::String(s) => {
            let s = s.trim();
            if s.is_empty() || s == "0" {
                return Ok(None);
            }
            let mut rest = s;
            let mut total_ns: u128 = 0;
            while !rest.is_empty() {
                let num_end = rest
                    .find(|c: char| !c.is_ascii_digit() && c != '.')
                    .ok_or_else(|| {
                        format!("xhttpSettings.h2Params.{key}: missing unit in {s:?}")
                    })?;
                let num: f64 = rest[..num_end]
                    .parse()
                    .map_err(|_| format!("xhttpSettings.h2Params.{key}: invalid duration {s:?}"))?;
                let after = &rest[num_end..];
                let unit_end = after
                    .find(|c: char| c.is_ascii_digit() || c == '.')
                    .unwrap_or(after.len());
                let unit = &after[..unit_end];
                let scale_ns: f64 = match unit {
                    "ns" => 1.0,
                    "us" | "µs" | "μs" => 1_000.0,
                    "ms" => 1_000_000.0,
                    "s" => 1_000_000_000.0,
                    "m" => 60.0 * 1_000_000_000.0,
                    "h" => 3600.0 * 1_000_000_000.0,
                    _ => {
                        return Err(format!(
                            "xhttpSettings.h2Params.{key}: unknown unit {unit:?}"
                        ))
                    }
                };
                if num < 0.0 || !num.is_finite() {
                    return Err(format!(
                        "xhttpSettings.h2Params.{key}: invalid duration {s:?}"
                    ));
                }
                total_ns = total_ns.saturating_add((num * scale_ns) as u128);
                rest = &after[unit_end..];
            }
            if total_ns == 0 {
                Ok(None)
            } else {
                Ok(Some(std::time::Duration::from_nanos(
                    u64::try_from(total_ns).unwrap_or(u64::MAX),
                )))
            }
        }
        other => Err(format!(
            "xhttpSettings.h2Params.{key}: invalid duration value {other:?}"
        )),
    }
}

fn parse_h2_params(val: &Value) -> Result<XhttpH2Params, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "xhttpSettings.h2Params must be a JSON object".to_string())?;
    let mut out = XhttpH2Params::default();
    let u32_pos = |v: &Value, k: &str| -> Result<Option<u32>, String> {
        let Some(n) = v.as_i64() else {
            return Err(format!("xhttpSettings.h2Params.{k}: must be an integer"));
        };
        if n <= 0 {
            return Ok(None);
        }
        u32::try_from(n)
            .map(Some)
            .map_err(|_| format!("xhttpSettings.h2Params.{k}: out of range"))
    };
    for (k, v) in obj {
        if v.is_null() {
            continue;
        }
        match k.to_ascii_lowercase().as_str() {
            "maxconcurrentstreams" => out.max_concurrent_streams = u32_pos(v, k)?,
            "maxreadframesize" => {
                if let Some(sz) = u32_pos(v, k)? {
                    if !(16_384..=16_777_215).contains(&sz) {
                        return Err(format!(
                            "xhttpSettings.h2Params.{k}: must be within 16384..=16777215"
                        ));
                    }
                    out.max_read_frame_size = Some(sz);
                }
            }
            "maxuploadbufferperconnection" => {
                out.initial_connection_window_size = u32_pos(v, k)?;
            }
            "maxuploadbufferperstream" => {
                out.initial_stream_window_size = u32_pos(v, k)?;
            }
            "sendpingtimeout" | "readidletimeout" => {
                out.keep_alive_interval = parse_go_duration_val(v, k)?;
            }
            "pingtimeout" => {
                let d = parse_go_duration_val(v, k)?;
                out.keep_alive_timeout = d;
                if out.keep_alive_interval.is_none() {
                    out.keep_alive_interval = d;
                }
            }
            "maxheaderlistsize" | "maxdecoderheadertablesize" | "maxencoderheadertablesize" => {
                if k.eq_ignore_ascii_case("maxheaderlistsize") {
                    out.max_header_list_size = u32_pos(v, k)?;
                } else {
                    let _ = u32_pos(v, k)?;
                }
            }
            "maxhandlers"
            | "idleconnectiontimeout"
            | "writedataload"
            | "permitprohibitedcipher" => {
                // Valid Go HTTP2Config keys accepted cleanly without warning.
            }
            _ => {
                crate::log::warn!("unknown field xhttpSettings.h2Params.{k} ignored");
            }
        }
    }
    Ok(out)
}

fn parse_ws(settings: &Value) -> Result<crate::ws::WsSettings, String> {
    let mut path = str_field(settings, "path").to_owned();
    if path.is_empty() {
        path = "/".to_owned();
    } else if !path.starts_with('/') {
        path = format!("/{path}");
    }
    let host = str_field(settings, "host");
    let host = if host.is_empty() {
        None
    } else {
        Some(host.to_owned())
    };
    let heartbeat_period = settings
        .get("heartbeatPeriod")
        .and_then(Value::as_u64)
        .filter(|seconds| *seconds > 0)
        .map(std::time::Duration::from_secs);
    Ok(crate::ws::WsSettings {
        path,
        host,
        heartbeat_period,
    })
}

fn parse_httpupgrade(settings: &Value) -> Result<crate::httpupgrade::HttpUpgradeSettings, String> {
    let mut path = str_field(settings, "path").to_owned();
    if path.is_empty() {
        path = "/".to_owned();
    } else if !path.starts_with('/') {
        path = format!("/{path}");
    }
    let host = str_field(settings, "host");
    let host = if host.is_empty() {
        None
    } else {
        Some(host.to_owned())
    };
    Ok(crate::httpupgrade::HttpUpgradeSettings { path, host })
}

fn parse_grpc(value: &Value) -> Result<crate::grpc::GrpcSettings, String> {
    if value.is_null() {
        return Ok(crate::grpc::GrpcSettings {
            service_name: String::new(),
            multi_mode: false,
            authority: None,
        });
    }
    let obj = value
        .as_object()
        .ok_or_else(|| "grpcSettings must be an object".to_string())?;
    let service_name = obj
        .get("serviceName")
        .or_else(|| obj.get("service_name"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let multi_mode = obj
        .get("multiMode")
        .or_else(|| obj.get("multi_mode"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let authority = obj
        .get("authority")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    Ok(crate::grpc::GrpcSettings {
        service_name,
        multi_mode,
        authority,
    })
}

fn placement_of(value: &str) -> Placement {
    match value {
        "query" => Placement::Query,
        "header" => Placement::Header,
        "cookie" => Placement::Cookie,
        "queryInHeader" => Placement::QueryInHeader,
        "body" => Placement::Body,
        "auto" => Placement::Auto,
        _ => Placement::Path,
    }
}

fn header_name(name: String) -> Result<String, String> {
    http::HeaderName::from_bytes(name.as_bytes())
        .map(|_| name.clone())
        .map_err(|_| format!("xhttpSettings: invalid header name {name:?}"))
}

/// Xray accepts ranges as `123`, `"100-1000"` or `{"from":..,"to":..}`.
fn parse_range(value: Option<&Value>) -> Option<(usize, usize)> {
    match value? {
        Value::Number(n) => n.as_u64().map(|n| (n as usize, n as usize)),
        Value::String(s) => {
            let (from, to) = s.split_once('-').unwrap_or((s, s));
            Some((from.trim().parse().ok()?, to.trim().parse().ok()?))
        }
        Value::Object(o) => {
            let get = |k: &str| o.get(k).and_then(Value::as_u64).unwrap_or(0) as usize;
            Some((get("from"), get("to")))
        }
        _ => None,
    }
}

fn parse_port(value: Option<&Value>) -> Option<u16> {
    match value? {
        Value::Number(n) => n.as_u64().and_then(|n| u16::try_from(n).ok()),
        Value::String(s) => match s.trim().strip_prefix("env:") {
            // Xray's EnvFlag: the name as given, then upper case with dots as underscores.
            Some(name) => std::env::var(name)
                .or_else(|_| std::env::var(name.to_uppercase().replace('.', "_")))
                .ok()?
                .trim()
                .parse()
                .ok(),
            None => s.trim().parse().ok(),
        },
        _ => None,
    }
}

/// Xray's inbound `port`: a number, a range, a comma-separated list, or an
/// array of numbers and ranges. Returns `None` when no port is configured.
fn inbound_port_list(item: &Value) -> Result<Option<Vec<u16>>, String> {
    let Some(value) = item.get("port").filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let mut ports = Vec::new();
    match value {
        Value::Number(_) | Value::String(_) => ports.extend(parse_port_spec(value)?),
        _ => return Err("invalid or missing port".into()),
    }
    if ports.is_empty() {
        return Err("invalid or missing port".into());
    }
    Ok(Some(ports))
}

fn parse_port_spec(value: &Value) -> Result<Vec<u16>, String> {
    match value {
        Value::Number(number) => number
            .as_u64()
            .and_then(|value| u16::try_from(value).ok())
            .map(|port| vec![port])
            .ok_or_else(|| "invalid or missing port".to_owned()),
        Value::String(text) => {
            let text = text.trim();
            if let Some(name) = text.strip_prefix("env:") {
                let expanded = std::env::var(name)
                    .or_else(|_| std::env::var(name.to_uppercase().replace('.', "_")))
                    .map_err(|_| format!("invalid or missing port {text:?}"))?;
                return parse_port_spec(&Value::String(expanded));
            }
            let mut ports = Vec::new();
            for part in text.split(',') {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                if let Some((from, to)) = part.split_once('-') {
                    let from: u16 = from
                        .trim()
                        .parse()
                        .map_err(|_| "invalid or missing port".to_owned())?;
                    let to: u16 = to
                        .trim()
                        .parse()
                        .map_err(|_| "invalid or missing port".to_owned())?;
                    if from > to {
                        return Err("invalid port range".into());
                    }
                    ports.extend(from..=to);
                } else {
                    ports.push(
                        part.parse()
                            .map_err(|_| "invalid or missing port".to_owned())?,
                    );
                }
            }
            if ports.is_empty() {
                return Err("invalid or missing port".into());
            }
            Ok(ports)
        }
        _ => Err("invalid or missing port".into()),
    }
}

/// Where geoip.dat/geosite.dat live; the parser also adds the binary's directory.
pub(crate) fn asset_dirs() -> Vec<PathBuf> {
    get_env("XRAY_LOCATION_ASSET")
        .map(PathBuf::from)
        .into_iter()
        .collect()
}

fn array<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value
        .get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Reads a string field the way Go's JSON decoder matches struct fields:
/// exact spelling first, then without case. Case-insensitive matching matters
/// after `normalize_keys`: freedom's `logLevel` and the log section's
/// `loglevel` both canonicalize to `loglevel`.
pub(crate) fn str_field<'a>(value: &'a Value, key: &str) -> &'a str {
    let Some(map) = value.as_object() else {
        return "";
    };
    map.get(key)
        .or_else(|| {
            map.iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(key))
                .map(|(_, value)| value)
        })
        .and_then(Value::as_str)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #[test]
    fn keys_take_xray_spelling_without_case() {
        let mut root = serde_json::json!({"inbounds": [{
            "PORT": 1, "Protocol": "vless",
            "streamSettings": {"xhttpSettings": {"headers": {"Host": "a"}}}
        }]});
        normalize_sections(&mut root);
        assert_eq!(
            root,
            serde_json::json!({"inbounds": [{
                "port": 1, "protocol": "vless",
                "streamSettings": {"xhttpSettings": {"headers": {"Host": "a"}}}
            }]})
        );
    }

    #[test]
    fn dns_section_is_read_as_xray_reads_it() {
        let dns = xray_dns_section(&serde_json::json!({
            "QueryStrategy": "IPOnDemand",
            "queryLog": true,
            "useSystemHosts": true,
            "servers": ["1.1.1.1", {"Address": "8.8.8.8", "dialerProxy": "x", "serveStale": true}]
        }));
        assert_eq!(
            dns,
            serde_json::json!({
                "queryStrategy": "UseIP",
                "servers": ["1.1.1.1", {"address": "8.8.8.8", "serveStale": true}],
                "useSystemHosts": true
            })
        );
    }

    use super::*;

    const PANEL_LIKE: &str = r#"{
      "log": {"loglevel": "warning"},
      "api": {"tag": "api", "services": ["HandlerService", "StatsService"]},
      "inbounds": [
        {"tag": "api", "listen": "127.0.0.1", "port": 62789, "protocol": "tunnel", "settings": {"address": "127.0.0.1"}},
        {"tag": "inbound-443", "listen": null, "port": 443, "protocol": "vless",
         "settings": {"clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "email": "user1", "flow": ""}], "decryption": "none"},
         "streamSettings": {"network": "xhttp", "security": "tls",
           "tlsSettings": {"alpn": ["h2", "http/1.1"], "certificates": [{"certificate": ["CERT"], "key": ["KEY"]}]},
           "xhttpSettings": {"path": "/xh", "host": "", "mode": "auto", "xPaddingBytes": "100-1000"}}},
        {"tag": "inbound-8443", "port": 8443, "protocol": "vless",
         "streamSettings": {"network": "tcp", "security": "reality"}}
      ],
      "outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "blocked", "protocol": "blackhole"}],
      "routing": {"rules": [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
                            {"type": "field", "outboundTag": "blocked", "ip": ["geoip:private"]}]}
    }"#;

    #[test]
    fn loads_panel_config_and_skips_unsupported() {
        let config = parse(PANEL_LIKE).unwrap();
        assert_eq!(config.inbounds.len(), 1);
        let inbound = &config.inbounds[0];
        assert_eq!(inbound.port, 443);
        let InboundTransport::Xhttp(xhttp) = &inbound.transport else {
            panic!("expected Xhttp transport");
        };
        assert_eq!(xhttp.path, "/xh/");
        assert_eq!(xhttp.padding, (100, 1000));
        assert_eq!(inbound.users[0].email, "user1");
        assert_eq!(inbound.tls.as_ref().unwrap().cert_pem, b"CERT");
    }

    #[test]
    fn parses_vless_tcp_inbound() {
        let raw = r#"{
          "inbounds": [
            {"tag": "vless-tcp", "port": 443, "protocol": "vless",
             "settings": {"clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "email": "alice"}]},
             "streamSettings": {"network": "tcp", "security": "none"}}
          ]
        }"#;
        let config = parse(raw).unwrap();
        assert_eq!(config.inbounds.len(), 1);
        let inbound = &config.inbounds[0];
        assert_eq!(inbound.protocol, InboundProtocol::Vless);
        assert_eq!(inbound.transport, InboundTransport::Tcp);
        assert_eq!(inbound.port, 443);
        assert_eq!(inbound.users[0].email, "alice");
        assert!(inbound.vless_encryption.is_none());
    }

    #[test]
    fn parses_vless_decryption_inbound() {
        let raw = r#"{
          "inbounds": [
            {"tag": "vless-enc", "port": 443, "protocol": "vless",
             "settings": {
               "clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "email": "alice"}],
               "decryption": "mlkem768x25519plus.native.600s.UKfUEMDdjlEnycTMBP0a08acky8vRRKSrM1MRnaYk3s"
             },
             "streamSettings": {"network": "tcp", "security": "none"}}
          ]
        }"#;
        let config = parse(raw).unwrap();
        assert_eq!(config.inbounds.len(), 1);
        let inbound = &config.inbounds[0];
        assert!(inbound.vless_encryption.is_some());
    }

    #[test]
    fn rejects_vless_decryption_errors_matching_xray() {
        // Empty decryption string
        let raw_empty = r#"{
          "inbounds": [
            {"tag": "vless-in", "port": 443, "protocol": "vless",
             "settings": {"clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}], "decryption": ""}}
          ]
        }"#;
        let err = match parse(raw_empty) {
            Err(e) => e,
            Ok(_) => panic!("expected err"),
        };
        assert!(err
            .contains("VLESS settings: please add/set \"decryption\":\"none\" to every settings"));

        // Unsupported decryption
        let raw_unsupported = r#"{
          "inbounds": [
            {"tag": "vless-in", "port": 443, "protocol": "vless",
             "settings": {"clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}], "decryption": "invalid.format"}}
          ]
        }"#;
        let err = match parse(raw_unsupported) {
            Err(e) => e,
            Ok(_) => panic!("expected err"),
        };
        assert!(err.contains("VLESS settings: unsupported \"decryption\": invalid.format"));

        // Decryption with fallbacks
        let raw_fallbacks = r#"{
          "inbounds": [
            {"tag": "vless-in", "port": 443, "protocol": "vless",
             "settings": {
               "clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
               "decryption": "mlkem768x25519plus.native.600s.UKfUEMDdjlEnycTMBP0a08acky8vRRKSrM1MRnaYk3s",
               "fallbacks": [{"dest": 80}]
             }}
          ]
        }"#;
        let err = match parse(raw_fallbacks) {
            Err(e) => e,
            Ok(_) => panic!("expected err"),
        };
        assert!(err.contains(
            "VLESS settings: \"fallbacks\" can not be used together with \"decryption\""
        ));
    }

    #[test]
    fn rejects_inbound_settings_xray_refuses() {
        let cases = [
            (
                r#"{"protocol": "vless", "settings": {"decryption": "none",
                    "clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": "none"}]}}"#,
                r#"VLESS users: "encryption" should not be in inbound settings"#,
            ),
            (
                r#"{"protocol": "trojan", "settings": {"clients": [{"password": "p"}],
                    "fallbacks": [{"xver": 1}]}}"#,
                r#"Trojan fallbacks: please fill in a valid value for every "dest""#,
            ),
            (
                r#"{"protocol": "vless", "settings": {"decryption": "none",
                    "clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
                    "fallbacks": [{"dest": 80, "xver": 3}]}}"#,
                r#"VLESS fallbacks: invalid PROXY protocol version, "xver" only accepts 0, 1, 2"#,
            ),
        ];
        for (inbound, want) in cases {
            let mut inbound: Value = serde_json::from_str(inbound).unwrap();
            inbound["port"] = 443.into();
            let raw = serde_json::json!({ "inbounds": [inbound] }).to_string();
            match parse(&raw) {
                Err(e) => assert!(e.contains(want), "{e}"),
                Ok(_) => panic!("expected {want}"),
            }
        }
    }

    #[test]
    fn parses_trojan_inbound() {
        let raw = r#"{
          "inbounds": [
            {"tag": "trojan-in", "port": 443, "protocol": "trojan",
             "settings": {"clients": [{"password": "secret", "email": "bob@example.com"}]},
             "streamSettings": {"network": "tcp", "security": "none"}}
          ]
        }"#;
        let config = parse(raw).unwrap();
        assert_eq!(config.inbounds.len(), 1);
        let inbound = &config.inbounds[0];
        assert_eq!(inbound.protocol, InboundProtocol::Trojan);
        assert_eq!(inbound.transport, InboundTransport::Tcp);
        assert_eq!(inbound.users[0].email, "bob@example.com");
        assert_eq!(
            inbound.users[0].hash,
            crate::trojan::trojan_password_hash("secret")
        );
    }

    #[test]
    fn parses_custom_response_headers() {
        let raw = serde_json::json!({
            "path": "/xh",
            "responseHeaders": {
                "Server": "nginx/1.24.0",
                "X-Frame-Options": "SAMEORIGIN"
            }
        });
        let settings = parse_xhttp(&raw).unwrap();
        assert_eq!(settings.response_headers.len(), 2);
        assert!(settings.response_headers.contains(&(
            HeaderName::from_static("server"),
            HeaderValue::from_static("nginx/1.24.0")
        )));
    }

    #[test]
    fn parses_socks_and_http_inbounds() {
        let raw = r#"{
          "inbounds": [
            {"tag": "socks-in", "port": 1080, "protocol": "socks",
             "settings": {"auth": "password", "accounts": [{"user": "alice", "pass": "secret"}], "udp": true}},
            {"tag": "http-in", "port": 8080, "protocol": "http",
             "settings": {"accounts": [{"user": "bob", "pass": "secret2"}]}}
          ]
        }"#;
        let config = parse(raw).unwrap();
        assert_eq!(config.inbounds.len(), 2);
        assert_eq!(config.inbounds[0].protocol, InboundProtocol::Socks);
        assert_eq!(config.inbounds[0].port, 1080);
        assert!(config.inbounds[0].udp);
        assert_eq!(config.inbounds[1].protocol, InboundProtocol::Http);
        assert_eq!(config.inbounds[1].port, 8080);
    }

    #[test]
    fn parses_socks_users_alias_and_user_level() {
        let raw = r#"{
          "inbounds": [
            {"tag": "socks-in", "port": 1080, "protocol": "socks",
             "settings": {"auth": "password", "userLevel": 2,
                          "users": [{"user": "alice", "pass": "secret"}]}}
          ]
        }"#;
        let inbound = &parse(raw).unwrap().inbounds[0];
        assert_eq!(inbound.user_level, 2);
        let xray_proxy::inbound::SocksInboundAuth::Password(accounts) = &inbound.socks_auth else {
            panic!("expected password auth");
        };
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].user(), b"alice");
        assert_eq!(accounts[0].pass(), b"secret");
    }

    #[test]
    fn parses_users_as_the_clients_alias() {
        let raw = r#"{
          "inbounds": [
            {"tag": "vless-users", "port": 1001, "protocol": "vless",
             "settings": {"users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "email": "v"}]}},
            {"tag": "trojan-users", "port": 1002, "protocol": "trojan",
             "settings": {"users": [{"password": "pass", "email": "t"}]}},
            {"tag": "ss-users", "port": 1003, "protocol": "shadowsocks",
             "settings": {"method": "aes-128-gcm", "password": "top",
                          "users": [{"method": "aes-128-gcm", "password": "u", "email": "s"}]}}
          ]
        }"#;
        let inbounds = parse(raw).unwrap().inbounds;
        assert_eq!(inbounds[0].users.len(), 1);
        assert_eq!(inbounds[0].users[0].email, "v");
        assert_eq!(inbounds[1].users.len(), 1);
        assert_eq!(inbounds[1].users[0].email, "t");
        assert_eq!(inbounds[2].shadowsocks_users.len(), 1);
        assert_eq!(inbounds[2].shadowsocks_users[0].email, "s");
    }

    #[test]
    fn rejects_out_of_range_ports_instead_of_wrapping_them() {
        // Official Xray truncates 70000 to u16 and listens on 4464. Rejecting
        // is deliberate: silently binding another port hides an operator typo.
        let raw = r#"{"inbounds": [{"port": 70000, "protocol": "socks", "settings": {}}]}"#;
        assert!(parse(raw).is_err());
    }

    #[test]
    fn expands_inbound_port_lists_and_ranges() {
        let raw = r#"{
          "inbounds": [
            {"tag": "range", "port": "29500-29502", "protocol": "socks", "settings": {}},
            {"tag": "list", "port": "29510,29511-29512", "protocol": "socks", "settings": {}}
          ]
        }"#;
        let config = parse(raw).unwrap();
        let ports: Vec<(String, u16)> = config
            .inbounds
            .iter()
            .map(|inbound| (inbound.tag.clone(), inbound.port))
            .collect();
        assert_eq!(
            ports,
            vec![
                ("range".to_owned(), 29500),
                ("range".to_owned(), 29501),
                ("range".to_owned(), 29502),
                ("list".to_owned(), 29510),
                ("list".to_owned(), 29511),
                ("list".to_owned(), 29512),
            ]
        );

        let array =
            r#"{"inbounds": [{"port": [29500, 29501], "protocol": "socks", "settings": {}}]}"#;
        assert!(parse(array).is_err(), "Xray rejects an array port");
    }

    #[test]
    fn parses_dokodemo_port_map() {
        let raw = r#"{
          "inbounds": [
            {"tag": "doko", "port": 15353, "protocol": "dokodemo-door",
             "settings": {"address": "1.1.1.1", "port": 53,
                          "portMap": {"15353": "8.8.8.8:5353", "16000": "[2001:db8::1]:53",
                                      "17000": ":5300", "18000": "localhost:"}}}
          ]
        }"#;
        let doko = parse(raw).unwrap().inbounds[0].dokodemo.clone().unwrap();
        assert_eq!(
            doko.port_map.get(&15353),
            Some(&(
                Some(crate::vless::Host::Ip("8.8.8.8".parse().unwrap())),
                Some(5353)
            ))
        );
        assert_eq!(
            doko.port_map.get(&16000),
            Some(&(
                Some(crate::vless::Host::Ip("2001:db8::1".parse().unwrap())),
                Some(53)
            ))
        );
        assert_eq!(doko.port_map.get(&17000), Some(&(None, Some(5300))));
        assert_eq!(
            doko.port_map.get(&18000),
            Some(&(Some(crate::vless::Host::Domain("localhost".into())), None))
        );
    }

    #[test]
    fn rejects_invalid_dokodemo_port_map() {
        let raw = r#"{"inbounds": [{"port": 1, "protocol": "dokodemo-door",
          "settings": {"address": "1.1.1.1", "port": 53, "portMap": {"1": "no-port"}}}]}"#;
        let error = match parse(raw) {
            Err(error) => error,
            Ok(_) => panic!("expected invalid portMap to be rejected"),
        };
        assert!(error.contains("invalid portMap"), "{error}");
    }

    #[test]
    fn parses_dns_server_cache_overrides() {
        let raw = r#"{"dns": {"servers": [
            {"address": "1.1.1.1", "id": "primary", "disableCache": true,
             "serveStale": true, "serveExpiredTTL": 42}
        ]}}"#;
        let dns = parse(raw).unwrap().dns.unwrap();
        let xray_config::DnsServerConfig::Policy(server) = &dns.servers[0] else {
            panic!("expected policy server");
        };
        assert_eq!(server.id, "primary");
        assert_eq!(server.disable_cache, Some(true));
        assert_eq!(server.serve_stale, Some(true));
        assert_eq!(server.serve_expired_ttl, Some(42));
    }

    #[test]
    fn merges_system_hosts_after_configured_ones() {
        let mut dns = xray_config::DnsConfig::default();
        dns.hosts.insert(
            xray_config::DomainMatcher::Full("configured.example".into()),
            xray_config::DnsHostTarget::Ip("203.0.113.1".parse().unwrap()),
        );
        merge_system_hosts_text(
            &mut dns,
            "# comment\n10.0.0.1 configured.example alias.example # tail\n::1 alias.example\nnot-an-ip skipped\n",
        );
        assert_eq!(
            dns.hosts.lookup("configured.example"),
            Some(&xray_config::DnsHostTarget::Ip(
                "203.0.113.1".parse().unwrap()
            ))
        );
        assert_eq!(
            dns.hosts.lookup("alias.example"),
            Some(&xray_config::DnsHostTarget::Ips(vec![
                "10.0.0.1".parse().unwrap(),
                "::1".parse().unwrap()
            ]))
        );
        assert!(dns.hosts.lookup("skipped").is_none());
    }

    #[test]
    fn rejects_dns_script() {
        let raw = r#"{"dns": {"script": "function main() end"}}"#;
        let error = match parse(raw) {
            Err(error) => error,
            Ok(_) => panic!("expected dns.script to be rejected"),
        };
        assert!(error.contains("dns.script is not supported"), "{error}");
    }

    #[test]
    fn parses_shadowsocks_inbound() {
        let raw = r#"{
          "inbounds": [
            {
              "tag": "ss-in",
              "port": 8388,
              "protocol": "shadowsocks",
              "settings": {
                "method": "aes-128-gcm",
                "password": "ss-secret-pass",
                "network": "tcp,udp"
              }
            },
            {
              "tag": "ss-multi",
              "port": 8389,
              "protocol": "shadowsocks",
              "settings": {
                "method": "chacha20-poly1305",
                "clients": [
                  {"password": "pass1", "email": "user1@ss"},
                  {"password": "pass2", "email": "user2@ss"}
                ],
                "udp": true
              }
            }
          ]
        }"#;
        let config = parse(raw).unwrap();
        assert_eq!(config.inbounds.len(), 2);
        assert_eq!(config.inbounds[0].protocol, InboundProtocol::Shadowsocks);
        assert_eq!(config.inbounds[0].port, 8388);
        assert!(config.inbounds[0].udp);
        assert_eq!(config.inbounds[0].shadowsocks_users.len(), 1);

        assert_eq!(config.inbounds[1].protocol, InboundProtocol::Shadowsocks);
        assert_eq!(config.inbounds[1].port, 8389);
        assert!(config.inbounds[1].udp);
        assert_eq!(config.inbounds[1].shadowsocks_users.len(), 2);
        assert_eq!(config.inbounds[1].shadowsocks_users[0].email, "user1@ss");
        assert_eq!(config.inbounds[1].shadowsocks_users[1].email, "user2@ss");
    }

    #[test]
    fn parses_fallbacks_inbound() {
        let raw = r#"{
          "inbounds": [
            {
              "tag": "vless-fallbacks",
              "port": 443,
              "protocol": "vless",
              "settings": {
                "clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
                "decryption": "none",
                "fallbacks": [
                  {"path": "/ray", "dest": "127.0.0.1:8001", "xver": 1},
                  {"dest": "80"}
                ]
              }
            }
          ]
        }"#;
        let config = parse(raw).unwrap();
        assert_eq!(config.inbounds.len(), 1);
        let inb = &config.inbounds[0];
        assert_eq!(inb.fallbacks.len(), 2);
        assert_eq!(inb.fallbacks[0].path, "/ray");
        assert_eq!(inb.fallbacks[0].xver, 1);
        assert!(matches!(inb.fallbacks[0].dest, FallbackDest::Tcp(_, 8001)));
        assert_eq!(inb.fallbacks[1].path, "");
        assert_eq!(inb.fallbacks[1].xver, 0);
        assert!(matches!(inb.fallbacks[1].dest, FallbackDest::Tcp(_, 80)));
    }

    #[test]
    fn parses_websocket_inbounds() {
        let raw = r#"{
          "inbounds": [
            {"tag": "vless-ws", "port": 80, "protocol": "vless",
             "settings": {"clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "email": "alice"}]},
             "streamSettings": {"network": "ws", "security": "none", "wsSettings": {"path": "/chat", "host": "example.com"}}},
            {"tag": "trojan-ws", "port": 443, "protocol": "trojan",
             "settings": {"clients": [{"password": "secret", "email": "bob"}]},
             "streamSettings": {"network": "websocket", "security": "none", "wsSettings": {"path": "trojan-ws"}}}
          ]
        }"#;
        let config = parse(raw).unwrap();
        assert_eq!(config.inbounds.len(), 2);
        assert_eq!(config.inbounds[0].protocol, InboundProtocol::Vless);
        if let InboundTransport::Websocket(ws) = &config.inbounds[0].transport {
            assert_eq!(ws.path, "/chat");
            assert_eq!(ws.host.as_deref(), Some("example.com"));
        } else {
            panic!("expected websocket transport");
        }
        assert_eq!(config.inbounds[1].protocol, InboundProtocol::Trojan);
        if let InboundTransport::Websocket(ws) = &config.inbounds[1].transport {
            assert_eq!(ws.path, "/trojan-ws");
            assert_eq!(ws.host, None);
        } else {
            panic!("expected websocket transport");
        }
    }

    #[test]
    fn parses_httpupgrade_and_sniffing_inbound() {
        let raw = r#"{
          "inbounds": [
            {"tag": "vless-hu", "port": 80, "protocol": "vless",
             "sniffing": {"enabled": true, "destOverride": ["tls", "quic"], "routeOnly": true},
             "settings": {"clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "email": "alice"}]},
             "streamSettings": {"network": "httpupgrade", "security": "none", "httpupgradeSettings": {"path": "/hu", "host": "upgrade.example.com"}}}
          ]
        }"#;
        let config = parse(raw).unwrap();
        assert_eq!(config.inbounds.len(), 1);
        let inbound = &config.inbounds[0];
        assert_eq!(inbound.protocol, InboundProtocol::Vless);
        let sniffing = crate::vless::Sniffing {
            http: false,
            tls: true,
            quic: true,
            fakedns: false,
            fakedns_other: false,
            route_only: true,
            metadata_only: false,
            domains_excluded: std::sync::Arc::new(Vec::new()),
            ips_excluded: std::sync::Arc::new(Vec::new()),
        };
        assert_eq!(inbound.sniffing, sniffing);
        if let InboundTransport::HttpUpgrade(hu) = &inbound.transport {
            assert_eq!(hu.path, "/hu");
            assert_eq!(hu.host.as_deref(), Some("upgrade.example.com"));
        } else {
            panic!("expected httpupgrade transport");
        }
    }

    #[test]
    fn parses_grpc_inbounds() {
        let raw = r#"{
          "inbounds": [
            {"tag": "vless-grpc", "port": 443, "protocol": "vless",
             "settings": {"clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "email": "alice"}]},
             "streamSettings": {"network": "grpc", "security": "none", "grpcSettings": {"serviceName": "MyGun", "multiMode": true, "authority": "example.com"}}},
            {"tag": "trojan-grpc", "port": 8443, "protocol": "trojan",
             "settings": {"clients": [{"password": "secret", "email": "bob"}]},
             "streamSettings": {"network": "gun", "security": "none"}}
          ]
        }"#;
        let config = parse(raw).unwrap();
        assert_eq!(config.inbounds.len(), 2);
        assert_eq!(config.inbounds[0].protocol, InboundProtocol::Vless);
        if let InboundTransport::Grpc(grpc) = &config.inbounds[0].transport {
            assert_eq!(grpc.service_name, "MyGun");
            assert!(grpc.multi_mode);
            assert_eq!(grpc.authority.as_deref(), Some("example.com"));
        } else {
            panic!("expected grpc transport");
        }
        assert_eq!(config.inbounds[1].protocol, InboundProtocol::Trojan);
        if let InboundTransport::Grpc(grpc) = &config.inbounds[1].transport {
            assert_eq!(grpc.service_name, "");
            assert!(!grpc.multi_mode);
            assert_eq!(grpc.authority, None);
        } else {
            panic!("expected grpc transport");
        }
    }

    #[test]
    fn parses_range_forms() {
        assert_eq!(parse_range(Some(&serde_json::json!(5))), Some((5, 5)));
        assert_eq!(
            parse_range(Some(&serde_json::json!("10-20"))),
            Some((10, 20))
        );
        assert_eq!(
            parse_range(Some(&serde_json::json!({"from": 1, "to": 2}))),
            Some((1, 2))
        );
    }

    #[test]
    fn parses_shadowsocks_2022_inbound() {
        let raw = r#"{
          "inbounds": [
            {"tag": "ss", "port": 8388, "protocol": "shadowsocks",
             "settings": {"method": "2022-blake3-aes-256-gcm", "password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                          "clients": [{"password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "email": "a"}]}}
          ]
        }"#;
        let inbounds = parse(raw).unwrap().inbounds;
        assert_eq!(inbounds.len(), 1);
        assert_eq!(inbounds[0].shadowsocks_users.len(), 1);
        assert_eq!(inbounds[0].shadowsocks_users[0].email, "a");
    }

    #[test]
    fn parses_dokodemo_inbound() {
        let raw = r#"{
          "inbounds": [
            {"tag": "doko-tcp-udp", "port": 15353, "protocol": "dokodemo-door",
             "settings": {"address": "1.1.1.1", "port": 53, "network": "tcp,udp"}}
          ]
        }"#;
        let inbounds = parse(raw).unwrap().inbounds;
        assert_eq!(inbounds.len(), 1);
        assert_eq!(inbounds[0].protocol, InboundProtocol::Dokodemo);
        assert!(inbounds[0].udp);
        let doko = inbounds[0].dokodemo.as_ref().unwrap();
        assert_eq!(
            doko.address,
            Some(crate::vless::Host::Ip("1.1.1.1".parse().unwrap()))
        );
        assert_eq!(doko.port, Some(53));
    }

    #[test]
    fn parses_vmess_inbound() {
        let raw = r#"{
          "inbounds": [
            {"tag": "vmess-in", "port": 10086, "protocol": "vmess",
             "settings": {"clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "email": "alice@xray.com", "alterId": 0}]}}
          ]
        }"#;
        let inbounds = parse(raw).unwrap().inbounds;
        assert_eq!(inbounds.len(), 1);
        assert_eq!(inbounds[0].protocol, InboundProtocol::Vmess);
        assert_eq!(inbounds[0].users.len(), 1);
        assert_eq!(inbounds[0].users[0].email, "alice@xray.com");
    }

    #[test]
    fn parses_tcp_http_obfs_inbound() {
        let raw = r#"{
          "inbounds": [
            {"tag": "vless-obfs", "port": 8080, "protocol": "vless",
             "settings": {"clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}]},
             "streamSettings": {
               "network": "tcp",
               "tcpSettings": {
                 "header": {
                   "type": "http",
                   "response": {"version": "1.1", "status": "200", "reason": "OK"}
                 }
               }
             }}
          ]
        }"#;
        let inbounds = parse(raw).unwrap().inbounds;
        assert_eq!(inbounds.len(), 1);
        assert!(inbounds[0].http_obfs.is_some());
        let obfs = inbounds[0].http_obfs.as_ref().unwrap();
        assert!(std::str::from_utf8(&obfs.response)
            .unwrap()
            .starts_with("HTTP/1.1 200 OK"));
    }

    #[test]
    fn parses_accept_proxy_protocol() {
        let raw = r#"{
          "inbounds": [
            {"tag": "in-sockopt", "port": 10001, "protocol": "vless",
             "streamSettings": {"network": "tcp", "sockopt": {"acceptProxyProtocol": true}}},
            {"tag": "in-tcp", "port": 10002, "protocol": "vless",
             "streamSettings": {"network": "tcp", "tcpSettings": {"acceptProxyProtocol": true}}},
            {"tag": "in-raw", "port": 10003, "protocol": "vless",
             "streamSettings": {"network": "raw", "rawSettings": {"acceptProxyProtocol": true}}},
            {"tag": "in-ws", "port": 10004, "protocol": "vless",
             "streamSettings": {"network": "ws", "wsSettings": {"acceptProxyProtocol": true}}},
            {"tag": "in-unused", "port": 10005, "protocol": "vless",
             "streamSettings": {"network": "tcp", "wsSettings": {"acceptProxyProtocol": true}}},
            {"tag": "in-none", "port": 10006, "protocol": "vless"}
          ]
        }"#;
        let inbounds = parse(raw).unwrap().inbounds;
        let any = crate::proxy_proto::ProxyProtocolAccept::Any;
        let none = crate::proxy_proto::ProxyProtocolAccept::None;
        assert_eq!(inbounds.len(), 6);
        assert_eq!(inbounds[0].accept_proxy_protocol, any);
        assert_eq!(inbounds[1].accept_proxy_protocol, any);
        assert_eq!(inbounds[2].accept_proxy_protocol, any);
        assert_eq!(inbounds[3].accept_proxy_protocol, any);
        // A flag in a transport the inbound does not use stays unused.
        assert_eq!(inbounds[4].accept_proxy_protocol, none);
        assert_eq!(inbounds[5].accept_proxy_protocol, none);

        assert!(parse(
            r#"{"inbounds": [{"tag": "x", "port": 1, "protocol": "vless",
                "streamSettings": {"network": "tcp", "sockopt": {"acceptProxyProtocol": 1}}}]}"#
        )
        .is_err());
        assert!(parse(
            r#"{"inbounds": [{"tag": "x", "port": 1, "protocol": "vless",
                "streamSettings": {"network": "ws", "wsSettings": {"acceptProxyProtocol": "true"}}}]}"#
        )
        .is_err());
    }

    #[test]
    fn parses_tls_reject_unknown_sni() {
        let raw = r#"{
          "inbounds": [
            {"tag": "tls-sni", "port": 10443, "protocol": "vless",
             "streamSettings": {"security": "tls", "tlsSettings": {
               "certificates": [{"certificate": ["CERT"], "key": ["KEY"]}],
               "rejectUnknownSni": true,
               "serverName": "example.com",
               "serverNames": ["api.example.com", "*.internal.net"]
             }}}
          ]
        }"#;
        let inbounds = parse(raw).unwrap().inbounds;
        let tls = inbounds[0].tls.as_ref().unwrap();
        assert!(tls.reject_unknown_sni);
        assert_eq!(
            tls.server_names,
            vec!["example.com", "api.example.com", "*.internal.net"]
        );
    }

    #[test]
    fn parses_tls_curve_preferences_and_ws_heartbeat() {
        let raw = r#"{
          "inbounds": [
            {"tag": "tls-curves", "port": 10444, "protocol": "vless",
             "streamSettings": {"network": "ws", "security": "tls",
               "wsSettings": {"path": "/ws", "heartbeatPeriod": 30},
               "tlsSettings": {
                 "certificates": [{"certificate": ["CERT"], "key": ["KEY"]}],
                 "curvePreferences": ["X25519", "CurveP256"]
               }}}
          ]
        }"#;
        let inbound = &parse(raw).unwrap().inbounds[0];
        assert_eq!(
            inbound.tls.as_ref().unwrap().curve_preferences,
            vec!["X25519", "CurveP256"]
        );
        let InboundTransport::Websocket(ws) = &inbound.transport else {
            panic!("expected websocket transport");
        };
        assert_eq!(
            ws.heartbeat_period,
            Some(std::time::Duration::from_secs(30))
        );
    }

    #[test]
    fn parses_tls_versions_and_ciphers() {
        let raw = r#"{
          "inbounds": [
            {"tag": "tls-vers", "port": 10444, "protocol": "vless",
             "streamSettings": {"security": "tls", "tlsSettings": {
               "certificates": [{"certificate": ["CERT"], "key": ["KEY"]}],
               "minVersion": "1.3",
               "maxVersion": "1.3",
               "cipherSuites": "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384"
             }}}
          ]
        }"#;
        let inbounds = parse(raw).unwrap().inbounds;
        let tls = inbounds[0].tls.as_ref().unwrap();
        assert_eq!(tls.min_version.as_deref(), Some("1.3"));
        assert_eq!(tls.max_version.as_deref(), Some("1.3"));
        assert_eq!(
            tls.cipher_suites,
            vec!["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"]
        );
    }

    #[test]
    fn parses_all_outbound_protocols_in_config() {
        let raw = r#"{
          "outbounds": [
            {
              "tag": "vmess-out",
              "protocol": "vmess",
              "settings": {
                "vnext": [{
                  "address": "127.0.0.1",
                  "port": 10086,
                  "users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "security": "auto"}]
                }]
              }
            },
            {
              "tag": "trojan-out",
              "protocol": "trojan",
              "settings": {
                "servers": [{"address": "127.0.0.1", "port": 10087, "password": "password"}]
              }
            },
            {
              "tag": "ss-2017-out",
              "protocol": "shadowsocks",
              "settings": {
                "servers": [{"address": "127.0.0.1", "port": 10088, "method": "aes-128-gcm", "password": "password"}]
              }
            },
            {
              "tag": "ss-2022-out",
              "protocol": "shadowsocks",
              "settings": {
                "servers": [{"address": "127.0.0.1", "port": 10089, "method": "2022-blake3-aes-128-gcm", "password": "AAAAAAAAAAAAAAAAAAAAAA=="}]
              }
            },
            {
              "tag": "http-out",
              "protocol": "http",
              "settings": {
                "servers": [{"address": "127.0.0.1", "port": 8080, "users": [{"user": "alice", "pass": "secret"}]}],
                "headers": {"User-Agent": "Test/1.0"}
              }
            },
            {
              "tag": "dns-out",
              "protocol": "dns",
              "settings": {
                "rewriteAddress": "1.1.1.1",
                "rewritePort": 53
              }
            },
            {
              "tag": "loop-out",
              "protocol": "loopback",
              "settings": {
                "inboundTag": "api"
              }
            },
            {
              "tag": "direct",
              "protocol": "freedom",
              "settings": {
                "redirect": "127.0.0.1:8080",
                "fragment": {
                  "packets": "tlshello",
                  "length": "100-200",
                  "interval": "10-20"
                }
              }
            }
          ],
          "routing": {
            "balancers": [
              {
                "tag": "b1",
                "selector": ["ss-"],
                "strategy": "roundRobin"
              }
            ],
            "rules": [
              {"type": "field", "port": 80, "balancerTag": "b1"},
              {"type": "field", "port": 53, "outboundTag": "dns-out"},
              {"type": "field", "inboundTag": ["loop"], "outboundTag": "http-out"}
            ]
          }
        }"#;
        let cfg = parse(raw).unwrap();
        assert_eq!(cfg.inbounds.len(), 0);
    }

    #[test]
    fn parses_reality_inbound_settings() {
        let raw = r#"{
          "inbounds": [
            {
              "tag": "reality-in",
              "port": 443,
              "protocol": "vless",
              "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                  "dest": "www.yahoo.com:443",
                  "serverNames": ["www.yahoo.com", "yahoo.com"],
                  "privateKey": "iAIPl1iED4ujD2JWzwdm9mdyZx2EjZgqCQWPuf9HN10",
                  "shortIds": ["", "0123456789abcdef", "1234"],
                  "minClientVer": "1.0.0",
                  "maxClientVer": "26.10.21",
                  "maxTimeDiff": 60000,
                  "xver": 1,
                  "show": true,
                  "alpn": ["h2", "http/1.1"]
                }
              }
            }
          ]
        }"#;
        let inbounds = parse(raw).unwrap().inbounds;
        assert_eq!(inbounds.len(), 1);
        let reality = inbounds[0].reality.as_ref().unwrap();
        assert_eq!(
            reality.dest,
            FallbackDest::Tcp(crate::vless::Host::Domain("www.yahoo.com".into()), 443)
        );
        assert_eq!(reality.server_names, vec!["www.yahoo.com", "yahoo.com"]);
        assert_eq!(reality.short_ids.len(), 3);
        assert_eq!(reality.short_ids[0], [0u8; 8]);
        assert_eq!(
            reality.short_ids[1],
            [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
        );
        assert_eq!(
            reality.short_ids[2],
            [0x12, 0x34, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(reality.min_client_ver, Some([1, 0, 0]));
        assert_eq!(reality.max_client_ver, Some([26, 10, 21]));
        assert_eq!(reality.max_time_diff, 60000);
        assert_eq!(reality.xver, 1);
        assert!(reality.show);
        assert_eq!(reality.alpn, vec!["h2", "http/1.1"]);
    }

    #[test]
    fn parses_reality_inbound_with_mldsa65_seed() {
        let raw_with_seed = r#"{
          "inbounds": [
            {
              "tag": "reality-mldsa",
              "port": 443,
              "protocol": "vless",
              "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                  "dest": "www.yahoo.com:443",
                  "serverNames": ["www.yahoo.com"], "shortIds": ["ab"],
                  "privateKey": "iAIPl1iED4ujD2JWzwdm9mdyZx2EjZgqCQWPuf9HN10",
                  "mldsa65Seed": "ai9ixjkLpABQyp5J15DrKgz1ik7vFAYprc46d8y512g"
                }
              }
            }
          ]
        }"#;
        let inbounds = parse(raw_with_seed).unwrap().inbounds;
        assert_eq!(inbounds.len(), 1);
        assert!(inbounds[0].reality.as_ref().unwrap().mldsa65_seed.is_some());

        let raw_same_seed = r#"{
          "inbounds": [
            {
              "tag": "reality-same-seed",
              "port": 443,
              "protocol": "vless",
              "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                  "dest": "www.yahoo.com:443",
                  "serverNames": ["www.yahoo.com"], "shortIds": ["ab"],
                  "privateKey": "iAIPl1iED4ujD2JWzwdm9mdyZx2EjZgqCQWPuf9HN10",
                  "mldsa65Seed": "iAIPl1iED4ujD2JWzwdm9mdyZx2EjZgqCQWPuf9HN10"
                }
              }
            }
          ]
        }"#;
        let err = match parse(raw_same_seed) {
            Err(e) => e,
            Ok(_) => panic!("expected err"),
        };
        assert!(err.contains("\"mldsa65Seed\" and \"privateKey\" can not be the same value"));

        let raw_invalid_seed = r#"{
          "inbounds": [
            {
              "tag": "reality-invalid-seed",
              "port": 443,
              "protocol": "vless",
              "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                  "dest": "www.yahoo.com:443",
                  "serverNames": ["www.yahoo.com"], "shortIds": ["ab"],
                  "privateKey": "iAIPl1iED4ujD2JWzwdm9mdyZx2EjZgqCQWPuf9HN10",
                  "mldsa65Seed": "not-valid-base64!"
                }
              }
            }
          ]
        }"#;
        let err = match parse(raw_invalid_seed) {
            Err(e) => e,
            Ok(_) => panic!("expected err"),
        };
        assert!(err.contains("invalid \"mldsa65Seed\""));

        let raw_empty_seed = r#"{
          "inbounds": [
            {
              "tag": "reality-empty-seed",
              "port": 443,
              "protocol": "vless",
              "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                  "dest": "www.yahoo.com:443",
                  "serverNames": ["www.yahoo.com"], "shortIds": ["ab"],
                  "privateKey": "iAIPl1iED4ujD2JWzwdm9mdyZx2EjZgqCQWPuf9HN10",
                  "mldsa65Seed": ""
                }
              }
            }
          ]
        }"#;
        let inbounds = parse(raw_empty_seed).unwrap().inbounds;
        assert_eq!(inbounds.len(), 1);
        assert!(inbounds[0].reality.as_ref().unwrap().mldsa65_seed.is_none());
    }

    #[test]
    fn parses_short_id_validation() {
        assert_eq!(parse_short_id("").unwrap(), [0u8; 8]);
        assert_eq!(
            parse_short_id("abcd").unwrap(),
            [0xab, 0xcd, 0, 0, 0, 0, 0, 0]
        );
        assert!(parse_short_id("abc").is_err());
        assert!(parse_short_id("0123456789abcdef01").is_err());
        assert!(parse_short_id("zz").is_err());
    }

    #[test]
    fn parses_dns_config() {
        // Panel configs carry server-only sections next to `dns`.
        let raw = r#"{
          "api": {"tag": "api", "services": ["HandlerService", "StatsService"]},
          "stats": {},
          "policy": {"levels": {"0": {"statsUserOnline": true, "connIdle": 120}}},
          "inbounds": [{"tag": "api", "listen": "127.0.0.1", "port": 62789,
                        "protocol": "tunnel", "settings": {"address": "127.0.0.1"}}],
          "dns": {
            "servers": ["8.8.8.8", "1.1.1.1"],
            "hosts": {
              "example.com": "127.0.0.1"
            },
            "queryStrategy": "UseIPv4"
          }
        }"#;
        let config = parse(raw).unwrap();
        let dns = config.dns.expect("dns config must be present");
        assert_eq!(dns.servers.len(), 2);
        assert_eq!(dns.query_strategy, xray_config::DnsQueryStrategy::UseIpv4);
        assert!(!dns.hosts.is_empty());
        assert_eq!(
            config.policy.for_level(0).conn_idle,
            std::time::Duration::from_secs(120)
        );
    }

    #[test]
    fn parses_sockopt_like_xray() {
        let parse = |v: serde_json::Value| parse_sockopt(&v, "test");
        assert_eq!(parse(serde_json::json!({})).unwrap(), None);
        assert_eq!(
            parse(serde_json::json!({"acceptProxyProtocol": true})).unwrap(),
            None
        );
        assert_eq!(
            parse(serde_json::json!({"domainStrategy": "UseIPv4"}))
                .unwrap()
                .unwrap()
                .domain_strategy,
            Some(crate::routing::FreedomStrategy::UseIPv4)
        );
        assert!(parse(serde_json::json!({"domainStrategy": "Bogus"})).is_err());
        let on = parse(serde_json::json!({"tcpFastOpen": true, "tproxy": "Redirect", "mark": 7}))
            .unwrap()
            .unwrap();
        assert_eq!(on.tcp_fast_open, Some(256));
        assert_eq!(on.tproxy, TproxyMode::Redirect);
        assert_eq!(on.mark, 7);
        let off = parse(serde_json::json!({"tcpFastOpen": false}))
            .unwrap()
            .unwrap();
        assert_eq!(off.tcp_fast_open, Some(-1));
        let queue = parse(serde_json::json!({"tcpFastOpen": 64, "tcpUserTimeout": 10000}))
            .unwrap()
            .unwrap();
        assert_eq!(queue.tcp_fast_open, Some(64));
        assert_eq!(queue.tcp_user_timeout_ms, Some(10000));
        assert!(parse(serde_json::json!({"tcpFastOpen": "yes"})).is_err());

        let full = parse(serde_json::json!({
            "penetrate": true,
            "addressPortStrategy": "srvPortAndAddress",
            "happyEyeballs": {
                "prioritizeIPv6": true,
                "interleave": 2,
                "tryDelayMs": 300,
                "maxConcurrentTry": 6
            }
        }))
        .unwrap()
        .unwrap();
        assert!(full.penetrate);
        assert_eq!(
            full.address_port_strategy,
            AddressPortStrategy::SrvPortAndAddress
        );
        let he = full.happy_eyeballs.unwrap();
        assert!(he.prioritize_ipv6);
        assert_eq!(he.interleave, 2);
        assert_eq!(he.try_delay_ms, 300);
        assert_eq!(he.max_concurrent_try, 6);
        assert!(parse(serde_json::json!({"addressPortStrategy": "invalid"})).is_err());
        assert!(parse(serde_json::json!({
            "tcpKeepAliveIdle": 30,
            "tcpKeepAliveInterval": -1
        }))
        .is_err());
        assert!(parse(serde_json::json!({
            "tcpKeepAliveIdle": -1,
            "tcpKeepAliveInterval": 15
        }))
        .is_err());
    }

    #[test]
    fn trailing_localhost_dns_uses_the_system_resolver() {
        let mut servers = vec![serde_json::json!({"tag": "local", "address": "localhost"})];
        drop_trailing_localhost(&mut servers);
        map_remaining_localhost(&mut servers);
        assert!(servers.is_empty());

        let mut servers = vec![
            serde_json::json!("192.0.2.1"),
            serde_json::json!({"address": "localhost", "domains": ["example.com"]}),
            serde_json::json!("localhost"),
        ];
        drop_trailing_localhost(&mut servers);
        map_remaining_localhost(&mut servers);
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[1]["address"], "127.0.0.1");

        // A localhost before a plain server is mapped to 127.0.0.1 for local resolution.
        let mut servers = vec![
            serde_json::json!("localhost"),
            serde_json::json!("192.0.2.1"),
        ];
        drop_trailing_localhost(&mut servers);
        map_remaining_localhost(&mut servers);
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0], "127.0.0.1");
    }

    #[test]
    fn parses_dns_with_filtered_localhost_server() {
        let raw = r#"{
          "dns": {
            "servers": [
              "1.1.1.1",
              "8.8.8.8",
              {
                "tag": "dns-local",
                "address": "localhost",
                "domains": ["vps.example.com"]
              }
            ]
          }
        }"#;
        let config = parse(raw).unwrap();
        let dns = config.dns.expect("dns must parse");
        assert_eq!(dns.servers.len(), 3);
    }

    #[test]
    fn dokodemo_networks_like_xray() {
        let inbound = |settings: &str| {
            let raw = format!(
                r#"{{"inbounds": [{{"port": 2001, "protocol": "tunnel", "settings": {settings}}}]}}"#
            );
            let config = parse(&raw).unwrap();
            let inbound = &config.inbounds[0];
            (inbound.dokodemo.as_ref().unwrap().tcp, inbound.udp)
        };
        assert_eq!(inbound(r#"{"followRedirect": true}"#), (true, false));
        assert_eq!(inbound(r#"{"allowedNetwork": "udp"}"#), (false, true));
        assert_eq!(inbound(r#"{"allowedNetwork": "tcp"}"#), (true, false));
        assert_eq!(inbound(r#"{"network": ["tcp", "udp"]}"#), (true, true));
        assert_eq!(
            inbound(r#"{"network": "tcp", "allowedNetwork": "udp"}"#),
            (true, false)
        );
    }

    #[test]
    fn reads_sections_and_aliases_like_xray() {
        let raw = r#"{
          "Log": {"loglevel": "warning"},
          "version": {"min": "26.10", "max": "26.12.22"},
          "inbounds": [
            {"tag": "m", "port": 1080, "listen": "127.0.0.1", "protocol": "mixed"},
            {"tag": "t", "port": 1081, "listen": "127.0.0.1", "protocol": "tunnel",
             "settings": {"address": "127.0.0.1", "port": 80}}
          ],
          "outbounds": [{"tag": "d", "protocol": "direct"}, {"tag": "b", "protocol": "block"}]
        }"#;
        let config = parse(raw).unwrap();
        assert_eq!(config.log.level, "warning");
        assert_eq!(config.inbounds[0].protocol, InboundProtocol::Socks);
        assert_eq!(config.inbounds[1].protocol, InboundProtocol::Dokodemo);
        let too_new = r#"{"version": {"min": "27.1"}, "inbounds": []}"#;
        assert_eq!(
            parse(too_new).err().unwrap(),
            "this config must be run on version 27.1 or higher"
        );
        let too_old = r#"{"version": {"max": "26.10.30"}, "inbounds": []}"#;
        assert_eq!(
            parse(too_old).err().unwrap(),
            "this config should be run on version 26.10.30 or lower"
        );
    }

    #[test]
    fn parses_env_section() {
        let raw = r#"{
          "env": {
            "XRAY_TEST_VAR_1": "hello",
            "XRAY_TEST_VAR_2": "world"
          },
          "inbounds": []
        }"#;
        let config = parse(raw).unwrap();
        assert_eq!(
            config.env.get("XRAY_TEST_VAR_1"),
            Some(&"hello".to_string())
        );
        assert_eq!(
            config.env.get("XRAY_TEST_VAR_2"),
            Some(&"world".to_string())
        );
        assert_eq!(get_env("XRAY_TEST_VAR_1"), Some("hello".to_string()));
    }

    #[test]
    fn custom_sockopt_accepts_unknown_entries_like_xray() {
        let sock = |entry: &str| {
            let v: Value =
                serde_json::from_str(&format!(r#"{{"customSockopt": [{entry}]}}"#)).unwrap();
            parse_sockopt(&v, "t").map(|_| ())
        };
        // Xray accepts every entry at config build; runtime applies only the
        // entries it understands.
        assert!(sock(r#"{"level": "6", "opt": "13", "value": "1"}"#).is_ok());
        assert!(sock(r#"{"type": "int", "level": "6", "value": "1"}"#).is_ok());
        assert!(sock(r#"{"type": "vector", "level": "6", "opt": "13"}"#).is_ok());
        assert!(sock(r#"{"type": "int", "system": "windows", "level": "6"}"#).is_ok());
        assert!(sock(r#"{"type": "int", "level": "6", "opt": "13", "value": "1"}"#).is_ok());
    }

    #[test]
    fn gecko_packet_sizes_are_validated() {
        use serde_json::json;
        assert_eq!(
            parse_packet_size(Some(&json!("512-1200"))),
            Ok(Some((512, 1200)))
        );
        assert_eq!(parse_packet_size(Some(&json!(700))), Ok(Some((700, 700))));
        assert_eq!(parse_packet_size(None), Ok(None));
        assert!(parse_packet_size(Some(&json!("abc"))).is_err());
        assert!(gecko_packet_size(512, 1200).is_ok());
        assert!(gecko_packet_size(0, 1200).is_err());
        assert!(gecko_packet_size(512, 3000).is_err());
        assert!(gecko_packet_size(66736, 66736).is_err());
    }

    #[test]
    fn reality_short_ids_are_required_strings() {
        let build = |ids: &str| {
            format!(
                r#"{{"inbounds": [{{"tag": "r", "port": 443, "protocol": "vless",
                "streamSettings": {{"network": "tcp", "security": "reality",
                "realitySettings": {{"dest": "www.yahoo.com:443", "serverNames": ["www.yahoo.com"],
                "privateKey": "iAIPl1iED4ujD2JWzwdm9mdyZx2EjZgqCQWPuf9HN10"{ids}}}}}}}]}}"#
            )
        };
        assert!(parse(&build("")).is_err());
        assert!(parse(&build(r#", "shortIds": []"#)).is_err());
        assert!(parse(&build(r#", "shortIds": [1234]"#)).is_err());
        assert!(parse(&build(r#", "shortIds": [null]"#)).is_err());
        assert!(parse(&build(r#", "shortIds": ["", "ab"]"#)).is_ok());
    }

    #[test]
    fn vless_user_ids_follow_xray_rules() {
        assert!(parse_user_id("").is_err());
        assert!(parse_user_id(&"a".repeat(31)).is_err());
        assert!(parse_user_id(&"a".repeat(33)).is_err());
        assert_eq!(parse_user_id("abc").unwrap(), user_id("abc"));
        let id = "b831381d-6324-4d53-ad4f-8cda48b30811";
        assert_eq!(parse_user_id(id).unwrap(), user_id(id));
        let raw = r#"{"inbounds": [{"tag": "v", "port": 443, "protocol": "vless",
            "settings": {"clients": [{"email": "x"}], "decryption": "none"}}]}"#;
        assert!(parse(raw).is_err());
        let raw = r#"{"inbounds": [{"tag": "v", "port": 443, "protocol": "vless",
            "settings": {"clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "password": "p"}],
            "decryption": "none"}}]}"#;
        let cfg = parse(raw).unwrap();
        assert_eq!(cfg.inbounds[0].users[0].id, user_id(id));
    }

    #[test]
    fn kcp_masks_come_from_finalmask_only() {
        use crate::kcp::{KcpHeaderType, KcpMask};
        let stream: Value = serde_json::from_str(
            r#"{"kcpSettings": {"seed": "x", "header": {"type": "srtp"}},
                "finalmask": {"udp": [
                  {"type": "mkcp-legacy", "settings": {"header": "dns"}},
                  {"type": "mkcp-legacy", "settings": {"value": "pw"}},
                  {"type": "mkcp-legacy"}]}}"#,
        )
        .unwrap();
        let k = parse_kcp(&stream).unwrap();
        assert_eq!(
            k.masks,
            vec![
                KcpMask::Header {
                    kind: KcpHeaderType::Dns,
                    domain: "www.baidu.com".into()
                },
                KcpMask::Aes("pw".into()),
                KcpMask::Original
            ]
        );
        let bad: Value = serde_json::from_str(
            r#"{"finalmask": {"udp": [{"type": "mkcp-legacy", "settings": {"header": "none"}}]}}"#,
        )
        .unwrap();
        assert!(parse_kcp(&bad).is_err());
    }

    #[test]
    fn strip_json_comments_matches_xray_and_borrows_strict_json() {
        let strict = r#"{"inbounds": [], "url": "https://example.com/a/*b*/"}"#;
        assert!(matches!(
            strip_json_comments(strict),
            std::borrow::Cow::Borrowed(_)
        ));

        let with_comments = r#"{
            // line comment
            # hash comment
            "inbounds": [], /* inline
            multiline */
            "outbounds": [{"protocol": "freedom", "tag": "dir//ect\"/*keep*/#1"}]
        }"#;
        let cfg = parse(with_comments).unwrap();
        assert!(cfg.inbounds.is_empty());
        let outbounds = cfg.router.outbounds.read().unwrap();
        assert_eq!(outbounds.len(), 1);
        assert!(outbounds.contains_key(r#"dir//ect"/*keep*/#1"#));
    }

    #[test]
    fn parses_scoped_fakedns_dns_server() {
        let cfg = parse(
            r#"{
                "fakedns": [{"ipPool": "198.18.0.0/15", "poolSize": 65535}],
                "dns": {
                    "servers": [
                        {"address": "fakedns", "domains": ["domain:mytest.localhost"]},
                        {"address": "127.0.0.1", "port": 5353}
                    ]
                }
            }"#,
        )
        .unwrap();
        let dns = cfg.dns.unwrap();
        assert_eq!(dns.servers.len(), 2);
        match &dns.servers[0] {
            xray_config::DnsServerConfig::Policy(p) => {
                assert_eq!(
                    p.endpoint,
                    xray_config::DnsServerEndpoint::Domain {
                        domain: "fakedns".to_owned(),
                        port: 53
                    }
                );
                assert!(!p.domains.is_empty());
            }
            other => panic!("expected fakedns policy server, got {other:?}"),
        }
    }

    #[test]
    fn parses_sniffing_geoip_private_and_rejects_bad_geodata() {
        let cfg = parse(
            r#"{
                "inbounds": [
                    {
                        "tag": "tproxy",
                        "port": 12345,
                        "protocol": "dokodemo-door",
                        "settings": {"network": "tcp"},
                        "sniffing": {
                            "enabled": true,
                            "destOverride": ["http", "tls"],
                            "ipsExcluded": ["geoip:private"]
                        }
                    },
                    {
                        "tag": "tproxy-inv",
                        "port": 12346,
                        "protocol": "dokodemo-door",
                        "settings": {"network": "tcp"},
                        "sniffing": {
                            "enabled": true,
                            "destOverride": ["http", "tls"],
                            "ipsExcluded": ["!198.51.100.0/24"]
                        }
                    }
                ]
            }"#,
        )
        .unwrap();
        let sniffing = &cfg.inbounds[0].sniffing;
        assert!(sniffing.is_ip_excluded("127.0.0.1".parse().unwrap()));
        assert!(sniffing.is_ip_excluded("192.168.1.1".parse().unwrap()));

        let inverted = &cfg.inbounds[1].sniffing;
        assert!(!inverted.is_ip_excluded("198.51.100.5".parse().unwrap()));
        assert!(inverted.is_ip_excluded("203.0.113.5".parse().unwrap()));

        assert!(parse(
            r#"{
                "inbounds": [{
                    "tag": "tproxy",
                    "port": 12345,
                    "protocol": "dokodemo-door",
                    "settings": {"network": "tcp"},
                    "sniffing": {
                        "enabled": true,
                        "domainsExcluded": ["ext:missing-file.dat:cn"]
                    }
                }]
            }"#
        )
        .is_err());
    }

    #[test]
    fn parses_xhttp_h2_params_and_validates_fields() {
        let cfg = parse(
            r#"{
                "inbounds": [{
                    "tag": "xhttp-in",
                    "port": 443,
                    "protocol": "vless",
                    "settings": {"clients": [{"id": "00000000-0000-0000-0000-000000000000"}], "decryption": "none"},
                    "streamSettings": {
                        "network": "xhttp",
                        "xhttpSettings": {
                            "path": "/x",
                            "h2Params": {
                                "MaxConcurrentStreams": 256,
                                "MaxReadFrameSize": 65536,
                                "MaxUploadBufferPerConnection": 8388608,
                                "MaxUploadBufferPerStream": 2097152,
                                "SendPingTimeout": "15s",
                                "PingTimeout": "30s",
                                "MaxHeaderListSize": 16384
                            }
                        }
                    }
                }]
            }"#,
        )
        .unwrap();
        let InboundTransport::Xhttp(xhttp) = &cfg.inbounds[0].transport else {
            panic!("expected xhttp transport");
        };
        let params = xhttp.h2_params.as_ref().expect("h2_params parsed");
        assert_eq!(params.max_concurrent_streams, Some(256));
        assert_eq!(params.max_read_frame_size, Some(65536));
        assert_eq!(params.initial_connection_window_size, Some(8_388_608));
        assert_eq!(params.initial_stream_window_size, Some(2_097_152));
        assert_eq!(
            params.keep_alive_interval,
            Some(std::time::Duration::from_secs(15))
        );
        assert_eq!(
            params.keep_alive_timeout,
            Some(std::time::Duration::from_secs(30))
        );
        assert_eq!(params.max_header_list_size, Some(16384));

        assert!(parse_h2_params(&serde_json::json!({"MaxReadFrameSize": 100})).is_err());
        assert!(parse_h2_params(&serde_json::json!("not-an-object")).is_err());
    }
}
