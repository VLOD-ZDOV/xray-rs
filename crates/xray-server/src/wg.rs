//! WireGuard outbound (e.g. Cloudflare WARP from 3x-ui) over the userspace
//! client in xray-wireguard. The device starts on first use and restarts if
//! it closes; destination domains are resolved with the system resolver.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::sync::Mutex;
use xray_proxy::wireguard::{AllowedIp, KeyMaterial};
use xray_wireguard::{Client, Config, Options, PeerConfig, TcpStream, UdpSession};

use crate::vless::{resolve_all, Host};

const DEFAULT_MTU: u16 = 1420;
// The client's defaults (16 TCP flows) are sized for one phone; a server
// relays every user's connections through one device.
const TCP_FLOWS: usize = 4096;
const PENDING_OPENS: usize = 512;
const BUSY_WARN_INTERVAL_SECS: u64 = 60;
const ENDPOINT_RESOLVE_TIMEOUT: Duration = Duration::from_secs(15);

impl std::fmt::Debug for WgOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WgOutbound")
            .field("tag", &self.tag)
            .finish_non_exhaustive()
    }
}

pub struct WgOutbound {
    tag: String,
    secret_key: KeyMaterial,
    addresses: Vec<IpAddr>,
    peers: Vec<Peer>,
    mtu: u16,
    reserved: [u8; 3],
    amnezia: Option<Arc<xray_wireguard::AmneziaConfig>>,
    prefer_v6: bool,
    sockopt: Option<Arc<crate::config::SockoptSettings>>,
    client: Mutex<Option<Client>>,
    started: Instant,
    last_busy_warn: AtomicU64,
}

struct Peer {
    public_key: KeyMaterial,
    preshared_key: Option<KeyMaterial>,
    endpoint: (String, u16),
    allowed_ips: Vec<AllowedIp>,
    keepalive: u16,
}

impl WgOutbound {
    pub fn parse(tag: &str, outbound: &Value) -> Result<Self, String> {
        let err = |m: String| format!("outbound {tag:?} (wireguard): {m}");
        let settings = outbound.get("settings").unwrap_or(outbound);
        let secret_key = KeyMaterial::parse(str_field(settings, "secretKey"))
            .map_err(|_| err("invalid secretKey".into()))?;
        let mut addresses = Vec::new();
        for raw in strings(settings.get("address")) {
            let ip = raw.split('/').next().unwrap_or_default();
            addresses.push(
                ip.parse::<IpAddr>()
                    .map_err(|_| err(format!("invalid address {raw:?}")))?,
            );
        }
        let mut peers = Vec::new();
        for peer in settings
            .get("peers")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice)
        {
            let endpoint = str_field(peer, "endpoint");
            let (host, port) = endpoint
                .rsplit_once(':')
                .ok_or_else(|| err(format!("invalid endpoint {endpoint:?}")))?;
            let port = port
                .parse::<u16>()
                .map_err(|_| err(format!("invalid endpoint {endpoint:?}")))?;
            let host = host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned();
            let mut allowed_ips = Vec::new();
            for raw in strings(peer.get("allowedIPs")) {
                allowed_ips.push(
                    raw.parse::<AllowedIp>()
                        .map_err(|_| err(format!("invalid allowedIPs entry {raw:?}")))?,
                );
            }
            if allowed_ips.is_empty() {
                allowed_ips = vec![
                    "0.0.0.0/0".parse().unwrap_or_else(|_| unreachable!()),
                    "::/0".parse().unwrap_or_else(|_| unreachable!()),
                ];
            }
            let preshared_key = match str_field(peer, "preSharedKey") {
                "" => None,
                key => {
                    Some(KeyMaterial::parse(key).map_err(|_| err("invalid preSharedKey".into()))?)
                }
            };
            peers.push(Peer {
                public_key: KeyMaterial::parse(str_field(peer, "publicKey"))
                    .map_err(|_| err("invalid publicKey".into()))?,
                preshared_key,
                endpoint: (host, port),
                allowed_ips,
                keepalive: peer
                    .get("keepAlive")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    .min(u64::from(u16::MAX)) as u16,
            });
        }
        let mut mtu = settings
            .get("mtu")
            .and_then(Value::as_u64)
            .map_or(DEFAULT_MTU, |m| m.min(u64::from(u16::MAX)) as u16);
        if !(1280..=1420).contains(&mtu) {
            crate::log::warn!("mtu {mtu} is outside 1280..1420, using {DEFAULT_MTU}");
            mtu = DEFAULT_MTU;
        }
        let reserved = parse_reserved(settings.get("reserved"))
            .ok_or_else(|| err("reserved must be 3 bytes".into()))?;
        let amnezia = parse_amnezia(settings).map_err(err)?.map(Arc::new);
        let strategy = str_field(settings, "domainStrategy").to_ascii_lowercase();
        let sockopt = crate::config::parse_sockopt(
            outbound
                .pointer("/streamSettings/sockopt")
                .unwrap_or(&Value::Null),
            &format!("outbound {tag:?}"),
        )?
        .map(Arc::new);
        let outbound = Self {
            tag: tag.to_owned(),
            secret_key,
            addresses,
            peers,
            mtu,
            reserved,
            amnezia,
            prefer_v6: strategy.contains("v6v4") || strategy.ends_with("ipv6"),
            sockopt,
            client: Mutex::new(None),
            started: Instant::now(),
            last_busy_warn: AtomicU64::new(0),
        };
        // Validate everything except endpoint resolution, which waits for first use.
        outbound
            .config(vec![
                SocketAddr::from(([192, 0, 2, 1], 1));
                outbound.peers.len()
            ])
            .validate()
            .map_err(|e| err(e.to_string()))?;
        Ok(outbound)
    }

    fn config(&self, endpoints: Vec<SocketAddr>) -> Config {
        Config {
            secret_key: self.secret_key.clone(),
            peers: self
                .peers
                .iter()
                .zip(endpoints)
                .map(|(peer, endpoint)| PeerConfig {
                    public_key: peer.public_key.clone(),
                    preshared_key: peer.preshared_key.clone(),
                    endpoint,
                    allowed_ips: peer.allowed_ips.clone(),
                    keepalive: peer.keepalive,
                })
                .collect(),
            addresses: self.addresses.clone(),
            mtu: self.mtu,
            reserved: (self.reserved != [0; 3]).then_some(self.reserved),
        }
    }

    /// Brings the tunnel up at startup, as Xray does, so the first user connection does not race
    /// the handshake. Skipped outside a runtime (config test).
    pub fn warm_up(self: Arc<Self>) {
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                if let Err(e) = self.client().await {
                    crate::log::warn!("wireguard outbound {:?}: {e}", self.tag);
                }
            });
        }
    }

    async fn client(&self) -> io::Result<Client> {
        let mut slot = self.client.lock().await;
        if let Some(client) = slot.as_ref().filter(|c| c.is_live()) {
            return Ok(client.clone());
        }
        let mut endpoints = Vec::with_capacity(self.peers.len());
        for peer in &self.peers {
            let host = match peer.endpoint.0.parse::<IpAddr>() {
                Ok(ip) => Host::Ip(ip),
                Err(_) => Host::Domain(peer.endpoint.0.clone()),
            };
            let resolved = tokio::time::timeout(
                ENDPOINT_RESOLVE_TIMEOUT,
                resolve_all(&host, peer.endpoint.1),
            )
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "wireguard endpoint resolution timed out",
                )
            })??;
            endpoints.push(resolved[0]);
        }
        let options = Options {
            reserved: self.reserved,
            amnezia: self.amnezia.clone(),
            tcp_flows: TCP_FLOWS,
            pending_opens: PENDING_OPENS,
        };
        let protector: Option<Arc<dyn xray_transport::SocketProtector>> =
            self.sockopt.as_ref().map(|s| {
                Arc::new(crate::outbound_transport::OutboundProtector::new(
                    Some(s.clone()),
                    None,
                    None,
                )) as _
            });
        let client = Client::start_with_options(self.config(endpoints), protector, options)
            .await
            .map_err(to_io)?;
        crate::log::info!("wireguard outbound {:?} started", self.tag);
        *slot = Some(client.clone());
        Ok(client)
    }

    /// Resolved addresses usable through the tunnel, in preference order.
    async fn targets(&self, host: &Host, port: u16) -> io::Result<Vec<SocketAddr>> {
        let mut addrs = resolve_all(host, port).await?;
        addrs.retain(|a| {
            self.addresses
                .iter()
                .any(|local| local.is_ipv4() == a.is_ipv4())
        });
        if self.prefer_v6 {
            addrs.sort_by_key(SocketAddr::is_ipv4);
        }
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no address family usable through wireguard",
            ));
        }
        Ok(addrs)
    }

    pub async fn connect(&self, host: &Host, port: u16) -> io::Result<TcpStream> {
        let client = self.client().await?;
        let mut last = None;
        for addr in self.targets(host, port).await? {
            match client.connect(addr).await {
                Ok(stream) => return Ok(stream),
                Err(xray_wireguard::Error::Busy) => {
                    self.warn_busy();
                    return Err(to_io(xray_wireguard::Error::Busy));
                }
                Err(e) => last = Some(to_io(e)),
            }
        }
        Err(last.unwrap_or_else(|| io::ErrorKind::NotFound.into()))
    }

    /// Running out of flows silently drops users' connections, so say so (rate-limited).
    fn warn_busy(&self) {
        let now = self.started.elapsed().as_secs() + BUSY_WARN_INTERVAL_SECS;
        let last = self.last_busy_warn.load(Ordering::Relaxed);
        if now >= last + BUSY_WARN_INTERVAL_SECS
            && self
                .last_busy_warn
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            crate::log::warn!("wireguard outbound {:?}: connection limit ({TCP_FLOWS}) reached, new connections are refused", self.tag);
        }
    }

    pub async fn open_udp(&self, addr: SocketAddr) -> io::Result<UdpSession> {
        self.client().await?.open_udp(addr).await.map_err(to_io)
    }

    pub async fn udp_target(&self, host: &Host, port: u16) -> io::Result<SocketAddr> {
        Ok(self.targets(host, port).await?[0])
    }
}

pub fn to_io(e: xray_wireguard::Error) -> io::Error {
    match e {
        xray_wireguard::Error::Io(e) => e,
        other => io::Error::other(other.to_string()),
    }
}

/// Xray takes `reserved` as `[a, b, c]`; some panels emit `"a,b,c"`.
fn parse_reserved(value: Option<&Value>) -> Option<[u8; 3]> {
    let bytes: Vec<u64> = match value {
        None | Some(Value::Null) => return Some([0; 3]),
        Some(Value::Array(items)) => items.iter().map(Value::as_u64).collect::<Option<_>>()?,
        Some(Value::String(s)) if s.is_empty() => return Some([0; 3]),
        Some(Value::String(s)) => s
            .split(',')
            .map(|p| p.trim().parse().ok())
            .collect::<Option<_>>()?,
        _ => return None,
    };
    match bytes.as_slice() {
        [] => Some([0; 3]),
        [a, b, c] => Some([
            u8::try_from(*a).ok()?,
            u8::try_from(*b).ok()?,
            u8::try_from(*c).ok()?,
        ]),
        _ => None,
    }
}

fn strings(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::String(s)) => s
            .split(',')
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty())
            .collect(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_awg_u16(src: &Value, key: &str) -> Result<Option<u16>, String> {
    let Some(v) = src.get(key) else {
        return Ok(None);
    };
    match v {
        Value::Null => Ok(None),
        Value::Number(n) => {
            let num = n
                .as_u64()
                .ok_or_else(|| format!("invalid {key}: expected unsigned integer"))?;
            u16::try_from(num)
                .map(Some)
                .map_err(|_| format!("{key} out of range"))
        }
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                Ok(None)
            } else {
                t.parse::<u16>()
                    .map(Some)
                    .map_err(|_| format!("invalid {key} value {s:?}"))
            }
        }
        _ => Err(format!("invalid {key} type")),
    }
}

fn parse_awg_header(src: &Value, key: &str) -> Result<Option<xray_wireguard::HeaderRange>, String> {
    let Some(v) = src.get(key) else {
        return Ok(None);
    };
    match v {
        Value::Null => Ok(None),
        Value::Number(n) => {
            let num = n
                .as_u64()
                .ok_or_else(|| format!("invalid {key}: expected unsigned integer"))?;
            let val = u32::try_from(num).map_err(|_| format!("{key} out of range"))?;
            Ok(Some(xray_wireguard::HeaderRange::exact(val)))
        }
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                Ok(None)
            } else {
                xray_wireguard::HeaderRange::parse(t).map(Some)
            }
        }
        _ => Err(format!("invalid {key} type")),
    }
}

fn parse_awg_trailer(src: &Value, key: &str) -> Result<Option<(u16, u16)>, String> {
    let Some(v) = src.get(key) else {
        return Ok(None);
    };
    match v {
        Value::Null => Ok(None),
        Value::Number(n) => {
            let num = n
                .as_u64()
                .ok_or_else(|| format!("invalid {key}: expected unsigned integer"))?;
            let val = u16::try_from(num).map_err(|_| format!("{key} out of range"))?;
            Ok(Some((val, val)))
        }
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                return Ok(None);
            }
            if let Some((a, b)) = t.split_once('-') {
                let min = a
                    .trim()
                    .parse::<u16>()
                    .map_err(|_| format!("invalid {key} range start in {s:?}"))?;
                let max = b
                    .trim()
                    .parse::<u16>()
                    .map_err(|_| format!("invalid {key} range end in {s:?}"))?;
                Ok(Some((min, max)))
            } else {
                let val = t
                    .parse::<u16>()
                    .map_err(|_| format!("invalid {key} value {s:?}"))?;
                Ok(Some((val, val)))
            }
        }
        Value::Object(map) => {
            let min = match map.get("min") {
                Some(Value::Number(n)) => n
                    .as_u64()
                    .and_then(|v| u16::try_from(v).ok())
                    .ok_or_else(|| format!("invalid {key}.min"))?,
                Some(_) => return Err(format!("invalid {key}.min type")),
                None => 0,
            };
            let max = match map.get("max") {
                Some(Value::Number(n)) => n
                    .as_u64()
                    .and_then(|v| u16::try_from(v).ok())
                    .ok_or_else(|| format!("invalid {key}.max"))?,
                Some(_) => return Err(format!("invalid {key}.max type")),
                None => min,
            };
            Ok(Some((min, max)))
        }
        _ => Err(format!("invalid {key} type")),
    }
}

fn parse_amnezia(settings: &Value) -> Result<Option<xray_wireguard::AmneziaConfig>, String> {
    let src = settings
        .get("amnezia")
        .filter(|v| v.is_object())
        .unwrap_or(settings);
    let mut cfg = xray_wireguard::AmneziaConfig::default();
    let mut seen = false;

    macro_rules! read_u16 {
        ($field:ident, $key:expr) => {
            if let Some(v) = parse_awg_u16(src, $key)? {
                cfg.$field = v;
                seen = true;
            }
        };
    }
    read_u16!(jc, "jc");
    read_u16!(jmin, "jmin");
    read_u16!(jmax, "jmax");
    read_u16!(s1, "s1");
    read_u16!(s2, "s2");
    read_u16!(s3, "s3");
    read_u16!(s4, "s4");

    if let Some((min, max)) =
        parse_awg_trailer(src, "t1")?.or(parse_awg_trailer(src, "handshakeTrailer")?)
    {
        cfg.t1_min = min;
        cfg.t1_max = max;
        seen = true;
    }
    if let Some(v) = parse_awg_u16(src, "trailerMin")? {
        cfg.t1_min = v;
        seen = true;
    }
    if let Some(v) = parse_awg_u16(src, "trailerMax")? {
        cfg.t1_max = v;
        seen = true;
    }
    for (key, min_dst, max_dst) in [
        ("t2", &mut cfg.t2_min, &mut cfg.t2_max),
        ("t3", &mut cfg.t3_min, &mut cfg.t3_max),
        ("t4", &mut cfg.t4_min, &mut cfg.t4_max),
    ] {
        if let Some((min, max)) = parse_awg_trailer(src, key)? {
            *min_dst = min;
            *max_dst = max;
            seen = true;
        }
    }

    macro_rules! read_hdr {
        ($field:ident, $key:expr) => {
            if let Some(v) = parse_awg_header(src, $key)? {
                cfg.$field = v;
                seen = true;
            }
        };
    }
    read_hdr!(h1, "h1");
    read_hdr!(h2, "h2");
    read_hdr!(h3, "h3");
    read_hdr!(h4, "h4");

    for (idx, key) in ["i1", "i2", "i3", "i4", "i5"].into_iter().enumerate() {
        let s = str_field(src, key).trim();
        if !s.is_empty() {
            cfg.cps_packets[idx] = Some(xray_wireguard::parse_cps_template(s)?);
            seen = true;
        }
    }

    if !seen || !cfg.is_active() {
        return Ok(None);
    }
    cfg.validate()?;
    Ok(Some(cfg))
}

fn str_field<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_panel_warp_outbound() {
        let settings = json!({
            "mtu": 1420,
            "secretKey": "cKE7LmCF61IhqqABGhvJ44jWXp8fKymcMAEVAzbDF2k=",
            "address": ["172.16.0.2/32", "2606:4700:110:8a36::1/128"],
            "workers": 2,
            "domainStrategy": "ForceIPv6v4",
            "reserved": [12, 34, 56],
            "peers": [{"publicKey": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", "allowedIPs": ["0.0.0.0/0", "::/0"], "endpoint": "engage.cloudflareclient.com:2408"}],
            "noKernelTun": false
        });
        let wg = WgOutbound::parse("warp", &settings).unwrap();
        assert_eq!(wg.reserved, [12, 34, 56]);
        assert!(wg.prefer_v6);
        assert_eq!(
            wg.peers[0].endpoint,
            ("engage.cloudflareclient.com".to_owned(), 2408)
        );
        assert_eq!(wg.addresses.len(), 2);
    }

    #[test]
    fn reserved_forms() {
        assert_eq!(parse_reserved(Some(&json!("1, 2, 3"))), Some([1, 2, 3]));
        assert_eq!(parse_reserved(None), Some([0; 3]));
        assert_eq!(parse_reserved(Some(&json!([1, 2]))), None);
        assert_eq!(parse_reserved(Some(&json!([1, 2, 300]))), None);
    }

    #[test]
    fn parses_amnezia_wg_and_plain_wg_junk_settings() {
        let awg = json!({
            "secretKey": "cKE7LmCF61IhqqABGhvJ44jWXp8fKymcMAEVAzbDF2k=",
            "address": ["10.8.0.2/32"],
            "peers": [{"publicKey": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", "endpoint": "198.51.100.2:51820"}],
            "jc": 4,
            "jmin": 40,
            "jmax": 70,
            "s1": 15,
            "s2": 20,
            "s3": 8,
            "s4": 12,
            "h1": "1000-1999",
            "h2": 2000,
            "h3": 3000,
            "h4": 4000,
            "i1": "<b 0xc0a80101><r 4>"
        });
        let parsed = WgOutbound::parse("awg", &awg).unwrap();
        let cfg = parsed.amnezia.expect("amnezia enabled");
        assert!(cfg.modifies_wire_headers());
        assert_eq!(cfg.jc, 4);
        assert_eq!(cfg.s1, 15);
        assert_eq!(
            cfg.h1,
            xray_wireguard::HeaderRange {
                min: 1000,
                max: 1999
            }
        );
        assert!(cfg.cps_packets[0].is_some());

        let wg_junk = json!({
            "secretKey": "cKE7LmCF61IhqqABGhvJ44jWXp8fKymcMAEVAzbDF2k=",
            "address": ["10.8.0.2/32"],
            "peers": [{"publicKey": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", "endpoint": "198.51.100.2:51820"}],
            "jc": 5,
            "jmin": 40,
            "jmax": 70
        });
        let parsed_junk = WgOutbound::parse("wg-junk", &wg_junk).unwrap();
        let junk_cfg = parsed_junk.amnezia.expect("junk enabled");
        assert!(junk_cfg.is_active());
        assert!(!junk_cfg.modifies_wire_headers());
    }

    #[test]
    fn parses_awg31_trailer_forms() {
        let base = |extra: Value| {
            let mut obj = json!({
                "secretKey": "cKE7LmCF61IhqqABGhvJ44jWXp8fKymcMAEVAzbDF2k=",
                "address": ["10.8.0.2/32"],
                "peers": [{"publicKey": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", "endpoint": "198.51.100.2:51820"}]
            });
            for (k, v) in extra.as_object().unwrap() {
                obj[k] = v.clone();
            }
            obj
        };
        let exact = WgOutbound::parse("warp-t1", &base(json!({"t1": 32})))
            .unwrap()
            .amnezia
            .unwrap();
        assert_eq!((exact.t1_min, exact.t1_max), (32, 32));
        assert!(!exact.modifies_wire_headers());

        let ranged = WgOutbound::parse("warp-t1r", &base(json!({"t1": "16-64"})))
            .unwrap()
            .amnezia
            .unwrap();
        assert_eq!((ranged.t1_min, ranged.t1_max), (16, 64));

        let shorthand =
            WgOutbound::parse("warp-mm", &base(json!({"trailerMin": 8, "trailerMax": 48})))
                .unwrap()
                .amnezia
                .unwrap();
        assert_eq!((shorthand.t1_min, shorthand.t1_max), (8, 48));

        assert!(WgOutbound::parse("bad", &base(json!({"t1": "64-16"}))).is_err());
    }
}
