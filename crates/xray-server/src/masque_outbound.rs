//! MASQUE client outbound (proxy/masque and transport/masque).
//! Implements RFC 9484 (CONNECT-IP) over HTTP/2 and HTTP/3 with userspace smoltcp stack.

use std::collections::HashMap;
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes, BytesMut};
use http::{Method, Request, StatusCode};
use serde_json::Value;
use tokio::sync::{mpsc, Mutex};
use xray_transport::masque::{
    dial_h2, dial_h3, IpPrefix as MasqueIpPrefix, MasqueH2Config, MasqueH3Config, MasqueRequest,
    MasqueTunnel, MasqueWarp, H2_KEEP_ALIVE, INITIAL_PACKET_SIZE, QUIC_IDLE_TIMEOUT,
    QUIC_KEEP_ALIVE,
};
use xray_transport::stream::{H3QuicConfig, H3QuicVersion};
use xray_transport::{ConnectorConfig, TlsClientConfig, TlsConnector};
use xray_wireguard::{Client, Ip, Packet, TcpStream, UdpSession};
use zeroize::Zeroizing;

use crate::masque_capsule::{
    decode_address_assign_value, decode_datagram_value, encode_datagram_capsule, first_assigned_ip,
    read_capsule, CAPSULE_ADDRESS_ASSIGN, CAPSULE_DATAGRAM,
};
use crate::masque_inbound::H2StreamReader;
use crate::outbound_transport::TransportStreamWrapper;
use crate::vless::{resolve_all, Host};

const ESTABLISH_TIMEOUT: Duration = Duration::from_secs(10);
const WARP_CONNECTION_ID_LEN: u8 = 20;

#[derive(Debug, Clone, Default)]
pub struct MasqueXmux {
    pub max_connections: usize,
    pub c_max_reuse_times: u32,
    pub h_max_request_times: u32,
    pub h_max_reusable_secs: u64,
    pub keepalive_period: Option<Duration>,
}

#[derive(Debug)]
struct PooledTunnel {
    client: Client,
    created_at: Instant,
    uses: u32,
}

#[derive(Debug, Default)]
struct MasquePool {
    tunnels: Vec<PooledTunnel>,
    next: usize,
}

#[derive(Debug)]
pub struct MasqueOutbound {
    pub tag: String,
    pub address: String,
    pub port: u16,
    pub path: String,
    pub host: String,
    pub headers: HashMap<String, String>,
    pub tls_config: TlsClientConfig,
    pub alpn: Vec<String>,
    pub remote_dns: Vec<SocketAddr>,
    pub warp: Option<MasqueWarp>,
    pub xmux: MasqueXmux,
    pool: Mutex<MasquePool>,
}

fn is_netip_addr(text: &str) -> bool {
    if text.parse::<IpAddr>().is_ok() {
        return true;
    }
    // Go's netip.ParseAddr accepts scoped IPv6 (`fe80::1%en0`).
    text.split_once('%')
        .is_some_and(|(addr, zone)| !zone.is_empty() && addr.parse::<std::net::Ipv6Addr>().is_ok())
}

/// Xray parses `https://{host}` and requires the URL's host to be exactly the
/// configured string; a bracketed host must be IPv6 and a port must be numeric.
/// Non-ASCII names are accepted by Go's `url.Parse`.
fn validate_host(host: &str) -> Result<(), String> {
    if host.contains('@') {
        return Err(format!("invalid \"host\": {host}"));
    }
    if !host.is_ascii() {
        return Ok(());
    }
    let parsed = format!("https://{host}").parse::<http::Uri>();
    match parsed {
        Ok(uri)
            if uri
                .authority()
                .is_some_and(|authority| authority.as_str() == host) => {}
        _ => return Err(format!("invalid \"host\": {host}")),
    }
    if let Some(rest) = host.strip_prefix('[') {
        let Some((inner, rest)) = rest.split_once(']') else {
            return Err(format!("invalid \"host\": {host}"));
        };
        if inner.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(format!("invalid \"host\": {host}"));
        }
        return match rest.strip_prefix(':') {
            None if rest.is_empty() => Ok(()),
            // Go's url.Parse accepts any port text here.
            Some(_) => Ok(()),
            _ => Err(format!("invalid \"host\": {host}")),
        };
    }
    match host.matches(':').count() {
        0 => Ok(()),
        1 => {
            let port = host.rsplit_once(':').map(|(_, port)| port).unwrap_or("");
            if valid_port(port) {
                Ok(())
            } else {
                Err(format!("invalid \"host\": {host}"))
            }
        }
        _ => Err(format!("invalid \"host\": {host}")),
    }
}

fn valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok()
}

fn is_int32_range(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Number(number) => number
            .as_i64()
            .is_some_and(|value| i32::try_from(value).is_ok()),
        serde_json::Value::String(text) => crate::routing::parse_range_string(text).is_some(),
        _ => false,
    }
}

impl MasqueOutbound {
    pub fn parse(tag: &str, outbound: &Value) -> Result<Self, String> {
        let err = |m: &str| m.to_string();
        let settings = outbound.get("settings").unwrap_or(&Value::Null);

        let address = settings
            .get("address")
            .and_then(Value::as_str)
            .ok_or_else(|| err("MASQUE: \"address\" is not set"))?
            .to_owned();
        let port = match settings.get("port").and_then(Value::as_u64) {
            Some(p) if p > 0 && p <= u64::from(u16::MAX) => p as u16,
            Some(p) if p > u64::from(u16::MAX) => {
                return Err(format!("MASQUE: invalid \"port\" {p}"))
            }
            _ => return Err(err("MASQUE: \"port\" is not set")),
        };

        let remote_dns_raw = match settings.get("remoteDNS") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => items
                .iter()
                .map(|item| {
                    item.as_str()
                        .ok_or_else(|| "MASQUE: \"remoteDNS\" must hold strings".to_string())
                })
                .collect::<Result<Vec<_>, _>>()?,
            Some(_) => return Err("MASQUE: \"remoteDNS\" must be an array".into()),
        };
        let mut remote_dns = Vec::with_capacity(remote_dns_raw.len());
        for server in &remote_dns_raw {
            if !is_netip_addr(server) {
                return Err(format!("MASQUE: invalid \"remoteDNS\" {server}"));
            }
            if let Ok(ip) = server.split('%').next().unwrap_or(server).parse::<IpAddr>() {
                remote_dns.push(SocketAddr::new(ip, 53));
            }
        }

        let stream = outbound.get("streamSettings").unwrap_or(&Value::Null);
        let network = stream
            .get("method")
            .or_else(|| stream.get("network"))
            .or_else(|| stream.get("transport"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if !network.eq_ignore_ascii_case("masque") {
            return Err("the masque transport can only be used by the masque outbound".into());
        }
        let security = stream.get("security").and_then(Value::as_str).unwrap_or("");
        if !security.eq_ignore_ascii_case("tls") {
            return Err("MASQUE requires \"security\": \"tls\"".into());
        }

        let tls_val = stream.get("tlsSettings").unwrap_or(&Value::Null);
        let host = match address.parse::<IpAddr>() {
            Ok(ip) => Host::Ip(ip),
            Err(_) => Host::Domain(address.clone()),
        };
        let tls_config = match crate::outbound_transport::parse_tls(tls_val, &host)? {
            ConnectorConfig::Tls(cfg) => cfg,
            _ => return Err("MASQUE requires TLS".to_string()),
        };
        let alpn = tls_config.alpn.clone();

        let masque_settings = match stream.get("masqueSettings") {
            None | Some(Value::Null) => &Value::Null,
            Some(settings) if settings.is_object() => settings,
            Some(_) => return Err("masqueSettings must be an object".into()),
        };

        let mut xmux = MasqueXmux::default();
        if let Some(xmux_val) = masque_settings.get("xmux").filter(|value| !value.is_null()) {
            let Some(xmux_obj) = xmux_val.as_object() else {
                return Err("masqueSettings.xmux must be an object".into());
            };
            for key in [
                "maxConnections",
                "maxConcurrency",
                "cMaxReuseTimes",
                "hMaxRequestTimes",
                "hMaxReusableSecs",
            ] {
                if let Some(value) = xmux_obj.get(key).filter(|value| !value.is_null()) {
                    if !is_int32_range(value) {
                        return Err(format!("invalid integer range in xmux.{key}"));
                    }
                }
            }
            if xmux_obj.get("maxConnections").is_some_and(|v| !v.is_null())
                && xmux_obj.get("maxConcurrency").is_some_and(|v| !v.is_null())
            {
                return Err(
                    "xmux: maxConnections cannot be specified together with maxConcurrency".into(),
                );
            }
            if let Some(keepalive) = xmux_obj.get("keepalive").filter(|value| !value.is_null()) {
                if !keepalive.is_boolean() {
                    return Err("xmux.keepalive must be a boolean".into());
                }
            }
        }

        let warp_present = masque_settings.get("warp").is_some_and(|w| !w.is_null());
        let xmux_present = masque_settings.get("xmux").is_some_and(|x| !x.is_null());
        let mut warp_cfg: Option<MasqueWarp> = None;
        let mut default_warp_host = String::new();
        let mut default_warp_path = String::new();
        if warp_present || xmux_present {
            let mut synth_masque = serde_json::Map::new();
            if let Some(w) = masque_settings.get("warp").filter(|v| !v.is_null()) {
                synth_masque.insert("warp".to_owned(), w.clone());
            }
            if let Some(x) = masque_settings.get("xmux").filter(|v| !v.is_null()) {
                let mut x_clean = x.clone();
                if let Some(obj) = x_clean.as_object_mut() {
                    // `xray-config` rejects unsupported boolean alias `keepalive` unless mapped.
                    if let Some(ka) = obj.remove("keepalive") {
                        if ka == Value::Bool(true) && !obj.contains_key("hKeepAlivePeriod") {
                            obj.insert("hKeepAlivePeriod".to_owned(), Value::from(45));
                        }
                    }
                }
                synth_masque.insert("xmux".to_owned(), x_clean);
            }
            let synth = serde_json::json!({
                "outbounds": [{
                    "protocol": "masque",
                    "settings": { "address": address, "port": port },
                    "streamSettings": {
                        "network": "masque",
                        "security": "tls",
                        "tlsSettings": {
                            "serverName": tls_config.server_name,
                            "alpn": alpn,
                        },
                        "masqueSettings": Value::Object(synth_masque),
                    }
                }]
            });
            let parsed = xray_config::parse_xray_json(&synth.to_string()).map_err(|e| {
                let msgs: Vec<String> = e.diagnostics.iter().map(|d| d.message.clone()).collect();
                if msgs.is_empty() {
                    "invalid masqueSettings".to_owned()
                } else {
                    msgs.join("; ")
                }
            })?;
            if let xray_config::StreamTransport::Masque(ms) =
                &parsed.config.outbounds[0].stream.transport
            {
                if let Some(w) = &ms.warp {
                    warp_cfg = Some(MasqueWarp {
                        private_key: w.private_key.clone(),
                        public_key: w.public_key.clone(),
                        addresses: w
                            .addresses
                            .iter()
                            .map(|&(addr, prefix)| MasqueIpPrefix::new(addr, prefix))
                            .collect(),
                    });
                    default_warp_host = ms.host.clone();
                    default_warp_path = ms.path.clone();
                }
                let mc = ms.xmux.max_connections.to.max(0) as usize;
                let mconc = ms.xmux.max_concurrency.to.max(0) as usize;
                xmux.max_connections = mc.max(mconc);
                xmux.c_max_reuse_times = ms.xmux.c_max_reuse_times.to.max(0) as u32;
                xmux.h_max_request_times = ms.xmux.h_max_request_times.to.max(0) as u32;
                xmux.h_max_reusable_secs = ms.xmux.h_max_reusable_secs.to.max(0) as u64;
                if ms.xmux.h_keep_alive_period_secs > 0 {
                    xmux.keepalive_period =
                        Some(Duration::from_secs(ms.xmux.h_keep_alive_period_secs as u64));
                }
            }
        }
        let path = match masque_settings.get("path") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(path)) => path.clone(),
            Some(_) => return Err("masqueSettings.path must be a string".into()),
        };
        let path = if path.is_empty() && !default_warp_path.is_empty() {
            default_warp_path
        } else {
            crate::masque_capsule::normalize_path(&path)?
        };
        let host_override = match masque_settings.get("host") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(host)) => host.clone(),
            Some(_) => return Err("masqueSettings.host must be a string".into()),
        };
        let host_override = if host_override.is_empty() && !default_warp_host.is_empty() {
            default_warp_host
        } else {
            host_override
        };
        if !host_override.is_empty() {
            validate_host(&host_override)?;
        }

        let user = match masque_settings.get("user") {
            None | Some(Value::Null) => "",
            Some(Value::String(user)) => user.as_str(),
            Some(_) => return Err("masqueSettings.user must be a string".into()),
        };
        let pass = match masque_settings.get("pass") {
            None | Some(Value::Null) => "",
            Some(Value::String(pass)) => pass.as_str(),
            Some(_) => return Err("masqueSettings.pass must be a string".into()),
        };
        let has_creds = !user.is_empty() || !pass.is_empty();
        if has_creds && warp_cfg.is_some() {
            return Err(r#""user" and "pass" can't be used with "warp""#.into());
        }
        let mut headers = HashMap::new();
        let headers_value = match masque_settings.get("headers") {
            None | Some(Value::Null) => None,
            Some(Value::Object(headers)) => Some(headers),
            Some(_) => return Err("masqueSettings.headers must be an object".into()),
        };
        if let Some(hdr_obj) = headers_value {
            for (k, v) in hdr_obj {
                if http::header::HeaderName::try_from(k.as_str()).is_err() {
                    return Err(format!("invalid header in \"headers\": {k:?}"));
                }
                if let Some(s) = v.as_str() {
                    if http::header::HeaderValue::try_from(s).is_err() {
                        return Err(format!("invalid header in \"headers\": {k:?}"));
                    }
                    match k.to_ascii_lowercase().as_str() {
                        "host" | "capsule-protocol" => {
                            return Err(format!("\"headers\" can't contain \"{k}\""));
                        }
                        "authorization" if has_creds => {
                            return Err(format!(
                                "\"headers\" can't contain \"{k}\" when \"user\" or \"pass\" is set"
                            ));
                        }
                        _ => {}
                    }
                    headers.insert(k.clone(), s.to_owned());
                } else if !v.is_null() {
                    return Err(format!("masqueSettings.headers[{k:?}] must be a string"));
                }
            }
        }
        if has_creds {
            if user.contains(':') {
                return Err(format!("invalid \"user\": {user}"));
            }
            use base64::Engine;
            let cred = format!("{user}:{pass}");
            let b64 = base64::engine::general_purpose::STANDARD.encode(cred.as_bytes());
            headers.insert("Authorization".to_string(), format!("Basic {b64}"));
        }

        Ok(Self {
            tag: tag.to_owned(),
            address,
            port,
            path,
            host: host_override,
            headers,
            tls_config,
            alpn,
            remote_dns,
            warp: warp_cfg,
            xmux,
            pool: Mutex::new(MasquePool::default()),
        })
    }

    async fn resolve_target(&self, host: &Host, port: u16) -> io::Result<SocketAddr> {
        let addrs = match host {
            Host::Domain(domain) if !self.remote_dns.is_empty() => {
                resolve_via_remote_dns(&self.remote_dns, domain, port).await?
            }
            _ => resolve_all(host, port).await?,
        };
        addrs
            .into_iter()
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "could not resolve host"))
    }

    pub async fn connect(&self, host: &Host, port: u16) -> io::Result<TcpStream> {
        let client = self.get_client().await?;
        let target = self.resolve_target(host, port).await?;
        client.connect(target).await.map_err(crate::wg::to_io)
    }

    pub async fn open_udp(&self, target: SocketAddr) -> io::Result<UdpSession> {
        let client = self.get_client().await?;
        client.open_udp(target).await.map_err(crate::wg::to_io)
    }

    pub async fn udp_target(&self, host: &Host, port: u16) -> io::Result<SocketAddr> {
        self.resolve_target(host, port).await
    }

    pub async fn send_to(&self, bytes: &[u8], target: SocketAddr) -> io::Result<()> {
        let session = self.open_udp(target).await?;
        session.send(bytes).await.map_err(crate::wg::to_io)
    }

    /// Xray's `authority()`: the host override, else the server name with
    /// IPv6 literals bracketed and the port left out for 443.
    fn authority(&self) -> String {
        if !self.host.is_empty() {
            return self.host.clone();
        }
        let name = self.tls_config.server_name.trim_matches(['[', ']']);
        let v6 = name.parse::<std::net::Ipv6Addr>().is_ok();
        match (self.port, v6) {
            (443, false) => name.to_owned(),
            (443, true) => format!("[{name}]"),
            (port, false) => format!("{name}:{port}"),
            (port, true) => format!("[{name}]:{port}"),
        }
    }

    async fn get_client(&self) -> io::Result<Client> {
        let max_conns = self.xmux.max_connections.max(1);
        let reuse_limit = match (self.xmux.c_max_reuse_times, self.xmux.h_max_request_times) {
            (0, 0) => None,
            (a, 0) | (0, a) => Some(a),
            (a, b) => Some(a.min(b)),
        };
        let max_age = (self.xmux.h_max_reusable_secs > 0)
            .then(|| Duration::from_secs(self.xmux.h_max_reusable_secs));

        let mut guard = self.pool.lock().await;
        let now = Instant::now();
        guard.tunnels.retain(|t| {
            t.client.is_live()
                && max_age.is_none_or(|age| now.duration_since(t.created_at) < age)
                && reuse_limit.is_none_or(|limit| t.uses < limit)
        });

        if guard.tunnels.len() >= max_conns {
            let idx = guard.next % guard.tunnels.len();
            guard.next = (idx + 1) % guard.tunnels.len();
            guard.tunnels[idx].uses = guard.tunnels[idx].uses.saturating_add(1);
            return Ok(guard.tunnels[idx].client.clone());
        }
        drop(guard);

        let use_h2 =
            self.alpn.contains(&"h2".to_string()) && !self.alpn.contains(&"h3".to_string());
        let start = async {
            if let Some(ref warp) = self.warp {
                self.start_warp_client(warp, use_h2).await
            } else if use_h2 {
                self.start_h2_client().await
            } else {
                self.start_h3_client().await
            }
        };
        let client = tokio::time::timeout(ESTABLISH_TIMEOUT, start)
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "MASQUE connection timed out")
            })??;

        let mut guard = self.pool.lock().await;
        guard.tunnels.push(PooledTunnel {
            client: client.clone(),
            created_at: Instant::now(),
            uses: 1,
        });
        Ok(client)
    }

    async fn start_warp_client(&self, warp: &MasqueWarp, use_h2: bool) -> io::Result<Client> {
        let host = match self.address.parse::<IpAddr>() {
            Ok(ip) => Host::Ip(ip),
            Err(_) => Host::Domain(self.address.clone()),
        };
        let addrs = resolve_all(&host, self.port).await?;
        let target_addr = addrs.into_iter().next().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "could not resolve server address")
        })?;
        let connector = TlsConnector::system().map_err(io::Error::other)?;
        let req_headers: Vec<(String, Zeroizing<String>)> = self
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), Zeroizing::new(v.clone())))
            .collect();
        let request = MasqueRequest {
            host: self.host.clone(),
            path: self.path.clone(),
            headers: req_headers,
        };
        let tunnel = if use_h2 {
            let tcp = tokio::net::TcpStream::connect(target_addr).await?;
            let warp_tls = warp.tls().map_err(io::Error::other)?;
            let mut tls_cfg = self.tls_config.clone();
            tls_cfg.alpn = vec!["h2".to_owned()];
            let (mut stream, _) = connector
                .connect_warp_stream(Box::new(TransportStreamWrapper(tcp)), &tls_cfg, &warp_tls)
                .await
                .map_err(io::Error::other)?;
            stream.release_record_alignment();
            dial_h2(
                stream,
                MasqueH2Config {
                    authority: self.authority(),
                    request,
                    keep_alive: self.xmux.keepalive_period.or(Some(H2_KEEP_ALIVE)),
                    warp: Some(warp.addresses.clone()),
                },
            )
            .await
            .map_err(io::Error::other)?
        } else {
            let quic = H3QuicConfig {
                version: H3QuicVersion::V1,
                initial_packet_size: Some(INITIAL_PACKET_SIZE),
                max_idle_timeout: QUIC_IDLE_TIMEOUT,
                keep_alive_interval: self.xmux.keepalive_period.or(Some(QUIC_KEEP_ALIVE)),
                connection_id_len: Some(WARP_CONNECTION_ID_LEN),
                ..H3QuicConfig::default()
            };
            dial_h3(
                MasqueH3Config {
                    remote_addr: target_addr,
                    tls: self.tls_config.clone(),
                    socket_protector: None,
                    quic,
                    authority: self.authority(),
                    request,
                    warp: Some(warp.clone()),
                    realm: None,
                    network_changes: None,
                },
                &connector,
            )
            .await
            .map_err(io::Error::other)?
        };
        bridge_masque_tunnel(&self.tag, tunnel, &warp.addresses).await
    }

    async fn start_h2_client(&self) -> io::Result<Client> {
        let host = match self.address.parse::<IpAddr>() {
            Ok(ip) => Host::Ip(ip),
            Err(_) => Host::Domain(self.address.clone()),
        };
        let addrs = resolve_all(&host, self.port).await?;
        let target_addr = addrs.into_iter().next().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "could not resolve server address")
        })?;

        let tcp = tokio::net::TcpStream::connect(target_addr).await?;
        let connector = TlsConnector::system().map_err(io::Error::other)?;
        let mut tls_config = self.tls_config.clone();
        tls_config.alpn = vec!["h2".to_string()];
        let rustls_cfg = connector
            .client_config_for(&tls_config)
            .map_err(io::Error::other)?;

        let server_name = self.tls_config.server_name.clone();
        let pki_server_name = rustls::pki_types::ServerName::try_from(server_name.clone())
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid server name: {e}"),
                )
            })?;

        let tls_stream = tokio_rustls::TlsConnector::from(rustls_cfg)
            .connect(pki_server_name, tcp)
            .await?;

        let (mut h2_client, h2_driver) = h2::client::Builder::new()
            .handshake(tls_stream)
            .await
            .map_err(io::Error::other)?;

        tokio::spawn(async move {
            let _ = h2_driver.await;
        });

        let mut req_builder = Request::builder()
            .method(Method::CONNECT)
            .uri(format!("https://{}{}", self.authority(), self.path))
            .header("Capsule-Protocol", "?1")
            .header("User-Agent", "Go-http-client/2.0")
            .extension(h2::ext::Protocol::from("connect-ip"));

        for (k, v) in &self.headers {
            req_builder = req_builder.header(k, v);
        }

        let req = req_builder.body(()).map_err(io::Error::other)?;
        let (response_fut, mut send_stream) = h2_client
            .send_request(req, false)
            .map_err(io::Error::other)?;
        let response = response_fut.await.map_err(io::Error::other)?;

        if response.status() != StatusCode::OK {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("MASQUE server returned status {}", response.status()),
            ));
        }

        let recv_stream = response.into_body();
        let mut reader = H2StreamReader::new(recv_stream);

        // Read initial ADDRESS_ASSIGN capsule
        let first_cap = read_capsule(&mut reader).await?;
        if first_cap.capsule_type != CAPSULE_ADDRESS_ASSIGN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "expected ADDRESS_ASSIGN capsule, got {}",
                    first_cap.capsule_type
                ),
            ));
        }
        let assignments = decode_address_assign_value(&first_cap.value)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let assigned_ip = first_assigned_ip(&assignments).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "no address assigned by server")
        })?;

        let (to_tunnel_tx, mut to_tunnel_rx) = mpsc::channel::<Packet<Ip>>(128);
        let (from_tunnel_tx, from_tunnel_rx) = mpsc::channel::<Packet<Ip>>(128);

        let client = Client::start_raw(vec![assigned_ip], 1420, to_tunnel_tx, from_tunnel_rx)
            .await
            .map_err(|e| io::Error::other(format!("failed to start userspace stack: {e:?}")))?;

        let reader_f_tx = from_tunnel_tx;
        tokio::spawn(async move {
            while let Ok(cap) = read_capsule(&mut reader).await {
                if cap.capsule_type == CAPSULE_DATAGRAM {
                    if let Some(pkt_data) = decode_datagram_value(&cap.value) {
                        if let Ok(pkt) = Packet::from_bytes(BytesMut::from(pkt_data)).try_into_ip()
                        {
                            if reader_f_tx.send(pkt).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });

        tokio::spawn(async move {
            while let Some(packet) = to_tunnel_rx.recv().await {
                let cap = encode_datagram_capsule(packet.into_bytes().as_ref());
                let data = Bytes::from(cap);
                send_stream.reserve_capacity(data.len());
                while send_stream.capacity() < data.len() {
                    if poll_fn(|cx| send_stream.poll_capacity(cx)).await.is_none() {
                        return;
                    }
                }
                if send_stream.send_data(data, false).is_err() {
                    break;
                }
            }
        });

        crate::log::info!(
            "MASQUE outbound {} connected over h2, assigned IP {}",
            self.tag,
            assigned_ip
        );
        Ok(client)
    }

    async fn start_h3_client(&self) -> io::Result<Client> {
        let host = match self.address.parse::<IpAddr>() {
            Ok(ip) => Host::Ip(ip),
            Err(_) => Host::Domain(self.address.clone()),
        };
        let addrs = resolve_all(&host, self.port).await?;
        let target_addr = addrs.into_iter().next().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "could not resolve server address")
        })?;

        let connector = TlsConnector::system().map_err(io::Error::other)?;
        let rustls_cfg = connector
            .quic_client_config_for(&self.tls_config, b"h3")
            .map_err(io::Error::other)?;
        let quic_client_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg)
            .map_err(|e| io::Error::other(format!("quic client tls: {e}")))?;

        let server_name = self.tls_config.server_name.clone();

        let mut transport_cfg = quinn::TransportConfig::default();
        transport_cfg.datagram_receive_buffer_size(Some(1024 * 1024));
        transport_cfg.datagram_send_buffer_size(1024 * 1024);

        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_client_crypto));
        client_cfg.transport_config(Arc::new(transport_cfg));

        let bind_addr: SocketAddr = if target_addr.is_ipv4() {
            SocketAddr::from(([0, 0, 0, 0], 0))
        } else {
            SocketAddr::from(([0u16; 8], 0))
        };
        let mut endpoint = quinn::Endpoint::client(bind_addr)?;
        endpoint.set_default_client_config(client_cfg);

        let connection = endpoint
            .connect(target_addr, &server_name)
            .map_err(io::Error::other)?
            .await
            .map_err(io::Error::other)?;

        let mut h3_builder = h3::client::builder();
        h3_builder.enable_extended_connect(true);
        h3_builder.enable_datagram(true);

        let (mut driver, mut send_request) = h3_builder
            .build::<_, _, Bytes>(h3_quinn::Connection::new(connection.clone()))
            .await
            .map_err(io::Error::other)?;

        tokio::spawn(async move {
            let _ = poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let mut req_builder = Request::builder()
            .method(Method::CONNECT)
            .uri(format!("https://{}{}", self.authority(), self.path))
            .header("Capsule-Protocol", "?1")
            .header("User-Agent", "Go-http-client/2.0")
            .extension(h2::ext::Protocol::from("connect-ip"));

        for (k, v) in &self.headers {
            req_builder = req_builder.header(k, v);
        }

        let req = req_builder.body(()).map_err(io::Error::other)?;
        let mut stream = send_request
            .send_request(req)
            .await
            .map_err(io::Error::other)?;
        let response = stream.recv_response().await.map_err(io::Error::other)?;

        if response.status() != StatusCode::OK {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("MASQUE server returned status {}", response.status()),
            ));
        }

        let stream_id = stream.id();
        let quarter_stream_id = stream_id.into_inner() / 4;

        // Read until the first capsule is complete
        let mut initial_data = BytesMut::new();
        loop {
            if let Some((_, o1)) = crate::masque_capsule::decode_varint(&initial_data) {
                if let Some((len, o2)) = crate::masque_capsule::decode_varint(&initial_data[o1..]) {
                    if len > 65536 * 2 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "capsule exceeds maximum allowed length",
                        ));
                    }
                    if initial_data.len() as u64 >= (o1 + o2) as u64 + len {
                        break;
                    }
                }
            }
            match stream.recv_data().await.map_err(io::Error::other)? {
                Some(mut chunk) => {
                    let bytes = chunk.copy_to_bytes(chunk.remaining());
                    initial_data.extend_from_slice(&bytes);
                }
                None => return Err(io::ErrorKind::UnexpectedEof.into()),
            }
        }

        let mut cursor = io::Cursor::new(initial_data);
        let first_cap = read_capsule(&mut cursor).await?;
        if first_cap.capsule_type != CAPSULE_ADDRESS_ASSIGN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "expected ADDRESS_ASSIGN capsule, got {}",
                    first_cap.capsule_type
                ),
            ));
        }
        let assignments = decode_address_assign_value(&first_cap.value)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let assigned_ip = first_assigned_ip(&assignments).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "no address assigned by server")
        })?;

        let (to_tunnel_tx, mut to_tunnel_rx) = mpsc::channel::<Packet<Ip>>(128);
        let (from_tunnel_tx, from_tunnel_rx) = mpsc::channel::<Packet<Ip>>(128);

        let client = Client::start_raw(vec![assigned_ip], 1420, to_tunnel_tx, from_tunnel_rx)
            .await
            .map_err(|e| io::Error::other(format!("failed to start userspace stack: {e:?}")))?;

        let dgram_conn_read = connection.clone();
        let reader_f_tx = from_tunnel_tx;

        tokio::spawn(async move {
            while let Ok(dgram) = dgram_conn_read.read_datagram().await {
                if let Some((qid, offset1)) = crate::masque_capsule::decode_varint(&dgram) {
                    if qid == quarter_stream_id {
                        let rest = &dgram[offset1..];
                        if let Some((cid, offset2)) = crate::masque_capsule::decode_varint(rest) {
                            if cid == 0 {
                                let pkt_data = &rest[offset2..];
                                if let Ok(pkt) =
                                    Packet::from_bytes(BytesMut::from(pkt_data)).try_into_ip()
                                {
                                    if reader_f_tx.send(pkt).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });

        let dgram_conn_write = connection.clone();
        tokio::spawn(async move {
            let mut prefix = Vec::new();
            crate::masque_capsule::encode_varint(quarter_stream_id, &mut prefix);
            crate::masque_capsule::encode_varint(0, &mut prefix); // Context ID = 0

            while let Some(packet) = to_tunnel_rx.recv().await {
                let payload = packet.into_bytes();
                let mut dgram = Vec::with_capacity(prefix.len() + payload.len());
                dgram.extend_from_slice(&prefix);
                dgram.extend_from_slice(payload.as_ref());
                if dgram_conn_write.send_datagram(Bytes::from(dgram)).is_err() {
                    break;
                }
            }
        });

        crate::log::info!(
            "MASQUE outbound {} connected over h3, assigned IP {}",
            self.tag,
            assigned_ip
        );
        Ok(client)
    }
}

fn build_dns_query(id: u16, domain: &str, qtype: u16) -> io::Result<Vec<u8>> {
    let mut pkt = Vec::with_capacity(32 + domain.len());
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&[0; 6]);
    for label in domain
        .trim_end_matches('.')
        .split('.')
        .filter(|s| !s.is_empty())
    {
        if label.len() > 63 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS label exceeds 63 bytes",
            ));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
    Ok(pkt)
}

fn skip_dns_name(pkt: &[u8], mut offset: usize) -> Option<usize> {
    let mut hops = 0usize;
    loop {
        if offset >= pkt.len() || hops > 64 {
            return None;
        }
        let b = pkt[offset];
        if b == 0 {
            return Some(offset + 1);
        }
        if b & 0xC0 == 0xC0 {
            return (offset + 2 <= pkt.len()).then_some(offset + 2);
        }
        offset += 1 + usize::from(b);
        hops += 1;
    }
}

fn parse_dns_ip_answers(pkt: &[u8], expected_id: u16, port: u16) -> Vec<SocketAddr> {
    if pkt.len() < 12 || u16::from_be_bytes([pkt[0], pkt[1]]) != expected_id {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut off = 12;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(pkt, off) else {
            return Vec::new();
        };
        off = next + 4;
        if off > pkt.len() {
            return Vec::new();
        }
    }
    let mut addrs = Vec::new();
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(pkt, off) else {
            break;
        };
        off = next;
        if off + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let rclass = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
        let rdlen = usize::from(u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]));
        off += 10;
        if off + rdlen > pkt.len() {
            break;
        }
        if rclass == 1 && rtype == 1 && rdlen == 4 {
            let ip = std::net::Ipv4Addr::new(pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]);
            addrs.push(SocketAddr::new(IpAddr::V4(ip), port));
        } else if rclass == 1 && rtype == 28 && rdlen == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&pkt[off..off + 16]);
            addrs.push(SocketAddr::new(
                IpAddr::V6(std::net::Ipv6Addr::from(octets)),
                port,
            ));
        }
        off += rdlen;
    }
    addrs
}

async fn resolve_via_remote_dns(
    servers: &[SocketAddr],
    domain: &str,
    port: u16,
) -> io::Result<Vec<SocketAddr>> {
    let mut last_err = io::Error::new(io::ErrorKind::NotFound, "could not resolve host");
    for &server in servers {
        let bind_addr: SocketAddr = if server.is_ipv4() {
            ([0, 0, 0, 0], 0).into()
        } else {
            ([0u16; 8], 0).into()
        };
        let Ok(sock) = tokio::net::UdpSocket::bind(bind_addr).await else {
            continue;
        };
        if sock.connect(server).await.is_err() {
            continue;
        }
        for (idx, qtype) in [(0u16, 1u16), (1u16, 28u16)] {
            let id = 0x5100u16.wrapping_add(idx);
            let Ok(query) = build_dns_query(id, domain, qtype) else {
                continue;
            };
            if sock.send(&query).await.is_err() {
                continue;
            }
            let mut buf = [0u8; 1024];
            match tokio::time::timeout(std::time::Duration::from_secs(3), sock.recv(&mut buf)).await
            {
                Ok(Ok(n)) => {
                    let addrs = parse_dns_ip_answers(&buf[..n], id, port);
                    if !addrs.is_empty() {
                        return Ok(addrs);
                    }
                }
                Ok(Err(e)) => last_err = e,
                Err(_) => {
                    last_err = io::Error::new(io::ErrorKind::TimedOut, "remoteDNS query timed out")
                }
            }
        }
    }
    Err(last_err)
}

async fn bridge_masque_tunnel(
    tag: &str,
    tunnel: MasqueTunnel,
    fallback_addrs: &[MasqueIpPrefix],
) -> io::Result<Client> {
    let tunnel = Arc::new(tunnel);
    let mut local_ips = tunnel.local_addrs().to_vec();
    if local_ips.is_empty() {
        local_ips = fallback_addrs.iter().map(|p| p.addr).collect();
    }
    let assigned_ip = local_ips
        .iter()
        .find(|ip| ip.is_ipv4())
        .or_else(|| local_ips.first())
        .copied()
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "no address assigned for WARP")
        })?;
    let mtu = tunnel.max_packet_size().max(1280);
    let (to_tunnel_tx, mut to_tunnel_rx) = mpsc::channel::<Packet<Ip>>(128);
    let (from_tunnel_tx, from_tunnel_rx) = mpsc::channel::<Packet<Ip>>(128);
    let mtu_u16 = u16::try_from(mtu).unwrap_or(u16::MAX);
    let client = Client::start_raw(vec![assigned_ip], mtu_u16, to_tunnel_tx, from_tunnel_rx)
        .await
        .map_err(|e| io::Error::other(format!("failed to start userspace stack: {e:?}")))?;

    let t_read = Arc::clone(&tunnel);
    tokio::spawn(async move {
        while let Ok(pkt_bytes) = t_read.read_packet().await {
            if let Ok(pkt) = Packet::from_bytes(BytesMut::from(pkt_bytes.as_ref())).try_into_ip() {
                if from_tunnel_tx.send(pkt).await.is_err() {
                    break;
                }
            }
        }
    });

    let t_write = Arc::clone(&tunnel);
    tokio::spawn(async move {
        while let Some(pkt) = to_tunnel_rx.recv().await {
            let bytes = pkt.into_bytes();
            if t_write.write_packet(bytes.as_ref()).await.is_err() {
                break;
            }
        }
        t_write.close();
    });

    crate::log::info!("MASQUE WARP outbound {tag} connected, assigned IP {assigned_ip}");
    Ok(client)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resolves_domain_via_remote_dns_server() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, from)) = server.recv_from(&mut buf).await {
                let mut resp = buf[..n].to_vec();
                resp[2] = 0x81;
                resp[3] = 0x80;
                resp[6] = 0;
                resp[7] = 1;
                resp.extend_from_slice(&[
                    0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 203, 0, 113, 42,
                ]);
                let _ = server.send_to(&resp, from).await;
            }
        });

        let addrs = resolve_via_remote_dns(&[addr], "example.com", 443)
            .await
            .unwrap();
        assert_eq!(addrs, vec!["203.0.113.42:443".parse().unwrap()]);
        task.abort();
    }

    #[test]
    fn parses_xmux_and_warp_settings() {
        let xmux_cfg = serde_json::json!({
            "tag": "masque-xmux",
            "protocol": "masque",
            "settings": { "address": "127.0.0.1", "port": 443 },
            "streamSettings": {
                "network": "masque",
                "security": "tls",
                "tlsSettings": { "serverName": "example.com" },
                "masqueSettings": {
                    "xmux": {
                        "maxConnections": 4,
                        "cMaxReuseTimes": 100,
                        "hMaxRequestTimes": 200,
                        "hMaxReusableSecs": 300,
                        "keepalive": true
                    }
                }
            }
        });
        let parsed = MasqueOutbound::parse("masque-xmux", &xmux_cfg).unwrap();
        assert_eq!(parsed.xmux.max_connections, 4);
        assert_eq!(parsed.xmux.c_max_reuse_times, 100);
        assert_eq!(parsed.xmux.h_max_request_times, 200);
        assert_eq!(parsed.xmux.h_max_reusable_secs, 300);
        assert_eq!(parsed.xmux.keepalive_period, Some(Duration::from_secs(45)));

        // Reject user/pass alongside warp as Xray-core does.
        use base64::Engine;
        use rcgen::PublicKeyData;
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let priv_b64 = base64::engine::general_purpose::STANDARD.encode(kp.serialize_der());
        let pub_b64 =
            base64::engine::general_purpose::STANDARD.encode(kp.subject_public_key_info());
        let warp_with_user = serde_json::json!({
            "tag": "masque-warp",
            "protocol": "masque",
            "settings": { "address": "162.159.198.2", "port": 443 },
            "streamSettings": {
                "network": "masque",
                "security": "tls",
                "tlsSettings": { "serverName": "consumer-masque.cloudflareclient.com" },
                "masqueSettings": {
                    "user": "alice",
                    "pass": "secret",
                    "warp": {
                        "privateKey": priv_b64,
                        "publicKey": pub_b64,
                        "address": ["172.16.0.2/32"]
                    }
                }
            }
        });
        assert!(MasqueOutbound::parse("masque-warp", &warp_with_user).is_err());

        let warp_ok = serde_json::json!({
            "tag": "masque-warp",
            "protocol": "masque",
            "settings": { "address": "162.159.198.2", "port": 443 },
            "streamSettings": {
                "network": "masque",
                "security": "tls",
                "tlsSettings": { "serverName": "consumer-masque.cloudflareclient.com" },
                "masqueSettings": {
                    "warp": {
                        "privateKey": priv_b64,
                        "publicKey": pub_b64,
                        "address": ["172.16.0.2/32"]
                    }
                }
            }
        });
        let ok = MasqueOutbound::parse("masque-warp", &warp_ok).unwrap();
        assert!(ok.warp.is_some());
    }
}
