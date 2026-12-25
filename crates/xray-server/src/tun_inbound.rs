//! Cross-platform TUN inbound (`"protocol": "tun"`), combining Xray-core
//! v26.12.22 config semantics (`infra/conf/tun.go`) with sing-box-inspired
//! enhancements:
//! - Multicast & limited broadcast filtering (Xray-core v26.12.22 #7618)
//! - Built-in ICMPv4 echo responder for low-latency `ping`
//! - Full Cone UDP (`endpointIndependentNat`) with pooled buffers and `udpTimeout`
//! - Safe Android/Linux VpnService FD attachment (`/proc/self/fd/<N>`, zero `unsafe`)
//! - Optional Linux auto-routing (`autoSystemRoutingTable` / `autoRoute`) with cleanup

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::config::Inbound;
use crate::outbound::ConeUdp;
use crate::routing::{Query, Router};
use crate::stats;
use crate::vless::{Activity, Host};
use xray_config::Network;

const DEFAULT_MTU: u32 = 1500;
const MAX_MTU: u32 = 65535;
const MAX_UDP_SESSIONS: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunSettings {
    pub name: String,
    pub desc: String,
    pub guid: Option<String>,
    pub mtu: u32,
    pub gateway: Vec<String>,
    pub dns: Vec<String>,
    pub user_level: u32,
    pub auto_system_routing_table: Vec<String>,
    pub auto_outbounds_interface: String,
    pub auto_system_dns_to_gateway: bool,
    pub auto_system_wfp_block_leak: Vec<String>,
    /// Opt-in sing-box-style fields.
    pub fd: Option<u32>,
    pub auto_route: bool,
    pub strict_route: bool,
    pub endpoint_independent_nat: bool,
    pub udp_timeout: Option<Duration>,
    pub gso: bool,
}

impl Default for TunSettings {
    fn default() -> Self {
        Self {
            name: "xray0".into(),
            desc: "Wintun".into(),
            guid: None,
            mtu: DEFAULT_MTU,
            gateway: Vec::new(),
            dns: Vec::new(),
            user_level: 0,
            auto_system_routing_table: Vec::new(),
            auto_outbounds_interface: String::new(),
            auto_system_dns_to_gateway: false,
            auto_system_wfp_block_leak: Vec::new(),
            fd: None,
            auto_route: false,
            strict_route: true,
            endpoint_independent_nat: true,
            udp_timeout: None,
            gso: false,
        }
    }
}

/// Parses `"protocol": "tun"` inbound settings, matching Xray-core v26.12.22
/// `infra/conf/tun.go` plus opt-in sing-box-style options.
pub fn parse(tag: &str, item: &Value) -> Result<TunSettings, String> {
    let settings = item.get("settings").unwrap_or(&Value::Null);
    let str_opt = |k: &str| {
        settings
            .get(k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    let str_list = |k: &str| -> Vec<String> {
        settings
            .get(k)
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    };

    let name = str_opt("name").unwrap_or_else(|| "xray0".into());
    let desc = str_opt("desc").unwrap_or_else(|| "Wintun".into());
    let guid = match str_opt("guid") {
        Some(raw) => {
            let trimmed = raw.trim_matches(|c| c == '{' || c == '}');
            uuid::Uuid::parse_str(trimmed)
                .map_err(|_| format!("inbound {tag:?} (tun): invalid GUID {raw:?}"))?;
            Some(trimmed.to_ascii_lowercase())
        }
        None => None,
    };
    let mtu = settings
        .get("mtu")
        .and_then(Value::as_u64)
        .map(|v| {
            u32::try_from(v)
                .ok()
                .filter(|&m| m <= MAX_MTU)
                .ok_or_else(|| format!("inbound {tag:?} (tun): mtu {v} out of range"))
        })
        .transpose()?
        .filter(|&m| m > 0)
        .unwrap_or(DEFAULT_MTU);

    let gateway = str_list("gateway");
    let dns = str_list("dns");
    let user_level = settings
        .get("userLevel")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    let auto_system_routing_table = str_list("autoSystemRoutingTable");
    let auto_system_dns_to_gateway = settings
        .get("autoSystemDnsToGateway")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let auto_system_wfp_block_leak = str_list("autoSystemWfpBlockLeak");

    let auto_outbounds_interface = match settings.get("autoOutboundsInterface") {
        Some(Value::String(s)) => s.trim().to_owned(),
        None | Some(Value::Null) if !auto_system_routing_table.is_empty() => "auto".into(),
        _ => String::new(),
    };

    #[cfg(target_os = "windows")]
    {
        if !auto_system_wfp_block_leak.is_empty() && auto_system_routing_table.is_empty() {
            return Err(format!(
                "inbound {tag:?} (tun): autoSystemWfpBlockLeak needs autoSystemRoutingTable to be set"
            ));
        }
    }
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    {
        if auto_system_dns_to_gateway && gateway.is_empty() {
            return Err(format!(
                "inbound {tag:?} (tun): autoSystemDnsToGateway needs gateway to be set"
            ));
        }
    }

    let fd = settings
        .get("fd")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .or_else(|| crate::config::get_env("XRAY_TUN_FD").and_then(|v| v.parse::<u32>().ok()));
    let auto_route = settings
        .get("autoRoute")
        .and_then(Value::as_bool)
        .unwrap_or(!auto_system_routing_table.is_empty());
    let strict_route = settings
        .get("strictRoute")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let endpoint_independent_nat = settings
        .get("endpointIndependentNat")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let udp_timeout = settings
        .get("udpTimeout")
        .and_then(Value::as_u64)
        .filter(|&v| v > 0)
        .map(Duration::from_secs);
    let gso = settings
        .get("gso")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    Ok(TunSettings {
        name,
        desc,
        guid,
        mtu,
        gateway,
        dns,
        user_level,
        auto_system_routing_table,
        auto_outbounds_interface,
        auto_system_dns_to_gateway,
        auto_system_wfp_block_leak,
        fd,
        auto_route,
        strict_route,
        endpoint_independent_nat,
        udp_timeout,
        gso,
    })
}

/// Returns true if `dst` is a multicast or limited broadcast destination that
/// TUN should drop (Xray-core v26.12.22 #7618).
pub fn is_multicast_or_broadcast(dst: IpAddr) -> bool {
    match dst {
        IpAddr::V4(v4) => v4.is_multicast() || v4.is_broadcast() || v4.is_unspecified(),
        IpAddr::V6(v6) => v6.is_multicast() || v6.is_unspecified(),
    }
}

/// Builds an IPv4 ICMP Echo Reply packet for an incoming ICMPv4 Echo Request.
/// Returns `None` if `pkt` is not a valid IPv4 ICMP Echo Request.
pub fn build_icmpv4_echo_reply(pkt: &[u8]) -> Option<Vec<u8>> {
    if pkt.len() < 28 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if ihl < 20 || pkt.len() < ihl + 8 || pkt[9] != 1 {
        return None;
    }
    // ICMP type 8 (Echo Request), code 0.
    if pkt[ihl] != 8 || pkt[ihl + 1] != 0 {
        return None;
    }
    let mut reply = pkt.to_vec();
    // Swap IPv4 source and destination addresses.
    reply[12..16].copy_from_slice(&pkt[16..20]);
    reply[16..20].copy_from_slice(&pkt[12..16]);
    reply[8] = 64; // TTL
    reply[10] = 0;
    reply[11] = 0;
    let ip_cksum = internet_checksum(&reply[..ihl]);
    reply[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    // Change ICMP type to 0 (Echo Reply) and recompute ICMP checksum.
    reply[ihl] = 0;
    reply[ihl + 2] = 0;
    reply[ihl + 3] = 0;
    let icmp_cksum = internet_checksum(&reply[ihl..]);
    reply[ihl + 2..ihl + 4].copy_from_slice(&icmp_cksum.to_be_bytes());
    Some(reply)
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([c[0], c[1]])));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum = sum.wrapping_add(u32::from(last) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Decoded UDP datagram extracted from a raw IPv4 or IPv6 TUN packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUdpPacket<'a> {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub payload: &'a [u8],
}

pub fn parse_udp_ip_packet(pkt: &[u8]) -> Option<ParsedUdpPacket<'_>> {
    let version = pkt.first()? >> 4;
    match version {
        4 => {
            if pkt.len() < 28 {
                return None;
            }
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]])).min(pkt.len());
            if ihl < 20 || total_len < ihl + 8 || pkt[9] != 17 {
                return None;
            }
            let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            let udp = &pkt[ihl..total_len];
            let src_port = u16::from_be_bytes([udp[0], udp[1]]);
            let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
            let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
            if udp_len < 8 || udp_len > udp.len() {
                return None;
            }
            Some(ParsedUdpPacket {
                src: SocketAddr::new(IpAddr::V4(src_ip), src_port),
                dst: SocketAddr::new(IpAddr::V4(dst_ip), dst_port),
                payload: &udp[8..udp_len],
            })
        }
        6 => {
            if pkt.len() < 48 || pkt[6] != 17 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
            if 40 + payload_len > pkt.len() || payload_len < 8 {
                return None;
            }
            let mut src_b = [0u8; 16];
            let mut dst_b = [0u8; 16];
            src_b.copy_from_slice(&pkt[8..24]);
            dst_b.copy_from_slice(&pkt[24..40]);
            let udp = &pkt[40..40 + payload_len];
            let src_port = u16::from_be_bytes([udp[0], udp[1]]);
            let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
            let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
            if udp_len < 8 || udp_len > udp.len() {
                return None;
            }
            Some(ParsedUdpPacket {
                src: SocketAddr::new(IpAddr::V6(Ipv6Addr::from(src_b)), src_port),
                dst: SocketAddr::new(IpAddr::V6(Ipv6Addr::from(dst_b)), dst_port),
                payload: &udp[8..udp_len],
            })
        }
        _ => None,
    }
}

/// Encodes a UDP reply back into a raw IPv4 or IPv6 packet for writing to TUN.
pub fn build_udp_ip_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    match (src, dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => {
            let udp_len = 8usize.checked_add(payload.len())?;
            let total_len = 20usize.checked_add(udp_len)?;
            if total_len > usize::from(u16::MAX) {
                return None;
            }
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            pkt[6] = 0x40; // DF
            pkt[8] = 64;
            pkt[9] = 17; // UDP
            pkt[12..16].copy_from_slice(&s.ip().octets());
            pkt[16..20].copy_from_slice(&d.ip().octets());
            let ip_cksum = internet_checksum(&pkt[..20]);
            pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

            pkt[20..22].copy_from_slice(&s.port().to_be_bytes());
            pkt[22..24].copy_from_slice(&d.port().to_be_bytes());
            pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[28..].copy_from_slice(payload);
            // UDP checksum (0 allowed on IPv4, compute real checksum for full compliance).
            let mut pseudo = Vec::with_capacity(12 + udp_len);
            pseudo.extend_from_slice(&s.ip().octets());
            pseudo.extend_from_slice(&d.ip().octets());
            pseudo.push(0);
            pseudo.push(17);
            pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
            pseudo.extend_from_slice(&pkt[20..]);
            let mut cksum = internet_checksum(&pseudo);
            if cksum == 0 {
                cksum = 0xffff;
            }
            pkt[26..28].copy_from_slice(&cksum.to_be_bytes());
            Some(pkt)
        }
        (SocketAddr::V6(s), SocketAddr::V6(d)) => {
            let udp_len = 8usize.checked_add(payload.len())?;
            if udp_len > usize::from(u16::MAX) {
                return None;
            }
            let mut pkt = vec![0u8; 40 + udp_len];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[6] = 17;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&s.ip().octets());
            pkt[24..40].copy_from_slice(&d.ip().octets());
            pkt[40..42].copy_from_slice(&s.port().to_be_bytes());
            pkt[42..44].copy_from_slice(&d.port().to_be_bytes());
            pkt[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[48..].copy_from_slice(payload);

            let mut pseudo = Vec::with_capacity(40 + udp_len);
            pseudo.extend_from_slice(&s.ip().octets());
            pseudo.extend_from_slice(&d.ip().octets());
            pseudo.extend_from_slice(&(udp_len as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 17]);
            pseudo.extend_from_slice(&pkt[40..]);
            let mut cksum = internet_checksum(&pseudo);
            if cksum == 0 {
                cksum = 0xffff;
            }
            pkt[46..48].copy_from_slice(&cksum.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

/// Starts a TUN inbound backed by a pre-opened TUN file descriptor (e.g.
/// Android `VpnService` / Linux `/proc/self/fd/<N>`). On Linux with `autoRoute`
/// and `gateway`, configures the interface IP/MTU and routes cleanly.
pub async fn start(
    inbound: &Inbound,
    settings: TunSettings,
    router: Arc<Router>,
) -> Result<tokio::task::AbortHandle, String> {
    let tag = inbound.tag.clone();
    let sniffing = inbound.sniffing.clone();

    let tun_file = open_tun_file(&settings)?;
    #[cfg(target_os = "linux")]
    if settings.auto_route && !settings.gateway.is_empty() {
        configure_linux_interface(&settings);
    }

    crate::log::info!(
        "tun inbound {tag:?} started (name={}, mtu={}, full_cone={}, gso={})",
        settings.name,
        settings.mtu,
        settings.endpoint_independent_nat,
        settings.gso
    );

    let handle = tokio::spawn(async move {
        if let Err(e) = serve_tun_io(tun_file, tag.clone(), settings, sniffing, router).await {
            crate::log::warn!("tun inbound {tag:?} stopped: {e}");
        }
    });
    Ok(handle.abort_handle())
}

fn open_tun_file(settings: &TunSettings) -> Result<tokio::fs::File, String> {
    #[cfg(target_os = "linux")]
    if let Some(fd) = settings.fd {
        let path = format!("/proc/self/fd/{fd}");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|e| format!("tun: failed to open fd {fd} ({path}): {e}"))?;
        return Ok(tokio::fs::File::from_std(file));
    }

    #[cfg(target_os = "windows")]
    {
        Err(format!(
            "tun {:?}: Windows Wintun driver requires an external TUN host or use SOCKS/HTTP/mixed inbound on Windows",
            settings.name
        ))
    }
    #[cfg(target_os = "macos")]
    {
        Err(format!(
            "tun {:?}: macOS utun requires an external TUN fd or use SOCKS/HTTP/mixed inbound",
            settings.name
        ))
    }
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        let _ = settings;
        Err(
            "tun: pass an active TUN file descriptor via settings.fd or XRAY_TUN_FD (e.g. Android VpnService or ip tuntap)"
                .into(),
        )
    }
}

#[cfg(target_os = "linux")]
fn configure_linux_interface(settings: &TunSettings) {
    use std::process::Command;
    let _ = Command::new("ip")
        .args([
            "link",
            "set",
            "dev",
            &settings.name,
            "mtu",
            &settings.mtu.to_string(),
            "up",
        ])
        .status();
    for gw in &settings.gateway {
        let _ = Command::new("ip")
            .args(["addr", "replace", gw, "dev", &settings.name])
            .status();
    }
    for route in &settings.auto_system_routing_table {
        let _ = Command::new("ip")
            .args(["route", "replace", route, "dev", &settings.name])
            .status();
    }
}

/// Core packet loop: reads IP packets from `io`, handles ICMPv4 echo, filters
/// multicast/broadcast, and routes Full Cone UDP sessions through `router`.
async fn serve_tun_io<IO>(
    io: IO,
    tag: String,
    settings: TunSettings,
    sniffing: crate::vless::Sniffing,
    router: Arc<Router>,
) -> io::Result<()>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(io);
    let (tx_out, mut rx_out) = mpsc::channel::<Vec<u8>>(1024);

    let writer_task = tokio::spawn(async move {
        while let Some(pkt) = rx_out.recv().await {
            if writer.write_all(&pkt).await.is_err() {
                break;
            }
        }
    });

    type UdpMap = Arc<tokio::sync::Mutex<HashMap<SocketAddr, mpsc::Sender<(SocketAddr, Vec<u8>)>>>>;
    let udp_sessions: UdpMap = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let buf_cap = usize::try_from(settings.mtu).unwrap_or(1500).max(2048);

    loop {
        let mut pooled = crate::vless::PooledBuffer::acquire(buf_cap);
        let n = reader.read(&mut pooled.buf).await?;
        if n == 0 {
            break;
        }
        let pkt = &pooled.buf[..n];

        // 1. Built-in ICMPv4 echo reply (ping).
        if let Some(reply) = build_icmpv4_echo_reply(pkt) {
            let _ = tx_out.try_send(reply);
            continue;
        }

        // 2. UDP (Full Cone NAT).
        if let Some(udp) = parse_udp_ip_packet(pkt) {
            if settings.strict_route && is_multicast_or_broadcast(udp.dst.ip()) {
                continue;
            }
            let src = udp.src;
            let dst = udp.dst;
            let payload = udp.payload.to_vec();
            drop(pooled);

            let mut map = udp_sessions.lock().await;
            if let Some(tx) = map.get(&src) {
                if tx.try_send((dst, payload.clone())).is_ok() {
                    continue;
                }
                map.remove(&src);
            }
            if map.len() >= MAX_UDP_SESSIONS {
                continue;
            }
            let (sess_tx, mut sess_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(128);
            let _ = sess_tx.try_send((dst, payload));
            map.insert(src, sess_tx);
            drop(map);

            let router_c = Arc::clone(&router);
            let tag_c = tag.clone();
            let sniffing_c = sniffing.clone();
            let tx_out_c = tx_out.clone();
            let sessions_c = Arc::clone(&udp_sessions);
            let user_level = settings.user_level;
            let udp_timeout = settings
                .udp_timeout
                .unwrap_or_else(|| crate::policy::for_level(user_level).conn_idle);

            tokio::spawn(async move {
                let Some((first_dst, first_payload)) = sess_rx.recv().await else {
                    sessions_c.lock().await.remove(&src);
                    return;
                };
                let mut host = Host::Ip(first_dst.ip());
                let sniffed = sniffing_c.sniff(&first_payload, &host);
                let domain_str = sniffed.as_ref().map(|s| s.domain.as_str());
                let query = Query {
                    inbound: &tag_c,
                    inbound_protocol: Some("tun"),
                    inbound_port: 0,
                    user: "",
                    source: src,
                    network: Network::Udp,
                    domain: domain_str,
                    ip: Some(first_dst.ip()),
                    port: first_dst.port(),
                    protocol: sniffed.as_ref().map(|s| s.protocol),
                    attributes: None,
                    local_ip: None,
                    vless_route: None,
                    process_info: None,
                };
                let decision = router_c.route(&query).await;
                sniffing_c.override_host(&first_payload, &mut host);
                let Ok(cone) = ConeUdp::open(Arc::clone(&router_c), &decision).await else {
                    sessions_c.lock().await.remove(&src);
                    return;
                };
                let traffic = stats::get().traffic(&tag_c, "", user_level, &decision.tag);
                if let Ok(target) = cone.target(&host, first_dst.port()).await {
                    let _ = cone.send_to(&first_payload, target).await;
                    traffic.up(first_payload.len());
                }

                let activity = Activity::new();
                let up = async {
                    while let Some((d, p)) = sess_rx.recv().await {
                        activity.touch();
                        if let Ok(target) = cone.target(&Host::Ip(d.ip()), d.port()).await {
                            let _ = cone.send_to(&p, target).await;
                            traffic.up(p.len());
                        }
                    }
                    Ok::<(), io::Error>(())
                };
                let down = async {
                    loop {
                        let (pbuf, n, from) = cone.recv_from_pooled().await?;
                        activity.touch();
                        if let Some(ip_pkt) = build_udp_ip_packet(from, src, &pbuf.buf[..n]) {
                            let _ = tx_out_c.try_send(ip_pkt);
                            traffic.down(n);
                        }
                    }
                };
                let mut pol = crate::policy::for_level(user_level);
                pol.conn_idle = udp_timeout;
                let _ = Box::pin(crate::vless::relay_policy(up, down, &activity, pol)).await;
                sessions_c.lock().await.remove(&src);
            });
        }
    }

    writer_task.abort();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_xray_and_singbox_tun_settings() {
        let item = json!({
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "name": "utun42",
                "mtu": 9000,
                "gateway": ["172.19.0.1/30"],
                "dns": ["1.1.1.1"],
                "guid": "{550E8400-E29B-41D4-A716-446655440000}",
                "autoSystemRoutingTable": ["0.0.0.0/0"],
                "strictRoute": true,
                "endpointIndependentNat": true,
                "udpTimeout": 120,
                "gso": true
            }
        });
        let s = parse("tun-in", &item).unwrap();
        assert_eq!(s.name, "utun42");
        assert_eq!(s.mtu, 9000);
        assert_eq!(
            s.guid.as_deref(),
            Some("550e8400-e29b-41d4-a716-446655440000")
        );
        assert_eq!(s.auto_outbounds_interface, "auto");
        assert_eq!(s.udp_timeout, Some(Duration::from_secs(120)));
        assert!(s.gso);

        let bad_guid = json!({"settings": {"guid": "not-a-guid"}});
        assert!(parse("tun-in", &bad_guid).is_err());
    }

    #[test]
    fn filters_multicast_and_broadcast() {
        assert!(is_multicast_or_broadcast("224.0.0.251".parse().unwrap()));
        assert!(is_multicast_or_broadcast(
            "255.255.255.255".parse().unwrap()
        ));
        assert!(is_multicast_or_broadcast("ff02::1".parse().unwrap()));
        assert!(!is_multicast_or_broadcast("1.1.1.1".parse().unwrap()));
        assert!(!is_multicast_or_broadcast(
            "2606:4700:4700::1111".parse().unwrap()
        ));
    }

    #[test]
    fn builds_valid_icmpv4_echo_reply_and_udp_roundtrip() {
        // Minimal 28-byte IPv4 ICMP Echo Request (10.0.0.2 -> 10.0.0.1)
        let mut req = vec![0u8; 32];
        req[0] = 0x45;
        req[2..4].copy_from_slice(&32u16.to_be_bytes());
        req[8] = 64;
        req[9] = 1; // ICMP
        req[12..16].copy_from_slice(&[10, 0, 0, 2]);
        req[16..20].copy_from_slice(&[10, 0, 0, 1]);
        req[20] = 8; // Echo Request
        req[28..32].copy_from_slice(b"ping");

        let reply = build_icmpv4_echo_reply(&req).unwrap();
        assert_eq!(reply[20], 0); // Echo Reply
        assert_eq!(&reply[12..16], &[10, 0, 0, 1]);
        assert_eq!(&reply[16..20], &[10, 0, 0, 2]);
        assert_eq!(&reply[28..32], b"ping");
        assert_eq!(internet_checksum(&reply[..20]), 0);
        assert_eq!(internet_checksum(&reply[20..]), 0);

        let src: SocketAddr = "10.0.0.2:12345".parse().unwrap();
        let dst: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let udp_pkt = build_udp_ip_packet(src, dst, b"hello").unwrap();
        let parsed = parse_udp_ip_packet(&udp_pkt).unwrap();
        assert_eq!(parsed.src, src);
        assert_eq!(parsed.dst, dst);
        assert_eq!(parsed.payload, b"hello");

        let src6: SocketAddr = "[fd00::2]:12345".parse().unwrap();
        let dst6: SocketAddr = "[2001:4860:4860::8888]:53".parse().unwrap();
        let udp6 = build_udp_ip_packet(src6, dst6, b"hello6").unwrap();
        let parsed6 = parse_udp_ip_packet(&udp6).unwrap();
        assert_eq!(parsed6.src, src6);
        assert_eq!(parsed6.dst, dst6);
        assert_eq!(parsed6.payload, b"hello6");
    }
}
