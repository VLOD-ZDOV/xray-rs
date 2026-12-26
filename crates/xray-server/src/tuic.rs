//! Cleanroom TUIC v5 server inbound over QUIC (`quinn`).
//!
//! Implements TUIC v5 (`0x05`) wire protocol:
//! - `0x00` Authenticate (UUID + 32-byte TLS exporter token via `export_keying_material`)
//! - `0x01` Connect (bidirectional QUIC stream -> TCP outbound)
//! - `0x02` Packet (UDP relay over QUIC native datagrams or unidirectional streams,
//!   including fragmentation/reassembly and Full Cone NAT)
//! - `0x03` Dissociate (close UDP association)
//! - `0x04` Heartbeat

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use quinn::Runtime;
use tokio::sync::{mpsc, Notify};

use crate::config::Inbound;
use crate::outbound::{self, ConeUdp};
use crate::routing::Router;
use crate::stats;
use crate::vless::{self, Host, RouteRequest};
use xray_config::Network;

pub(crate) const TUIC_VERSION: u8 = 0x05;

pub(crate) const CMD_AUTHENTICATE: u8 = 0x00;
pub(crate) const CMD_CONNECT: u8 = 0x01;
pub(crate) const CMD_PACKET: u8 = 0x02;
pub(crate) const CMD_DISSOCIATE: u8 = 0x03;
pub(crate) const CMD_HEARTBEAT: u8 = 0x04;

const ADDR_NONE: u8 = 0xFF;
const ADDR_DOMAIN: u8 = 0x00;
const ADDR_IPV4: u8 = 0x01;
const ADDR_IPV6: u8 = 0x02;

const MAX_UDP_ASSOCS: usize = 512;
const MAX_FRAGMENTS: usize = 64;
const MAX_REASSEMBLERS: usize = 256;
const AUTH_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct TuicUser {
    pub uuid: [u8; 16],
    pub password: String,
    pub email: String,
    pub level: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TuicAddr {
    None,
    Domain(String, u16),
    Socket(SocketAddr),
}

impl TuicAddr {
    pub fn decode(buf: &[u8]) -> Option<(Self, usize)> {
        let &atyp = buf.first()?;
        match atyp {
            ADDR_NONE => Some((Self::None, 1)),
            ADDR_DOMAIN => {
                let len = *buf.get(1)? as usize;
                let end = 2 + len + 2;
                if buf.len() < end {
                    return None;
                }
                let domain = std::str::from_utf8(&buf[2..2 + len]).ok()?.to_owned();
                let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
                Some((Self::Domain(domain, port), end))
            }
            ADDR_IPV4 => {
                if buf.len() < 7 {
                    return None;
                }
                let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
                let port = u16::from_be_bytes([buf[5], buf[6]]);
                Some((Self::Socket(SocketAddr::new(IpAddr::V4(ip), port)), 7))
            }
            ADDR_IPV6 => {
                if buf.len() < 19 {
                    return None;
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[1..17]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([buf[17], buf[18]]);
                Some((Self::Socket(SocketAddr::new(IpAddr::V6(ip), port)), 19))
            }
            _ => None,
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::None => out.push(ADDR_NONE),
            Self::Domain(domain, port) => {
                let bytes = domain.as_bytes();
                let len = bytes.len().min(255);
                out.push(ADDR_DOMAIN);
                out.push(len as u8);
                out.extend_from_slice(&bytes[..len]);
                out.extend_from_slice(&port.to_be_bytes());
            }
            Self::Socket(SocketAddr::V4(v4)) => {
                out.push(ADDR_IPV4);
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_be_bytes());
            }
            Self::Socket(SocketAddr::V6(v6)) => {
                out.push(ADDR_IPV6);
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
        }
    }

    pub fn into_host_port(self) -> Option<(Host, u16)> {
        match self {
            Self::None => None,
            Self::Domain(d, p) => Some((Host::Domain(d), p)),
            Self::Socket(s) => Some((Host::Ip(s.ip()), s.port())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuicPacketHeader {
    pub assoc_id: u16,
    pub pkt_id: u16,
    pub frag_total: u8,
    pub frag_id: u8,
    pub size: u16,
    pub addr: TuicAddr,
}

impl TuicPacketHeader {
    pub fn decode(buf: &[u8]) -> Option<(Self, usize)> {
        if buf.len() < 10 || buf[0] != TUIC_VERSION || buf[1] != CMD_PACKET {
            return None;
        }
        let assoc_id = u16::from_be_bytes([buf[2], buf[3]]);
        let pkt_id = u16::from_be_bytes([buf[4], buf[5]]);
        let frag_total = buf[6];
        let frag_id = buf[7];
        let size = u16::from_be_bytes([buf[8], buf[9]]);
        let (addr, addr_len) = TuicAddr::decode(&buf[10..])?;
        Some((
            Self {
                assoc_id,
                pkt_id,
                frag_total,
                frag_id,
                size,
                addr,
            },
            10 + addr_len,
        ))
    }

    pub fn encode(&self, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + payload.len());
        out.push(TUIC_VERSION);
        out.push(CMD_PACKET);
        out.extend_from_slice(&self.assoc_id.to_be_bytes());
        out.extend_from_slice(&self.pkt_id.to_be_bytes());
        out.push(self.frag_total);
        out.push(self.frag_id);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        self.addr.encode(&mut out);
        out.extend_from_slice(payload);
        out
    }
}

pub async fn start(
    inbound: &Inbound,
    ctx: Arc<vless::Context>,
    _router: Arc<Router>,
) -> Result<tokio::task::AbortHandle, String> {
    let tls_settings = inbound.tls.as_ref().ok_or("TUIC v5 requires TLS")?;
    let alpn = if tls_settings.alpn.is_empty() {
        vec![b"h3".to_vec()]
    } else {
        tls_settings
            .alpn
            .iter()
            .map(|a| a.as_bytes().to_vec())
            .collect()
    };
    let rustls_config = crate::build_rustls_server_config(tls_settings, alpn, true)?;
    let quic_server_crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(rustls_config))
            .map_err(|e| format!("tuic quic tls: {e}"))?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_server_crypto));

    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(30)).unwrap(),
    ));
    transport.max_concurrent_bidi_streams(1024u32.into());
    transport.max_concurrent_uni_streams(1024u32.into());
    transport.stream_receive_window(8_388_608u32.into());
    transport.receive_window(20_971_520u32.into());
    transport.send_window(20_971_520);
    transport.datagram_receive_buffer_size(Some(1024 * 1024));
    transport.datagram_send_buffer_size(1024 * 1024);
    transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    server_config.transport_config(Arc::new(transport));

    let listen_addr: SocketAddr = if inbound.listen.is_empty() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), inbound.port)
    } else {
        inbound
            .listen
            .parse::<IpAddr>()
            .map(|ip| SocketAddr::new(ip, inbound.port))
            .map_err(|e| format!("tuic: invalid listen address: {e}"))?
    };

    let std_socket = std::net::UdpSocket::bind(listen_addr)
        .map_err(|e| format!("tuic: failed to bind UDP on {listen_addr}: {e}"))?;
    let tokio_socket = quinn::TokioRuntime
        .wrap_udp_socket(std_socket)
        .map_err(|e| e.to_string())?;

    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(server_config),
        tokio_socket,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(|e| e.to_string())?;

    crate::log::info!("listening on {listen_addr} (tuic v5, tag: {})", inbound.tag);

    let task = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let ctx = ctx.clone();
            tokio::spawn(async move {
                match incoming.await {
                    Ok(conn) => handle_connection(conn, ctx).await,
                    Err(e) => crate::log::debug!("tuic quic handshake failed: {e}"),
                }
            });
        }
    });

    Ok(task.abort_handle())
}

struct AuthState {
    user: Mutex<Option<TuicUser>>,
    notify: Notify,
}

impl AuthState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            user: Mutex::new(None),
            notify: Notify::new(),
        })
    }

    fn set(&self, user: TuicUser) {
        *self.user.lock().unwrap() = Some(user);
        self.notify.notify_waiters();
    }

    async fn wait(&self) -> Option<TuicUser> {
        if let Some(u) = self.user.lock().unwrap().clone() {
            return Some(u);
        }
        let _ = tokio::time::timeout(AUTH_TIMEOUT, self.notify.notified()).await;
        self.user.lock().unwrap().clone()
    }
}

struct FragReassembler {
    total: u8,
    received: usize,
    addr: Option<TuicAddr>,
    parts: Vec<Option<Vec<u8>>>,
    created: Instant,
}

struct UdpAssoc {
    tx: mpsc::Sender<(Host, u16, Vec<u8>)>,
    last_active: Instant,
}

async fn handle_connection(conn: quinn::Connection, ctx: Arc<vless::Context>) {
    let auth = AuthState::new();
    let assocs: Arc<Mutex<HashMap<u16, UdpAssoc>>> = Arc::new(Mutex::new(HashMap::new()));
    let reassemblers: Arc<Mutex<HashMap<(u16, u16), FragReassembler>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let uni_conn = conn.clone();
    let uni_ctx = ctx.clone();
    let uni_auth = auth.clone();
    let uni_assocs = assocs.clone();
    let uni_reasm = reassemblers.clone();
    let uni_task = tokio::spawn(async move {
        while let Ok(recv) = uni_conn.accept_uni().await {
            let conn = uni_conn.clone();
            let ctx = uni_ctx.clone();
            let auth = uni_auth.clone();
            let assocs = uni_assocs.clone();
            let reasm = uni_reasm.clone();
            tokio::spawn(async move {
                handle_uni_stream(conn, recv, ctx, auth, assocs, reasm).await;
            });
        }
    });

    let bi_conn = conn.clone();
    let bi_ctx = ctx.clone();
    let bi_auth = auth.clone();
    let bi_task = tokio::spawn(async move {
        while let Ok((send, recv)) = bi_conn.accept_bi().await {
            let conn = bi_conn.clone();
            let ctx = bi_ctx.clone();
            let auth = bi_auth.clone();
            tokio::spawn(async move {
                Box::pin(handle_connect_stream(conn, send, recv, ctx, auth)).await;
            });
        }
    });

    let dg_conn = conn.clone();
    let dg_ctx = ctx.clone();
    let dg_auth = auth.clone();
    let dg_assocs = assocs.clone();
    let dg_reasm = reassemblers.clone();
    let dg_task = tokio::spawn(async move {
        while let Ok(dgram) = dg_conn.read_datagram().await {
            if dgram.len() < 2 || dgram[0] != TUIC_VERSION {
                continue;
            }
            match dgram[1] {
                CMD_HEARTBEAT => {}
                CMD_PACKET => {
                    let Some(user) = dg_auth.wait().await else {
                        continue;
                    };
                    if let Some((hdr, off)) = TuicPacketHeader::decode(&dgram) {
                        let end = off.saturating_add(hdr.size as usize).min(dgram.len());
                        let payload = dgram[off..end].to_vec();
                        dispatch_udp_packet(
                            &dg_conn, &dg_ctx, &user, hdr, payload, true, &dg_assocs, &dg_reasm,
                        )
                        .await;
                    }
                }
                _ => {}
            }
        }
    });

    let _ = tokio::join!(uni_task, bi_task, dg_task);
}

fn verify_tuic_auth(
    conn: &quinn::Connection,
    ctx: &vless::Context,
    uuid: &[u8; 16],
    token: &[u8; 32],
) -> Option<TuicUser> {
    let users = ctx
        .tuic_users
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let user = users.iter().find(|u| u.uuid == *uuid)?.clone();
    let mut expected = [0u8; 32];
    if conn
        .export_keying_material(&mut expected, &user.uuid, user.password.as_bytes())
        .is_err()
    {
        return None;
    }
    // Constant-time comparison.
    let mut diff = 0u8;
    for (a, b) in expected.iter().zip(token.iter()) {
        diff |= a ^ b;
    }
    (diff == 0).then_some(user)
}

async fn handle_uni_stream(
    conn: quinn::Connection,
    mut recv: quinn::RecvStream,
    ctx: Arc<vless::Context>,
    auth: Arc<AuthState>,
    assocs: Arc<Mutex<HashMap<u16, UdpAssoc>>>,
    reasm: Arc<Mutex<HashMap<(u16, u16), FragReassembler>>>,
) {
    let mut hdr = [0u8; 2];
    if recv.read_exact(&mut hdr).await.is_err() || hdr[0] != TUIC_VERSION {
        return;
    }
    match hdr[1] {
        CMD_AUTHENTICATE => {
            let mut body = [0u8; 48];
            if recv.read_exact(&mut body).await.is_err() {
                return;
            }
            let mut uuid = [0u8; 16];
            let mut token = [0u8; 32];
            uuid.copy_from_slice(&body[..16]);
            token.copy_from_slice(&body[16..48]);
            if let Some(user) = verify_tuic_auth(&conn, &ctx, &uuid, &token) {
                auth.set(user);
            } else {
                crate::log::info!(
                    "tuic auth failed from {}",
                    crate::log::mask(conn.remote_address())
                );
                conn.close(1u32.into(), b"auth failed");
            }
        }
        CMD_DISSOCIATE => {
            let mut id_buf = [0u8; 2];
            if recv.read_exact(&mut id_buf).await.is_ok() {
                let assoc_id = u16::from_be_bytes(id_buf);
                assocs.lock().unwrap().remove(&assoc_id);
            }
        }
        CMD_HEARTBEAT => {}
        CMD_PACKET => {
            let Some(user) = auth.wait().await else {
                return;
            };
            let Ok(rest) = recv.read_to_end(65536).await else {
                return;
            };
            let mut full = Vec::with_capacity(2 + rest.len());
            full.extend_from_slice(&hdr);
            full.extend_from_slice(&rest);
            if let Some((pkt_hdr, off)) = TuicPacketHeader::decode(&full) {
                let end = off.saturating_add(pkt_hdr.size as usize).min(full.len());
                let payload = full[off..end].to_vec();
                dispatch_udp_packet(&conn, &ctx, &user, pkt_hdr, payload, false, &assocs, &reasm)
                    .await;
            }
        }
        _ => {}
    }
}

async fn handle_connect_stream(
    conn: quinn::Connection,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    ctx: Arc<vless::Context>,
    auth: Arc<AuthState>,
) {
    let Some(user) = auth.wait().await else {
        return;
    };
    let mut head = [0u8; 2];
    if recv.read_exact(&mut head).await.is_err()
        || head[0] != TUIC_VERSION
        || head[1] != CMD_CONNECT
    {
        return;
    }
    let mut addr_buf = [0u8; 260];
    let mut atyp = [0u8; 1];
    if recv.read_exact(&mut atyp).await.is_err() {
        return;
    }
    addr_buf[0] = atyp[0];
    let addr_len = match atyp[0] {
        ADDR_IPV4 => {
            if recv.read_exact(&mut addr_buf[1..7]).await.is_err() {
                return;
            }
            7
        }
        ADDR_IPV6 => {
            if recv.read_exact(&mut addr_buf[1..19]).await.is_err() {
                return;
            }
            19
        }
        ADDR_DOMAIN => {
            let mut len = [0u8; 1];
            if recv.read_exact(&mut len).await.is_err() {
                return;
            }
            addr_buf[1] = len[0];
            let n = len[0] as usize;
            if recv.read_exact(&mut addr_buf[2..2 + n + 2]).await.is_err() {
                return;
            }
            2 + n + 2
        }
        _ => return,
    };
    let Some((addr, _)) = TuicAddr::decode(&addr_buf[..addr_len]) else {
        return;
    };
    let Some((host, port)) = addr.into_host_port() else {
        return;
    };

    let peer = conn.remote_address();
    let policy = crate::policy::for_level(user.level);
    let _conn_guard = match stats::get().try_connect(&user.email, user.level, peer.ip()) {
        Ok(g) => g,
        Err(reason) => {
            crate::log::info!("tuic user {} rejected: {reason}", user.email);
            return;
        }
    };
    let mut rev_rx = vless::subscribe_revocation(&ctx.tag, &user.email);

    let route = RouteRequest {
        ctx_tag: &ctx.tag,
        inbound_protocol: Some(ctx.protocol),
        inbound_port: ctx.port,
        email: &user.email,
        peer,
        network: Network::Tcp,
        host: &host,
        port,
        sniffing: &ctx.sniffing,
        vless_route: None,
        from_prefix: "",
    };
    let Some(decision) = route.allow(&ctx.router, &[]).await else {
        let _ = send.finish();
        return;
    };
    let Ok(outbound_stream) = outbound::connect(&ctx.router, &decision, &host, port).await else {
        let _ = send.finish();
        return;
    };

    let traffic = stats::get()
        .traffic(&ctx.tag, &user.email, user.level, &decision.tag)
        .with_access_close(decision.access_close.clone());
    let (mut out_r, mut out_w) = tokio::io::split(outbound_stream);
    let activity = vless::Activity::new();
    let _ = tokio::select! {
        res = Box::pin(vless::relay_policy(
            vless::copy_buf_limited(
                &mut recv,
                &mut out_w,
                &activity,
                |n| traffic.up(n),
                policy.buffer_size,
                policy.speed_limit_bytes_per_sec,
            ),
            vless::copy_buf_limited(
                &mut out_r,
                &mut send,
                &activity,
                |n| traffic.down(n),
                policy.buffer_size,
                policy.speed_limit_bytes_per_sec,
            ),
            &activity,
            policy,
        )) => res,
        _ = rev_rx.cancelled() => Ok(()),
    };
    let _ = send.finish();
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_udp_packet(
    conn: &quinn::Connection,
    ctx: &Arc<vless::Context>,
    user: &TuicUser,
    hdr: TuicPacketHeader,
    payload: Vec<u8>,
    native_dgram: bool,
    assocs: &Arc<Mutex<HashMap<u16, UdpAssoc>>>,
    reasm: &Arc<Mutex<HashMap<(u16, u16), FragReassembler>>>,
) {
    let (addr, full_payload) = if hdr.frag_total <= 1 {
        (hdr.addr, payload)
    } else {
        if hdr.frag_total as usize > MAX_FRAGMENTS || hdr.frag_id >= hdr.frag_total {
            return;
        }
        let mut guard = reasm.lock().unwrap();
        let now = Instant::now();
        if guard.len() >= MAX_REASSEMBLERS {
            guard.retain(|_, v| now.duration_since(v.created) < Duration::from_secs(10));
        }
        let entry = guard
            .entry((hdr.assoc_id, hdr.pkt_id))
            .or_insert_with(|| FragReassembler {
                total: hdr.frag_total,
                received: 0,
                addr: None,
                parts: vec![None; hdr.frag_total as usize],
                created: now,
            });
        if entry.total != hdr.frag_total {
            return;
        }
        if hdr.frag_id == 0 {
            entry.addr = Some(hdr.addr);
        }
        let slot = &mut entry.parts[hdr.frag_id as usize];
        if slot.is_none() {
            *slot = Some(payload);
            entry.received += 1;
        }
        if entry.received < entry.total as usize {
            return;
        }
        let done = guard.remove(&(hdr.assoc_id, hdr.pkt_id)).unwrap();
        let Some(addr) = done.addr else {
            return;
        };
        let mut combined = Vec::new();
        for part in done.parts.into_iter().flatten() {
            combined.extend_from_slice(&part);
        }
        (addr, combined)
    };

    let Some((host, port)) = addr.into_host_port() else {
        return;
    };

    let tx = {
        let mut guard = assocs.lock().unwrap();
        let now = Instant::now();
        if let Some(a) = guard.get_mut(&hdr.assoc_id) {
            a.last_active = now;
            a.tx.clone()
        } else {
            if guard.len() >= MAX_UDP_ASSOCS {
                guard.retain(|_, v| now.duration_since(v.last_active) < Duration::from_secs(60));
                if guard.len() >= MAX_UDP_ASSOCS {
                    return;
                }
            }
            let (tx, rx) = mpsc::channel::<(Host, u16, Vec<u8>)>(128);
            guard.insert(
                hdr.assoc_id,
                UdpAssoc {
                    tx: tx.clone(),
                    last_active: now,
                },
            );
            tokio::spawn(run_udp_assoc(
                conn.clone(),
                ctx.clone(),
                user.clone(),
                hdr.assoc_id,
                native_dgram,
                rx,
                assocs.clone(),
            ));
            tx
        }
    };

    let _ = tx.try_send((host, port, full_payload));
}

async fn run_udp_assoc(
    conn: quinn::Connection,
    ctx: Arc<vless::Context>,
    user: TuicUser,
    assoc_id: u16,
    native_dgram: bool,
    mut rx: mpsc::Receiver<(Host, u16, Vec<u8>)>,
    assocs: Arc<Mutex<HashMap<u16, UdpAssoc>>>,
) {
    let peer = conn.remote_address();
    let Some((first_host, first_port, first_data)) = rx.recv().await else {
        assocs.lock().unwrap().remove(&assoc_id);
        return;
    };

    let route = RouteRequest {
        ctx_tag: &ctx.tag,
        inbound_protocol: Some(ctx.protocol),
        inbound_port: ctx.port,
        email: &user.email,
        peer,
        network: Network::Udp,
        host: &first_host,
        port: first_port,
        sniffing: &ctx.sniffing,
        vless_route: None,
        from_prefix: "",
    };
    let Some(decision) = route.allow(&ctx.router, &first_data).await else {
        assocs.lock().unwrap().remove(&assoc_id);
        return;
    };
    let Ok(cone) = ConeUdp::open(Arc::clone(&ctx.router), &decision).await else {
        assocs.lock().unwrap().remove(&assoc_id);
        return;
    };

    let traffic = stats::get()
        .traffic(&ctx.tag, &user.email, user.level, &decision.tag)
        .with_access_close(decision.access_close.clone());

    if let Ok(target) = cone.target(&first_host, first_port).await {
        if cone.send_to(&first_data, target).await.is_ok() {
            traffic.up(first_data.len());
        }
    }

    let idle_timeout = Duration::from_secs(60);
    let mut pkt_id: u16 = 0;

    loop {
        tokio::select! {
            item = tokio::time::timeout(idle_timeout, rx.recv()) => {
                match item {
                    Ok(Some((host, port, data))) => {
                        if let Ok(target) = cone.target(&host, port).await {
                            if cone.send_to(&data, target).await.is_ok() {
                                traffic.up(data.len());
                            }
                        }
                    }
                    _ => break,
                }
            }
            res = cone.recv_from_pooled() => {
                let Ok((pbuf, n, src_addr)) = res else {
                    break;
                };
                traffic.down(n);
                pkt_id = pkt_id.wrapping_add(1);
                let hdr = TuicPacketHeader {
                    assoc_id,
                    pkt_id,
                    frag_total: 1,
                    frag_id: 0,
                    size: n as u16,
                    addr: TuicAddr::Socket(src_addr),
                };
                let wire = hdr.encode(&pbuf.buf[..n]);
                if native_dgram {
                    let _ = conn.send_datagram(Bytes::from(wire));
                } else if let Ok(mut uni) = conn.open_uni().await {
                    let _ = uni.write_all(&wire).await;
                    let _ = uni.finish();
                }
            }
        }
    }

    assocs.lock().unwrap().remove(&assoc_id);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tuic_addr_and_packet_header_roundtrip() {
        let cases = [
            TuicAddr::None,
            TuicAddr::Domain("example.com".into(), 443),
            TuicAddr::Socket("192.0.2.1:53".parse().unwrap()),
            TuicAddr::Socket("[2001:db8::1]:8443".parse().unwrap()),
        ];
        for addr in cases {
            let mut buf = Vec::new();
            addr.encode(&mut buf);
            let (decoded, len) = TuicAddr::decode(&buf).unwrap();
            assert_eq!(decoded, addr);
            assert_eq!(len, buf.len());
        }

        let hdr = TuicPacketHeader {
            assoc_id: 7,
            pkt_id: 42,
            frag_total: 1,
            frag_id: 0,
            size: 5,
            addr: TuicAddr::Domain("dns.google".into(), 53),
        };
        let wire = hdr.encode(b"hello");
        let (decoded, off) = TuicPacketHeader::decode(&wire).unwrap();
        assert_eq!(decoded, hdr);
        assert_eq!(&wire[off..], b"hello");
    }
}
