//! Mux.Cool server (Xray common/mux): TCP sub-sessions and UDP packet sessions,
//! which is how Xray clients carry XUDP. Frame layout:
//! u16 meta_len | u16 id | u8 status | u8 option | [u8 network | u16 port | addr] [global id]
//! then, with OptionData, u16 data_len | data.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use xray_config::Network;

use crate::outbound::{self, ConeUdp};
use crate::routing::{Action, Decision, Router};
use crate::stats::{self, Traffic};
use crate::vless::{host_label, Host, RouteRequest, Sniffing};

pub(crate) const STATUS_NEW: u8 = 1;
pub(crate) const STATUS_KEEP: u8 = 2;
pub(crate) const STATUS_END: u8 = 3;
pub(crate) const STATUS_KEEP_ALIVE: u8 = 4;
pub(crate) const OPTION_DATA: u8 = 1;
pub(crate) const OPTION_ERROR: u8 = 2;
pub(crate) const NETWORK_TCP: u8 = 1;
pub(crate) const NETWORK_UDP: u8 = 2;
const MAX_META: usize = 512;
const MAX_SESSIONS: usize = 1024;
// Xray splits stream data into 8 KiB frames.
const STREAM_CHUNK: usize = 8 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub struct Frame {
    pub id: u16,
    pub status: u8,
    pub option: u8,
    pub target: Option<(u8, Host, u16)>,
    pub data: Option<Vec<u8>>,
    pub global_id: Option<[u8; 8]>,
}

pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Frame> {
    let meta_len = reader.read_u16().await? as usize;
    if !(4..=MAX_META).contains(&meta_len) {
        return Err(invalid("invalid mux metadata length"));
    }
    let mut meta = vec![0u8; meta_len];
    reader.read_exact(&mut meta).await?;
    let id = u16::from_be_bytes([meta[0], meta[1]]);
    let (status, option) = (meta[2], meta[3]);

    let mut target = None;
    let mut global_id = None;
    // A Keep frame may carry a per-packet UDP address; the flag byte must be checked first.
    if status == STATUS_NEW || (status == STATUS_KEEP && meta.len() > 4 && meta[4] == NETWORK_UDP) {
        if meta.len() <= 4 {
            return Err(invalid("short mux metadata"));
        }
        let network = meta[4];
        if network != NETWORK_TCP && network != NETWORK_UDP {
            return Err(invalid("unknown mux network"));
        }
        let (host, port, used) =
            parse_port_addr(&meta[5..]).ok_or_else(|| invalid("bad mux address"))?;
        target = Some((network, host, port));
        if status == STATUS_NEW && (option & OPTION_DATA != 0) && network == NETWORK_UDP {
            let rem = &meta[5 + used..];
            if rem.len() >= 8 {
                let mut gid = [0u8; 8];
                gid.copy_from_slice(&rem[..8]);
                if gid != [0u8; 8] {
                    global_id = Some(gid);
                }
            }
        }
    }

    let data = if option & OPTION_DATA != 0 {
        let len = reader.read_u16().await? as usize;
        let mut data = vec![0u8; len];
        reader.read_exact(&mut data).await?;
        Some(data)
    } else {
        None
    };
    Ok(Frame {
        id,
        status,
        option,
        target,
        data,
        global_id,
    })
}

fn parse_port_addr(buf: &[u8]) -> Option<(Host, u16, usize)> {
    let port = u16::from_be_bytes([*buf.first()?, *buf.get(1)?]);
    let (host, used) = match *buf.get(2)? {
        1 => (
            Host::Ip(IpAddr::from(<[u8; 4]>::try_from(buf.get(3..7)?).ok()?)),
            7,
        ),
        2 => {
            let len = *buf.get(3)? as usize;
            let name = std::str::from_utf8(buf.get(4..4 + len)?).ok()?;
            let host = name
                .parse::<IpAddr>()
                .map_or_else(|_| Host::Domain(name.to_owned()), Host::Ip);
            (host, 4 + len)
        }
        3 => (
            Host::Ip(IpAddr::from(<[u8; 16]>::try_from(buf.get(3..19)?).ok()?)),
            19,
        ),
        _ => return None,
    };
    Some((host, port, used))
}

/// Encodes a server-to-client frame. `udp_from` marks a UDP packet's source.
pub fn encode_frame(
    id: u16,
    status: u8,
    option: u8,
    udp_from: Option<SocketAddr>,
    data: Option<&[u8]>,
) -> Bytes {
    let mut meta = BytesMut::with_capacity(32);
    meta.put_u16(id);
    meta.put_u8(status);
    meta.put_u8(option);
    if let Some(addr) = udp_from {
        meta.put_u8(NETWORK_UDP);
        meta.put_u16(addr.port());
        match addr.ip() {
            IpAddr::V4(ip) => {
                meta.put_u8(1);
                meta.put_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                meta.put_u8(3);
                meta.put_slice(&ip.octets());
            }
        }
    }
    let mut out = BytesMut::with_capacity(2 + meta.len() + data.map_or(0, |d| 2 + d.len()));
    out.put_u16(meta.len() as u16);
    out.put_slice(&meta);
    if let Some(data) = data {
        out.put_u16(data.len() as u16);
        out.put_slice(data);
    }
    out.freeze()
}

fn end_frame(id: u16, error: bool) -> Bytes {
    encode_frame(
        id,
        STATUS_END,
        if error { OPTION_ERROR } else { 0 },
        None,
        None,
    )
}

pub struct Info {
    pub peer: SocketAddr,
    pub tag: String,
    pub protocol: &'static str,
    pub port: u16,
    pub email: String,
    pub level: u32,
    pub router: Arc<Router>,
    pub sniffing: Sniffing,
    /// Xray's `VlessRoute` for the mux session's sub-connections.
    pub vless_route: Option<u32>,
}

struct Packet {
    data: Bytes,
    dest: Option<(Host, u16)>,
}

type DownlinkSender = Arc<std::sync::RwLock<Option<(u16, mpsc::Sender<Bytes>)>>>;

struct XudpSessionState {
    downlink: DownlinkSender,
    uplink: mpsc::Sender<Packet>,
    expire_at: Arc<std::sync::atomic::AtomicU64>,
}

const MAX_XUDP_SESSIONS: usize = 8192;
const MAX_RESOLVED_CACHE: usize = 256;
const RESOLVED_TTL: std::time::Duration = std::time::Duration::from_secs(60);

static XUDP_MANAGER: std::sync::LazyLock<
    std::sync::RwLock<HashMap<[u8; 8], Arc<XudpSessionState>>>,
> = std::sync::LazyLock::new(|| std::sync::RwLock::new(HashMap::new()));

/// Expires the worker only when the closing session still owns the downlink,
/// so a stale session cannot detach a connection that took the flow over.
fn detach_xudp(gid: [u8; 8], id: u16, out: &mpsc::Sender<Bytes>) {
    let mgr = XUDP_MANAGER
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(state) = mgr.get(&gid) {
        let mut link = state
            .downlink
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*link {
            Some((cur, tx)) if *cur == id && tx.same_channel(out) => {}
            _ => return,
        }
        *link = None;
        drop(link);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        state
            .expire_at
            .store(now + 60, std::sync::atomic::Ordering::Relaxed);
    }
}

struct Session {
    input: mpsc::Sender<Packet>,
    udp: bool,
    xudp: Option<([u8; 8], u16, mpsc::Sender<Bytes>)>,
    task: Option<JoinHandle<()>>,
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(t) = self.task.take() {
            t.abort();
        }
        if let Some((gid, id, out)) = &self.xudp {
            detach_xudp(*gid, *id, out);
        }
    }
}

pub async fn serve<R, W>(uplink: &mut R, downlink: &mut W, info: &Info) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (out_tx, mut out_rx) = mpsc::channel::<Bytes>(256);
    let mut sessions: HashMap<u16, Session> = HashMap::new();

    let reader = async {
        loop {
            let frame = match read_frame(uplink).await {
                Ok(frame) => frame,
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(e),
            };
            // Finished workers keep their entry until the client sends END;
            // prune them so idle clients cannot exhaust the session table.
            sessions
                .retain(|_, session| session.task.as_ref().is_none_or(|task| !task.is_finished()));
            match frame.status {
                STATUS_NEW => {
                    let Some((network, mut host, port)) = frame.target else {
                        return Err(invalid("mux new frame without target"));
                    };
                    if let Host::Domain(ref d) = host {
                        if d == "reverse" {
                            continue;
                        }
                    }
                    if sessions.len() >= MAX_SESSIONS {
                        let _ = out_tx.send(end_frame(frame.id, true)).await;
                        continue;
                    }
                    let udp = network == NETWORK_UDP;
                    let route = RouteRequest {
                        ctx_tag: &info.tag,
                        inbound_protocol: Some(info.protocol),
                        inbound_port: info.port,
                        email: &info.email,
                        peer: info.peer,
                        network: if udp { Network::Udp } else { Network::Tcp },
                        host: &host,
                        port,
                        sniffing: &info.sniffing,
                        vless_route: info.vless_route,
                        from_prefix: "tcp",
                    };
                    let Some(decision) = route
                        .allow(&info.router, frame.data.as_deref().unwrap_or_default())
                        .await
                    else {
                        let _ = out_tx.send(end_frame(frame.id, true)).await;
                        continue;
                    };
                    if let Action::Block(block) = &decision.action {
                        if let Some(resp) = block.response() {
                            if !udp {
                                let _ = out_tx
                                    .send(encode_frame(
                                        frame.id,
                                        STATUS_KEEP,
                                        OPTION_DATA,
                                        None,
                                        Some(resp),
                                    ))
                                    .await;
                            }
                        }
                        let _ = out_tx.send(end_frame(frame.id, false)).await;
                        continue;
                    }
                    let data = frame.data.as_deref().unwrap_or_default();
                    info.sniffing.override_host(data, &mut host);
                    let traffic = stats::get()
                        .traffic(&info.tag, &info.email, info.level, &decision.tag)
                        .with_access_close(decision.access_close.clone());
                    let dial = Dial {
                        level: info.level,
                        router: info.router.clone(),
                        decision,
                        traffic,
                    };
                    if let (true, Some(gid)) = (udp, frame.global_id) {
                        let existing = {
                            let mut mgr = XUDP_MANAGER
                                .write()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0);
                            mgr.retain(|_, s| {
                                let exp = s.expire_at.load(std::sync::atomic::Ordering::Relaxed);
                                exp == 0 || now < exp
                            });
                            if let Some(s) = mgr.get(&gid) {
                                *s.downlink
                                    .write()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                    Some((frame.id, out_tx.clone()));
                                s.expire_at.store(0, std::sync::atomic::Ordering::Relaxed);
                                Some(s.clone())
                            } else {
                                None
                            }
                        };

                        if let Some(state) = existing {
                            let session = Session {
                                input: state.uplink.clone(),
                                udp: true,
                                xudp: Some((gid, frame.id, out_tx.clone())),
                                task: None,
                            };
                            if let Some(data) = frame.data {
                                forward(
                                    &session,
                                    Packet {
                                        data: data.into(),
                                        dest: None,
                                    },
                                )
                                .await;
                            }
                            // A re-sent NEW replaces this connection's own session for
                            // the flow; its drop must not detach the new owner.
                            if let Some(mut old) = sessions.remove(&frame.id) {
                                if old.xudp.as_ref().is_some_and(|(g, ..)| *g == gid) {
                                    old.xudp = None;
                                }
                            }
                            sessions.insert(frame.id, session);
                            continue;
                        }

                        let (tx, rx) = mpsc::channel(64);
                        let downlink =
                            Arc::new(std::sync::RwLock::new(Some((frame.id, out_tx.clone()))));
                        let expire_at = Arc::new(std::sync::atomic::AtomicU64::new(0));
                        let state = Arc::new(XudpSessionState {
                            downlink: downlink.clone(),
                            uplink: tx.clone(),
                            expire_at: expire_at.clone(),
                        });
                        let inserted = {
                            let mut mgr = XUDP_MANAGER
                                .write()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if mgr.len() >= MAX_XUDP_SESSIONS {
                                false
                            } else {
                                mgr.insert(gid, state);
                                true
                            }
                        };
                        if !inserted {
                            crate::log::warn!(
                                "mux: XUDP global session limit ({MAX_XUDP_SESSIONS}) reached"
                            );
                            let _ = out_tx.send(end_frame(frame.id, true)).await;
                            continue;
                        }
                        tokio::spawn(xudp_worker(
                            gid,
                            (host, port),
                            rx,
                            downlink,
                            expire_at,
                            dial,
                        ));
                        let session = Session {
                            input: tx,
                            udp: true,
                            xudp: Some((gid, frame.id, out_tx.clone())),
                            task: None,
                        };
                        if let Some(data) = frame.data {
                            forward(
                                &session,
                                Packet {
                                    data: data.into(),
                                    dest: None,
                                },
                            )
                            .await;
                        }
                        sessions.insert(frame.id, session);
                        continue;
                    }

                    let (tx, rx) = mpsc::channel(64);
                    let out = out_tx.clone();
                    let id = frame.id;
                    let task = if udp {
                        tokio::spawn(udp_session(id, (host, port), rx, out, dial))
                    } else {
                        tokio::spawn(tcp_session(id, (host, port), rx, out, dial))
                    };
                    let session = Session {
                        input: tx,
                        udp,
                        xudp: None,
                        task: Some(task),
                    };
                    if let Some(data) = frame.data {
                        forward(
                            &session,
                            Packet {
                                data: data.into(),
                                dest: None,
                            },
                        )
                        .await;
                    }
                    sessions.insert(frame.id, session);
                }
                STATUS_KEEP => {
                    let Some(data) = frame.data else { continue };
                    match sessions.get(&frame.id) {
                        Some(session) => {
                            let dest = frame.target.map(|(_, host, port)| (host, port));
                            forward(
                                session,
                                Packet {
                                    data: data.into(),
                                    dest,
                                },
                            )
                            .await;
                        }
                        // Tell the client this session is gone.
                        None => {
                            let _ = out_tx.send(end_frame(frame.id, false)).await;
                        }
                    }
                }
                STATUS_END => {
                    sessions.remove(&frame.id);
                }
                STATUS_KEEP_ALIVE => {}
                _ => return Err(invalid("unknown mux status")),
            }
        }
    };
    let writer = async {
        while let Some(frame) = out_rx.recv().await {
            downlink.write_all(&frame).await?;
            downlink.flush().await?;
        }
        Ok::<(), io::Error>(())
    };
    tokio::select! {
        result = reader => result,
        result = writer => result,
    }
}

async fn forward(session: &Session, packet: Packet) {
    if session.udp {
        // Drop UDP under pressure instead of stalling every other session.
        let _ = session.input.try_send(packet);
    } else {
        let _ = session.input.send(packet).await;
    }
}

/// Where a sub-session's traffic goes after routing.
struct Dial {
    level: u32,
    router: Arc<Router>,
    decision: Decision,
    traffic: Traffic,
}

async fn tcp_session(
    id: u16,
    target: (Host, u16),
    mut input: mpsc::Receiver<Packet>,
    out: mpsc::Sender<Bytes>,
    dial: Dial,
) {
    let result: io::Result<()> = async {
        let conn_idle = crate::policy::for_level(dial.level).conn_idle;
        let stream = outbound::connect(&dial.router, &dial.decision, &target.0, target.1).await?;
        let (mut r, mut w) = tokio::io::split(stream);
        let up = async {
            while let Some(packet) = input.recv().await {
                w.write_all(&packet.data).await?;
                dial.traffic.up(packet.data.len());
            }
            w.shutdown().await
        };
        let down = async {
            let mut buf = vec![0u8; STREAM_CHUNK];
            loop {
                let n = timeout(conn_idle, r.read(&mut buf))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "idle"))??;
                if n == 0 {
                    return Ok(());
                }
                dial.traffic.down(n);
                let frame = encode_frame(id, STATUS_KEEP, OPTION_DATA, None, Some(&buf[..n]));
                out.send(frame)
                    .await
                    .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
            }
        };
        tokio::pin!(up);
        tokio::select! {
            result = &mut up => { result?; Ok(()) }
            result = down => result,
        }
    }
    .await;
    if let Err(e) = &result {
        crate::log::debug!("mux tcp session {id} ended: {e}");
    }
    let _ = out.send(end_frame(id, result.is_err())).await;
}

fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

async fn xudp_worker(
    gid: [u8; 8],
    target: (Host, u16),
    mut input: mpsc::Receiver<Packet>,
    downlink: DownlinkSender,
    expire_at: Arc<std::sync::atomic::AtomicU64>,
    dial: Dial,
) {
    let result: io::Result<()> = async {
        let conn_idle = crate::policy::for_level(dial.level).conn_idle;
        let cone = ConeUdp::open(dial.router.clone(), &dial.decision).await?;
        let mut resolved: HashMap<(String, u16), (SocketAddr, tokio::time::Instant)> =
            HashMap::new();
        let last_active = std::sync::atomic::AtomicU64::new(unix_secs());
        let up = async {
            while let Some(packet) = input.recv().await {
                last_active.store(unix_secs(), std::sync::atomic::Ordering::Relaxed);
                // Keep frames carry an empty payload; Xray sends nothing for them.
                if packet.data.is_empty() {
                    continue;
                }
                let (host, port) = packet
                    .dest
                    .as_ref()
                    .map_or((&target.0, target.1), |(h, p)| (h, *p));
                let key = (host_label(host), port);
                let now = tokio::time::Instant::now();
                let cached = resolved
                    .get(&key)
                    .filter(|(_, at)| now.duration_since(*at) < RESOLVED_TTL)
                    .map(|(addr, _)| *addr);
                let addr = match cached {
                    Some(addr) => addr,
                    None => match cone.target(host, port).await {
                        Ok(addr) => {
                            if resolved.len() >= MAX_RESOLVED_CACHE {
                                resolved
                                    .retain(|_, (_, at)| now.duration_since(*at) < RESOLVED_TTL);
                                if resolved.len() >= MAX_RESOLVED_CACHE {
                                    resolved.clear();
                                }
                            }
                            resolved.insert(key, (addr, now));
                            addr
                        }
                        Err(e) => {
                            crate::log::debug!("mux xudp {gid:?}: {e}");
                            continue;
                        }
                    },
                };
                match cone.send_to(&packet.data, addr).await {
                    Ok(()) => dial.traffic.up(packet.data.len()),
                    Err(e) => crate::log::debug!("mux xudp {gid:?} send to {addr}: {e}"),
                }
            }
            Ok::<(), io::Error>(())
        };
        let down = async {
            loop {
                let exp = expire_at.load(std::sync::atomic::Ordering::Relaxed);
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                if exp != 0 && now >= exp {
                    return Ok::<(), io::Error>(());
                }

                let recv_res =
                    timeout(std::time::Duration::from_secs(5), cone.recv_from_pooled()).await;
                let (pooled, n, from) = match recv_res {
                    Ok(Ok(triple)) => triple,
                    Ok(Err(e)) => return Err(e),
                    Err(_) => {
                        let exp = expire_at.load(std::sync::atomic::Ordering::Relaxed);
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        if exp != 0 && now >= exp {
                            return Ok(());
                        }
                        let idle = now
                            .saturating_sub(last_active.load(std::sync::atomic::Ordering::Relaxed));
                        if idle >= conn_idle.as_secs() {
                            return Ok(());
                        }
                        continue;
                    }
                };
                dial.traffic.down(n);
                last_active.store(unix_secs(), std::sync::atomic::Ordering::Relaxed);

                let current_downlink = downlink
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                if let Some((id, ref out)) = current_downlink {
                    let frame = encode_frame(
                        id,
                        STATUS_KEEP,
                        OPTION_DATA,
                        Some(from),
                        Some(&pooled.buf[..n]),
                    );
                    drop(pooled);
                    if out.send(frame).await.is_err() {
                        *downlink
                            .write()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                        expire_at.store(now + 60, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }
        };
        tokio::select! {
            result = up => result,
            result = down => result,
        }
    }
    .await;
    if let Err(e) = &result {
        crate::log::debug!("mux xudp worker {gid:?} ended: {e}");
    }
    let mut mgr = XUDP_MANAGER
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if mgr
        .get(&gid)
        .is_some_and(|s| Arc::ptr_eq(&s.downlink, &downlink))
    {
        mgr.remove(&gid);
    }
}

/// Full-cone UDP: one socket per session, any destination, replies tagged
/// with their source address.
async fn udp_session(
    id: u16,
    target: (Host, u16),
    mut input: mpsc::Receiver<Packet>,
    out: mpsc::Sender<Bytes>,
    dial: Dial,
) {
    let result: io::Result<()> = async {
        let conn_idle = crate::policy::for_level(dial.level).conn_idle;
        let cone = ConeUdp::open(dial.router.clone(), &dial.decision).await?;
        let mut resolved: HashMap<(String, u16), (SocketAddr, tokio::time::Instant)> =
            HashMap::new();
        let up = async {
            while let Some(packet) = input.recv().await {
                if packet.data.is_empty() {
                    continue;
                }
                let (host, port) = packet
                    .dest
                    .as_ref()
                    .map_or((&target.0, target.1), |(h, p)| (h, *p));
                let key = (host_label(host), port);
                let now = tokio::time::Instant::now();
                let cached = resolved
                    .get(&key)
                    .filter(|(_, at)| now.duration_since(*at) < RESOLVED_TTL)
                    .map(|(addr, _)| *addr);
                let addr = match cached {
                    Some(addr) => addr,
                    None => match cone.target(host, port).await {
                        Ok(addr) => {
                            if resolved.len() >= MAX_RESOLVED_CACHE {
                                resolved
                                    .retain(|_, (_, at)| now.duration_since(*at) < RESOLVED_TTL);
                                if resolved.len() >= MAX_RESOLVED_CACHE {
                                    resolved.clear();
                                }
                            }
                            resolved.insert(key, (addr, now));
                            addr
                        }
                        Err(e) => {
                            crate::log::debug!("mux udp {id}: {e}");
                            continue;
                        }
                    },
                };
                match cone.send_to(&packet.data, addr).await {
                    Ok(()) => dial.traffic.up(packet.data.len()),
                    Err(e) => crate::log::debug!("mux udp {id} send to {addr}: {e}"),
                }
            }
            Ok::<(), io::Error>(())
        };
        let down = async {
            loop {
                let (pooled, n, from) = timeout(conn_idle, cone.recv_from_pooled())
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "idle"))??;
                dial.traffic.down(n);
                let frame = encode_frame(
                    id,
                    STATUS_KEEP,
                    OPTION_DATA,
                    Some(from),
                    Some(&pooled.buf[..n]),
                );
                drop(pooled);
                out.send(frame)
                    .await
                    .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
            }
        };
        tokio::select! {
            result = up => result,
            result = down => result,
        }
    }
    .await;
    if let Err(e) = &result {
        crate::log::debug!("mux udp session {id} ended: {e}");
    }
    let _ = out.send(end_frame(id, result.is_err())).await;
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MuxUdp443 {
    Reject,
    Allow,
    Skip,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MuxSettings {
    pub enabled: bool,
    pub concurrency: i16,
    pub xudp_concurrency: i16,
    pub udp443: MuxUdp443,
}

impl MuxSettings {
    /// Reads `mux` as Xray's Go decoder does: `concurrency` and
    /// `xudpConcurrency` are `int16` fields, so strings and out-of-range
    /// numbers reject the config instead of silently wrapping.
    pub fn parse(v: Option<&serde_json::Value>) -> Result<Option<Self>, String> {
        let Some(v) = v else {
            return Ok(None);
        };
        if v.is_null() {
            return Ok(None);
        }
        let object = v.as_object().ok_or("mux must be an object")?;
        let enabled = match object.get("enabled") {
            None | Some(serde_json::Value::Null) => false,
            Some(serde_json::Value::Bool(enabled)) => *enabled,
            Some(_) => return Err("mux.enabled must be a boolean".into()),
        };
        if !enabled {
            return Ok(None);
        }
        let concurrency = mux_int16(object.get("concurrency"), "concurrency")?.unwrap_or(8);
        let xudp_concurrency =
            mux_int16(object.get("xudpConcurrency"), "xudpConcurrency")?.unwrap_or(16);
        let udp443_str = match object.get("xudpProxyUDP443") {
            None | Some(serde_json::Value::Null) => "reject",
            Some(serde_json::Value::String(value)) => value,
            Some(_) => return Err("mux.xudpProxyUDP443 must be a string".into()),
        };
        let udp443 = match udp443_str.to_ascii_lowercase().as_str() {
            "allow" => MuxUdp443::Allow,
            "skip" => MuxUdp443::Skip,
            _ => MuxUdp443::Reject,
        };
        Ok(Some(Self {
            enabled,
            concurrency: if concurrency == 0 { 8 } else { concurrency },
            xudp_concurrency: if xudp_concurrency == 0 {
                16
            } else {
                xudp_concurrency
            },
            udp443,
        }))
    }
}

fn mux_int16(value: Option<&serde_json::Value>, key: &str) -> Result<Option<i16>, String> {
    match value {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Number(number)) => number
            .as_i64()
            .and_then(|value| i16::try_from(value).ok())
            .map(Some)
            .ok_or_else(|| format!("mux.{key} is out of range for int16")),
        Some(_) => Err(format!("mux.{key} must be a number")),
    }
}

pub struct MuxClientPool {
    pub concurrency: u16,
    parents: tokio::sync::Mutex<Vec<Arc<MuxParent>>>,
}

struct MuxParent {
    writer_tx: mpsc::Sender<Bytes>,
    sessions: Arc<tokio::sync::Mutex<HashMap<u16, mpsc::Sender<Bytes>>>>,
    active_count: Arc<std::sync::atomic::AtomicU16>,
    next_id: std::sync::atomic::AtomicU16,
    concurrency: u16,
    is_closed: Arc<std::sync::atomic::AtomicBool>,
}

impl MuxClientPool {
    pub fn new(concurrency: u16) -> Self {
        Self {
            concurrency: if concurrency == 0 { 8 } else { concurrency },
            parents: tokio::sync::Mutex::new(Vec::new()),
        }
    }

    pub async fn open_sub_session<F, Fut>(
        &self,
        open_parent: F,
        host: &Host,
        port: u16,
    ) -> io::Result<Box<dyn crate::outbound::Stream>>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = io::Result<Box<dyn crate::outbound::Stream>>>,
    {
        use std::sync::atomic::Ordering;

        let mut parents = self.parents.lock().await;
        parents.retain(|p| !p.is_closed.load(Ordering::Relaxed));

        let parent = match parents
            .iter()
            .find(|p| p.active_count.load(Ordering::Relaxed) < p.concurrency)
        {
            Some(p) => Arc::clone(p),
            None => {
                let raw_stream = open_parent().await?;
                let (reader, writer) = tokio::io::split(raw_stream);
                let (writer_tx, mut writer_rx) = mpsc::channel::<Bytes>(512);
                let sessions: Arc<tokio::sync::Mutex<HashMap<u16, mpsc::Sender<Bytes>>>> =
                    Arc::new(tokio::sync::Mutex::new(HashMap::new()));
                let is_closed = Arc::new(std::sync::atomic::AtomicBool::new(false));

                let is_closed_w = Arc::clone(&is_closed);
                tokio::spawn(async move {
                    let mut writer = writer;
                    while let Some(bytes) = writer_rx.recv().await {
                        if writer.write_all(&bytes).await.is_err() || writer.flush().await.is_err()
                        {
                            is_closed_w.store(true, Ordering::Relaxed);
                            break;
                        }
                    }
                });

                let sessions_r = Arc::clone(&sessions);
                let is_closed_r = Arc::clone(&is_closed);
                tokio::spawn(async move {
                    let mut reader = reader;
                    while let Ok(frame) = read_frame(&mut reader).await {
                        match frame.status {
                            STATUS_KEEP => {
                                let tx = sessions_r.lock().await.get(&frame.id).cloned();
                                if let (Some(tx), Some(data)) = (tx, frame.data) {
                                    let _ = tx.send(Bytes::from(data)).await;
                                }
                            }
                            STATUS_END => {
                                let mut lock = sessions_r.lock().await;
                                lock.remove(&frame.id);
                            }
                            _ => {}
                        }
                    }
                    is_closed_r.store(true, Ordering::Relaxed);
                    let mut lock = sessions_r.lock().await;
                    lock.clear();
                });

                let p = Arc::new(MuxParent {
                    writer_tx,
                    sessions,
                    active_count: Arc::new(std::sync::atomic::AtomicU16::new(0)),
                    next_id: std::sync::atomic::AtomicU16::new(1),
                    concurrency: self.concurrency,
                    is_closed,
                });
                parents.push(Arc::clone(&p));
                p
            }
        };
        drop(parents);

        let session_id = loop {
            let id = parent.next_id.fetch_add(1, Ordering::Relaxed);
            let id = if id == 0 {
                parent.next_id.store(2, Ordering::Relaxed);
                1
            } else {
                id
            };
            let s = parent.sessions.lock().await;
            if !s.contains_key(&id) {
                break id;
            }
        };

        let (sub_tx, sub_rx) = mpsc::channel(64);
        {
            let mut s = parent.sessions.lock().await;
            s.insert(session_id, sub_tx);
            parent.active_count.fetch_add(1, Ordering::Relaxed);
        }

        let target = xray_routing::Target::new(
            match host {
                Host::Ip(ip) => xray_routing::TargetAddr::Ip(*ip),
                Host::Domain(d) => xray_routing::TargetAddr::Domain(d.clone()),
            },
            port,
            xray_routing::Network::Tcp,
        );
        let new_frame = xray_proxy::mux::Frame {
            session_id,
            status: xray_proxy::mux::Status::New,
            error: false,
            target: Some(target),
            global_id: None,
            payload: None,
        };
        let wire = xray_proxy::mux::encode(&new_frame)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        parent
            .writer_tx
            .send(Bytes::from(wire))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "Mux parent closed"))?;

        Ok(Box::new(MuxSubStream {
            session_id,
            writer_tx: parent.writer_tx.clone(),
            sessions: Arc::clone(&parent.sessions),
            active_count: Arc::clone(&parent.active_count),
            rx: sub_rx,
            buffer: Bytes::new(),
            closed: false,
            reserving: None,
        }))
    }
}

pub struct MuxSubStream {
    session_id: u16,
    writer_tx: mpsc::Sender<Bytes>,
    sessions: Arc<tokio::sync::Mutex<HashMap<u16, mpsc::Sender<Bytes>>>>,
    active_count: Arc<std::sync::atomic::AtomicU16>,
    rx: mpsc::Receiver<Bytes>,
    buffer: Bytes,
    closed: bool,
    reserving: Option<ReserveFuture>,
}

type ReserveFuture = std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = Result<mpsc::OwnedPermit<Bytes>, mpsc::error::SendError<()>>,
            > + Send,
    >,
>;

impl AsyncRead for MuxSubStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if !self.buffer.is_empty() {
            let to_read = std::cmp::min(buf.remaining(), self.buffer.len());
            buf.put_slice(&self.buffer.split_to(to_read));
            return std::task::Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            std::task::Poll::Ready(Some(chunk)) => {
                let to_read = std::cmp::min(buf.remaining(), chunk.len());
                buf.put_slice(&chunk[..to_read]);
                if to_read < chunk.len() {
                    self.buffer = chunk.slice(to_read..);
                }
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(None) => std::task::Poll::Ready(Ok(())),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl AsyncWrite for MuxSubStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        if self.closed {
            return std::task::Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Mux session closed",
            )));
        }
        let chunk_len = std::cmp::min(buf.len(), 8192);
        let frame = xray_proxy::mux::Frame {
            session_id: self.session_id,
            status: xray_proxy::mux::Status::Keep,
            error: false,
            target: None,
            global_id: None,
            payload: Some(&buf[..chunk_len]),
        };
        let wire = xray_proxy::mux::encode(&frame)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let this = self.get_mut();
        let wire = Bytes::from(wire);
        if this.reserving.is_none() {
            match this.writer_tx.try_send(wire.clone()) {
                Ok(()) => return std::task::Poll::Ready(Ok(chunk_len)),
                Err(mpsc::error::TrySendError::Full(_)) => {}
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return std::task::Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "Mux parent closed",
                    )));
                }
            }
        }
        let tx = this.writer_tx.clone();
        let fut = this
            .reserving
            .get_or_insert_with(|| Box::pin(tx.reserve_owned()));
        match fut.as_mut().poll(cx) {
            std::task::Poll::Ready(Ok(permit)) => {
                this.reserving = None;
                permit.send(wire);
                std::task::Poll::Ready(Ok(chunk_len))
            }
            std::task::Poll::Ready(Err(_)) => {
                this.reserving = None;
                std::task::Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "Mux parent closed",
                )))
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if !self.closed {
            self.closed = true;
            self.send_end();
        }
        std::task::Poll::Ready(Ok(()))
    }
}

impl MuxSubStream {
    /// Queues the End frame; when the writer channel is full it waits for room in a task.
    fn send_end(&self) {
        let end = end_frame(self.session_id, false);
        if let Err(mpsc::error::TrySendError::Full(end)) = self.writer_tx.try_send(end) {
            let tx = self.writer_tx.clone();
            tokio::spawn(async move {
                let _ = tx.send(end).await;
            });
        }
    }
}

impl Drop for MuxSubStream {
    fn drop(&mut self) {
        if !self.closed {
            self.closed = true;
            self.send_end();
        }
        self.active_count
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        let sessions = Arc::clone(&self.sessions);
        let id = self.session_id;
        tokio::spawn(async move {
            let mut s = sessions.lock().await;
            s.remove(&id);
        });
    }
}

#[derive(Clone)]
pub struct ReversePortal {
    pub tag: String,
    parents: Arc<tokio::sync::Mutex<Vec<Arc<MuxParent>>>>,
}

impl std::fmt::Debug for ReversePortal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReversePortal")
            .field("tag", &self.tag)
            .finish()
    }
}

impl ReversePortal {
    pub fn new(tag: String) -> Self {
        Self {
            tag,
            parents: Arc::new(tokio::sync::Mutex::new(Vec::new())),
        }
    }

    pub async fn add_parent<S>(&self, raw_stream: S)
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        use std::sync::atomic::Ordering;
        let (reader, writer) = tokio::io::split(raw_stream);
        let (writer_tx, mut writer_rx) = mpsc::channel::<Bytes>(512);
        let sessions: Arc<tokio::sync::Mutex<HashMap<u16, mpsc::Sender<Bytes>>>> =
            Arc::new(tokio::sync::Mutex::new(HashMap::new()));
        let is_closed = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let is_closed_w = Arc::clone(&is_closed);
        tokio::spawn(async move {
            let mut writer = writer;
            while let Some(bytes) = writer_rx.recv().await {
                if writer.write_all(&bytes).await.is_err() || writer.flush().await.is_err() {
                    is_closed_w.store(true, Ordering::Relaxed);
                    break;
                }
            }
        });

        let sessions_r = Arc::clone(&sessions);
        let is_closed_r = Arc::clone(&is_closed);
        tokio::spawn(async move {
            let mut reader = reader;
            while let Ok(frame) = read_frame(&mut reader).await {
                match frame.status {
                    STATUS_KEEP => {
                        let tx = sessions_r.lock().await.get(&frame.id).cloned();
                        if let (Some(tx), Some(data)) = (tx, frame.data) {
                            let _ = tx.send(Bytes::from(data)).await;
                        }
                    }
                    STATUS_END => {
                        let mut lock = sessions_r.lock().await;
                        lock.remove(&frame.id);
                    }
                    _ => {}
                }
            }
            is_closed_r.store(true, Ordering::Relaxed);
            let mut lock = sessions_r.lock().await;
            lock.clear();
        });

        let p = Arc::new(MuxParent {
            writer_tx: writer_tx.clone(),
            sessions,
            active_count: Arc::new(std::sync::atomic::AtomicU16::new(0)),
            next_id: std::sync::atomic::AtomicU16::new(2),
            concurrency: 256,
            is_closed: Arc::clone(&is_closed),
        });

        {
            let mut parents = self.parents.lock().await;
            parents.retain(|p| !p.is_closed.load(Ordering::Relaxed));
            parents.push(Arc::clone(&p));
        }

        // Send initial heartbeat to udp:reverse:0 (session 1)
        let ctrl_target = xray_routing::Target::new(
            xray_routing::TargetAddr::Domain("reverse".to_string()),
            0,
            xray_routing::Network::Udp,
        );
        let ctrl_frame = xray_proxy::mux::Frame {
            session_id: 1,
            status: xray_proxy::mux::Status::New,
            error: false,
            target: Some(ctrl_target),
            global_id: None,
            payload: Some(&[0x08, 0x00]),
        };
        if let Ok(wire) = xray_proxy::mux::encode(&ctrl_frame) {
            let _ = writer_tx.send(Bytes::from(wire)).await;
        }

        let is_closed_hb = Arc::clone(&is_closed);
        let writer_tx_hb = writer_tx.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(2));
            while !is_closed_hb.load(Ordering::Relaxed) {
                interval.tick().await;
                let ping_frame = xray_proxy::mux::Frame {
                    session_id: 1,
                    status: xray_proxy::mux::Status::Keep,
                    error: false,
                    target: None,
                    global_id: None,
                    payload: Some(&[0x08, 0x00]),
                };
                if let Ok(wire) = xray_proxy::mux::encode(&ping_frame) {
                    if writer_tx_hb.send(Bytes::from(wire)).await.is_err() {
                        break;
                    }
                }
            }
        });
    }

    pub async fn connect(
        &self,
        host: &Host,
        port: u16,
    ) -> io::Result<Box<dyn crate::outbound::Stream>> {
        self.open_sub_session(host, port, xray_routing::Network::Tcp)
            .await
    }

    async fn open_sub_session(
        &self,
        host: &Host,
        port: u16,
        network: xray_routing::Network,
    ) -> io::Result<Box<dyn crate::outbound::Stream>> {
        use std::sync::atomic::Ordering;

        let mut parents = self.parents.lock().await;
        parents.retain(|p| !p.is_closed.load(Ordering::Relaxed));

        let parent = parents
            .iter()
            .find(|p| p.active_count.load(Ordering::Relaxed) < p.concurrency)
            .cloned()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "no reverse connection available",
                )
            })?;

        let session_id = loop {
            let id = parent.next_id.fetch_add(1, Ordering::Relaxed);
            let id = if id <= 1 {
                parent.next_id.store(2, Ordering::Relaxed);
                2
            } else {
                id
            };
            let s = parent.sessions.lock().await;
            if !s.contains_key(&id) {
                break id;
            }
        };

        let (sub_tx, sub_rx) = mpsc::channel(64);
        {
            let mut s = parent.sessions.lock().await;
            s.insert(session_id, sub_tx);
            parent.active_count.fetch_add(1, Ordering::Relaxed);
        }

        let target = xray_routing::Target::new(
            match host {
                Host::Ip(ip) => xray_routing::TargetAddr::Ip(*ip),
                Host::Domain(d) => xray_routing::TargetAddr::Domain(d.clone()),
            },
            port,
            network,
        );
        let new_frame = xray_proxy::mux::Frame {
            session_id,
            status: xray_proxy::mux::Status::New,
            error: false,
            target: Some(target),
            global_id: None,
            payload: None,
        };
        let wire = xray_proxy::mux::encode(&new_frame)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        parent
            .writer_tx
            .send(Bytes::from(wire))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "Mux parent closed"))?;

        Ok(Box::new(MuxSubStream {
            session_id,
            writer_tx: parent.writer_tx.clone(),
            sessions: Arc::clone(&parent.sessions),
            active_count: Arc::clone(&parent.active_count),
            rx: sub_rx,
            buffer: Bytes::new(),
            closed: false,
            reserving: None,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mux_settings_reject_xray_type_errors() {
        let parse = |value: serde_json::Value| MuxSettings::parse(Some(&value));
        assert!(parse(serde_json::json!({"enabled": true}))
            .unwrap()
            .is_some());
        assert!(parse(serde_json::json!({"enabled": false}))
            .unwrap()
            .is_none());
        assert!(parse(serde_json::json!({"enabled": "true"})).is_err());
        assert!(parse(serde_json::json!({"enabled": true, "concurrency": "8"})).is_err());
        assert!(parse(serde_json::json!({"enabled": true, "concurrency": 32768})).is_err());
        assert!(parse(serde_json::json!({"enabled": true, "xudpConcurrency": -32769})).is_err());
        assert!(parse(serde_json::json!({"enabled": true, "xudpProxyUDP443": 1})).is_err());
        assert_eq!(
            parse(serde_json::json!({"enabled": true, "concurrency": 0}))
                .unwrap()
                .unwrap()
                .concurrency,
            8
        );
    }

    #[tokio::test]
    async fn parses_xudp_new_frame_with_global_id() {
        let mut meta = vec![
            0,
            5,
            STATUS_NEW,
            OPTION_DATA,
            NETWORK_UDP,
            0x01,
            0xbb,
            1,
            8,
            8,
            8,
            8,
        ];
        meta.extend_from_slice(&[9; 8]);
        let mut wire = (meta.len() as u16).to_be_bytes().to_vec();
        wire.extend_from_slice(&meta);
        wire.extend_from_slice(&[0, 3, b'a', b'b', b'c']);
        let frame = read_frame(&mut wire.as_slice()).await.unwrap();
        assert_eq!(frame.id, 5);
        assert_eq!(
            frame.target,
            Some((NETWORK_UDP, Host::Ip("8.8.8.8".parse().unwrap()), 443))
        );
        assert_eq!(frame.data.as_deref(), Some(&b"abc"[..]));
    }

    #[tokio::test]
    async fn keep_frame_round_trips_udp_source() {
        let from: SocketAddr = "1.2.3.4:53".parse().unwrap();
        let wire = encode_frame(7, STATUS_KEEP, OPTION_DATA, Some(from), Some(b"hi"));
        let frame = read_frame(&mut &wire[..]).await.unwrap();
        assert_eq!(frame.status, STATUS_KEEP);
        assert_eq!(frame.target, Some((NETWORK_UDP, Host::Ip(from.ip()), 53)));
        assert_eq!(frame.data.as_deref(), Some(&b"hi"[..]));
    }

    #[tokio::test]
    async fn plain_keep_frame_has_no_target() {
        let wire = encode_frame(1, STATUS_KEEP, OPTION_DATA, None, Some(b"x"));
        let frame = read_frame(&mut &wire[..]).await.unwrap();
        assert_eq!(frame.target, None);
    }
}
