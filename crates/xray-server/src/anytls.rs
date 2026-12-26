//! Cleanroom AnyTLS server inbound (sing-box AnyTLS v1/v2 wire protocol).
//!
//! Runs over standard TLS (`TlsAcceptors`):
//! 1. Client authentication: `SHA-256(password)[32] || padding_len[2 BE] || padding`
//! 2. Multiplexed framing: `cmd[1] || stream_id[4 BE] || data_len[2 BE] || payload`
//!    - `0x00` Waste (padding, ignored)
//!    - `0x01` Syn (open logical stream)
//!    - `0x02` Psh (first chunk carries SOCKS5-style target addr, then stream data)
//!    - `0x03` Fin (close logical stream)
//!    - `0x04` Settings (key=value lines, e.g. `v=2`)
//!    - `0x05` Alert
//!    - `0x06` UpdatePaddingScheme
//!    - `0x07` SynAck
//!    - `0x08` HeartRequest -> replies `0x09` HeartResponse
//!    - `0x09` HeartResponse
//!    - `0x0A` ServerSettings

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::outbound;
use crate::stats;
use crate::vless::{self, Host, RouteRequest};
use xray_config::Network;

pub(crate) const CMD_WASTE: u8 = 0x00;
pub(crate) const CMD_SYN: u8 = 0x01;
pub(crate) const CMD_PSH: u8 = 0x02;
pub(crate) const CMD_FIN: u8 = 0x03;
pub(crate) const CMD_SETTINGS: u8 = 0x04;
pub(crate) const CMD_ALERT: u8 = 0x05;
pub(crate) const CMD_UPDATE_PADDING_SCHEME: u8 = 0x06;
pub(crate) const CMD_SYNACK: u8 = 0x07;
pub(crate) const CMD_HEART_REQUEST: u8 = 0x08;
pub(crate) const CMD_HEART_RESPONSE: u8 = 0x09;
pub(crate) const CMD_SERVER_SETTINGS: u8 = 0x0A;

const MAX_STREAMS: usize = 512;
const MAX_FRAME_PAYLOAD: usize = 65535;
const MAX_AUTH_PADDING: usize = 65535;
const STREAM_CHAN_CAP: usize = 64;

#[derive(Debug, Clone)]
pub struct AnyTlsUser {
    pub password_hash: [u8; 32],
    pub email: String,
    pub level: u32,
}

impl AnyTlsUser {
    pub fn from_password(password: &str, email: String, level: u32) -> Self {
        let hash: [u8; 32] = Sha256::digest(password.as_bytes()).into();
        Self {
            password_hash: hash,
            email,
            level,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub cmd: u8,
    pub stream_id: u32,
    pub data: Vec<u8>,
}

impl Frame {
    pub fn encode(&self) -> Vec<u8> {
        let len = self.data.len().min(MAX_FRAME_PAYLOAD) as u16;
        let mut out = Vec::with_capacity(7 + len as usize);
        out.push(self.cmd);
        out.extend_from_slice(&self.stream_id.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.data[..len as usize]);
        out
    }

    pub async fn read_from<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Self> {
        let mut hdr = [0u8; 7];
        r.read_exact(&mut hdr).await?;
        let cmd = hdr[0];
        let stream_id = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
        let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
        let mut data = vec![0u8; len];
        if len > 0 {
            r.read_exact(&mut data).await?;
        }
        Ok(Self {
            cmd,
            stream_id,
            data,
        })
    }
}

/// Encodes `(Host, port)` in SOCKS5 address format (`ATYP || ADDR || PORT`).
pub fn encode_socks5_addr(host: &Host, port: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    match host {
        Host::Ip(IpAddr::V4(ip)) => {
            out.push(0x01);
            out.extend_from_slice(&ip.octets());
        }
        Host::Domain(domain) => {
            let bytes = domain.as_bytes();
            let len = bytes.len().min(255);
            out.push(0x03);
            out.push(len as u8);
            out.extend_from_slice(&bytes[..len]);
        }
        Host::Ip(IpAddr::V6(ip)) => {
            out.push(0x04);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    out
}

/// Parses a SOCKS5-style address from `buf`: returns `(Host, port, consumed_bytes)`.
pub fn parse_socks5_addr(buf: &[u8]) -> Option<(Host, u16, usize)> {
    let &atyp = buf.first()?;
    match atyp {
        0x01 => {
            if buf.len() < 7 {
                return None;
            }
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Some((Host::Ip(IpAddr::V4(ip)), port, 7))
        }
        0x03 => {
            let len = *buf.get(1)? as usize;
            let end = 2 + len + 2;
            if buf.len() < end {
                return None;
            }
            let domain = std::str::from_utf8(&buf[2..2 + len]).ok()?.to_owned();
            let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
            Some((Host::Domain(domain), port, end))
        }
        0x04 => {
            if buf.len() < 19 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Some((Host::Ip(IpAddr::V6(ip)), port, 19))
        }
        _ => None,
    }
}

fn find_user(ctx: &vless::Context, hash: &[u8; 32]) -> Option<AnyTlsUser> {
    let users = ctx
        .anytls_users
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for u in users.iter() {
        let mut diff = 0u8;
        for (a, b) in u.password_hash.iter().zip(hash.iter()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            return Some(u.clone());
        }
    }
    None
}

pub async fn serve<R, W>(
    mut reader: R,
    mut writer: W,
    ctx: &Arc<vless::Context>,
    peer: SocketAddr,
) -> io::Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    // Step 1: 32-byte SHA-256(password) + 2-byte padding len + padding.
    let mut auth_head = [0u8; 34];
    tokio::time::timeout(
        crate::policy::get().handshake,
        reader.read_exact(&mut auth_head),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "anytls auth timeout"))??;

    let mut hash = [0u8; 32];
    hash.copy_from_slice(&auth_head[..32]);
    let pad_len = u16::from_be_bytes([auth_head[32], auth_head[33]]) as usize;
    if pad_len > MAX_AUTH_PADDING {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "anytls padding too large",
        ));
    }
    if pad_len > 0 {
        let mut pad = vec![0u8; pad_len];
        tokio::time::timeout(crate::policy::get().handshake, reader.read_exact(&mut pad))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "anytls padding timeout"))??;
    }

    let user = find_user(ctx, &hash)
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "anytls unknown user"))?;

    let _conn_guard = stats::get()
        .try_connect(&user.email, user.level, peer.ip())
        .map_err(|reason| io::Error::new(io::ErrorKind::PermissionDenied, reason))?;

    let (write_tx, mut write_rx) = mpsc::channel::<Frame>(256);
    let writer_task = tokio::spawn(async move {
        while let Some(frame) = write_rx.recv().await {
            let wire = frame.encode();
            if writer.write_all(&wire).await.is_err() {
                break;
            }
            if write_rx.is_empty() && writer.flush().await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    });

    let mut streams: HashMap<u32, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut client_v2 = false;
    let mut rev_rx = vless::subscribe_revocation(&ctx.tag, &user.email);

    loop {
        let frame = tokio::select! {
            res = Frame::read_from(&mut reader) => match res {
                Ok(f) => f,
                Err(_) => break,
            },
            _ = rev_rx.cancelled() => break,
        };

        match frame.cmd {
            CMD_WASTE | CMD_ALERT | CMD_UPDATE_PADDING_SCHEME | CMD_HEART_RESPONSE => {}
            CMD_SETTINGS => {
                let text = String::from_utf8_lossy(&frame.data);
                if text.lines().any(|l| l.trim() == "v=2") {
                    client_v2 = true;
                    let _ = write_tx
                        .send(Frame {
                            cmd: CMD_SERVER_SETTINGS,
                            stream_id: 0,
                            data: b"v=2\n".to_vec(),
                        })
                        .await;
                }
            }
            CMD_HEART_REQUEST => {
                let _ = write_tx
                    .send(Frame {
                        cmd: CMD_HEART_RESPONSE,
                        stream_id: frame.stream_id,
                        data: Vec::new(),
                    })
                    .await;
            }
            CMD_SYN => {
                if streams.len() >= MAX_STREAMS || streams.contains_key(&frame.stream_id) {
                    let _ = write_tx
                        .send(Frame {
                            cmd: CMD_FIN,
                            stream_id: frame.stream_id,
                            data: Vec::new(),
                        })
                        .await;
                    continue;
                }
                let (tx, rx) = mpsc::channel::<Vec<u8>>(STREAM_CHAN_CAP);
                streams.insert(frame.stream_id, tx);
                let ctx_c = ctx.clone();
                let user_c = user.clone();
                let wtx = write_tx.clone();
                let sid = frame.stream_id;
                let send_synack = client_v2;
                tokio::spawn(async move {
                    Box::pin(handle_stream(
                        ctx_c,
                        user_c,
                        peer,
                        sid,
                        rx,
                        wtx,
                        send_synack,
                    ))
                    .await;
                });
            }
            CMD_PSH => {
                if let Some(tx) = streams.get(&frame.stream_id) {
                    if tx.send(frame.data).await.is_err() {
                        streams.remove(&frame.stream_id);
                    }
                }
            }
            CMD_FIN => {
                streams.remove(&frame.stream_id);
            }
            _ => {}
        }
    }

    streams.clear();
    drop(write_tx);
    let _ = writer_task.await;
    Ok(())
}

async fn handle_stream(
    ctx: Arc<vless::Context>,
    user: AnyTlsUser,
    peer: SocketAddr,
    stream_id: u32,
    mut rx: mpsc::Receiver<Vec<u8>>,
    write_tx: mpsc::Sender<Frame>,
    send_synack: bool,
) {
    let mut init_buf = Vec::new();
    let (host, port, early) = loop {
        match tokio::time::timeout(crate::policy::get().handshake, rx.recv()).await {
            Ok(Some(chunk)) => {
                init_buf.extend_from_slice(&chunk);
                if let Some((h, p, consumed)) = parse_socks5_addr(&init_buf) {
                    break (h, p, init_buf[consumed..].to_vec());
                }
                if init_buf.len() > 512 {
                    send_fin(&write_tx, stream_id, send_synack, Some("invalid address")).await;
                    return;
                }
            }
            _ => {
                send_fin(&write_tx, stream_id, false, None).await;
                return;
            }
        }
    };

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

    let Some(decision) = route.allow(&ctx.router, &early).await else {
        send_fin(
            &write_tx,
            stream_id,
            send_synack,
            Some("rejected by routing"),
        )
        .await;
        return;
    };

    let mut outbound_stream = match outbound::connect(&ctx.router, &decision, &host, port).await {
        Ok(s) => s,
        Err(e) => {
            send_fin(&write_tx, stream_id, send_synack, Some(&e.to_string())).await;
            return;
        }
    };

    if send_synack {
        let _ = write_tx
            .send(Frame {
                cmd: CMD_SYNACK,
                stream_id,
                data: Vec::new(),
            })
            .await;
    }

    let traffic = stats::get()
        .traffic(&ctx.tag, &user.email, user.level, &decision.tag)
        .with_access_close(decision.access_close.clone());

    if !early.is_empty() {
        if outbound_stream.write_all(&early).await.is_err() {
            send_fin(&write_tx, stream_id, false, None).await;
            return;
        }
        traffic.up(early.len());
    }

    let (mut out_r, mut out_w) = tokio::io::split(outbound_stream);
    let wtx_down = write_tx.clone();
    let policy = crate::policy::for_level(user.level);

    let up_task = async {
        while let Some(data) = rx.recv().await {
            if data.is_empty() {
                continue;
            }
            if out_w.write_all(&data).await.is_err() {
                break;
            }
            traffic.up(data.len());
        }
        let _ = out_w.shutdown().await;
    };

    let down_task = async {
        let mut buf = vec![0u8; policy.buffer_size.clamp(4096, 32768)];
        loop {
            match out_r.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    traffic.down(n);
                    if wtx_down
                        .send(Frame {
                            cmd: CMD_PSH,
                            stream_id,
                            data: buf[..n].to_vec(),
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    };

    let _ = tokio::join!(up_task, down_task);
    send_fin(&write_tx, stream_id, false, None).await;
}

async fn send_fin(
    write_tx: &mpsc::Sender<Frame>,
    stream_id: u32,
    send_synack_err: bool,
    err: Option<&str>,
) {
    if send_synack_err {
        if let Some(msg) = err {
            let _ = write_tx
                .send(Frame {
                    cmd: CMD_SYNACK,
                    stream_id,
                    data: msg.as_bytes().to_vec(),
                })
                .await;
        }
    }
    let _ = write_tx
        .send(Frame {
            cmd: CMD_FIN,
            stream_id,
            data: Vec::new(),
        })
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_and_socks5_addr_roundtrip() {
        let f = Frame {
            cmd: CMD_PSH,
            stream_id: 42,
            data: b"payload".to_vec(),
        };
        let wire = f.encode();
        assert_eq!(wire[0], CMD_PSH);
        assert_eq!(u32::from_be_bytes([wire[1], wire[2], wire[3], wire[4]]), 42);
        assert_eq!(u16::from_be_bytes([wire[5], wire[6]]), 7);
        assert_eq!(&wire[7..], b"payload");

        let mut domain = vec![0x03, 11];
        domain.extend_from_slice(b"example.com");
        domain.extend_from_slice(&443u16.to_be_bytes());
        let (h, p, n) = parse_socks5_addr(&domain).unwrap();
        assert_eq!(h, Host::Domain("example.com".into()));
        assert_eq!(p, 443);
        assert_eq!(n, domain.len());

        let v4 = [0x01, 192, 0, 2, 10, 0x00, 0x50];
        let (h, p, n) = parse_socks5_addr(&v4).unwrap();
        assert_eq!(h, Host::Ip("192.0.2.10".parse().unwrap()));
        assert_eq!(p, 80);
        assert_eq!(n, 7);
    }

    #[tokio::test]
    async fn anytls_heartbeat_and_settings_v2() {
        let (mut client, server) = tokio::io::duplex(4096);
        let router = Arc::new(crate::routing::Router::build(&serde_json::json!({}), &[]).unwrap());
        let ctx = Arc::new(vless::Context {
            tag: "anytls-in".into(),
            protocol: "anytls",
            port: 443,
            users: Default::default(),
            ss_users: Default::default(),
            ss_method: Default::default(),
            ss_password: Default::default(),
            hysteria_users: Default::default(),
            tuic_users: Default::default(),
            anytls_users: std::sync::RwLock::new(vec![AnyTlsUser::from_password(
                "secret-pass",
                "u@test".into(),
                0,
            )]),
            socks_auth: Default::default(),
            router,
            sniffing: Default::default(),
            fallback_index: Default::default(),
            fallbacks: Vec::new(),
            vmess_filter: Arc::new(std::sync::Mutex::new(
                xray_proxy::vmess::server::AuthIdFilter::default_vmess(),
            )),
            ss2022_salt_pool: Arc::new(std::sync::Mutex::new(
                xray_proxy::shadowsocks2022::SaltPool::default_ss2022(),
            )),
            vless_encryption: None,
            vmess_keys: Default::default(),
            user_index: Default::default(),
            ss_users_version: std::sync::atomic::AtomicU64::new(0),
        });

        let (sr, sw) = tokio::io::split(server);
        let srv = tokio::spawn(async move {
            let _ = serve(sr, sw, &ctx, "127.0.0.1:12345".parse().unwrap()).await;
        });

        let hash: [u8; 32] = Sha256::digest(b"secret-pass").into();
        client.write_all(&hash).await.unwrap();
        client.write_all(&4u16.to_be_bytes()).await.unwrap();
        client.write_all(b"XXXX").await.unwrap();

        let settings = Frame {
            cmd: CMD_SETTINGS,
            stream_id: 0,
            data: b"v=2\n".to_vec(),
        };
        client.write_all(&settings.encode()).await.unwrap();
        let resp = Frame::read_from(&mut client).await.unwrap();
        assert_eq!(resp.cmd, CMD_SERVER_SETTINGS);

        let hb = Frame {
            cmd: CMD_HEART_REQUEST,
            stream_id: 99,
            data: Vec::new(),
        };
        client.write_all(&hb.encode()).await.unwrap();
        let resp = Frame::read_from(&mut client).await.unwrap();
        assert_eq!(resp.cmd, CMD_HEART_RESPONSE);
        assert_eq!(resp.stream_id, 99);

        drop(client);
        let _ = srv.await;
    }
}
