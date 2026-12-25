//! RFC 5766 TURN UDP finalmask client matching Xray-core v26.12.22
//! (`transport/internet/finalmask/turn`).

#![forbid(unsafe_code)]

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use md5::{Digest as _, Md5};
use rand::RngCore;
use serde_json::Value;
use sha1::Sha1;
use tokio::net::UdpSocket;

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_HEADER_LEN: usize = 20;

const MSG_ALLOCATE_REQ: u16 = 0x0003;
const MSG_ALLOCATE_RESP: u16 = 0x0103;
const MSG_ALLOCATE_ERR: u16 = 0x0113;
const MSG_REFRESH_REQ: u16 = 0x0004;
const MSG_CREATE_PERM_REQ: u16 = 0x0008;
const MSG_CREATE_PERM_RESP: u16 = 0x0108;
const MSG_CHANNEL_BIND_REQ: u16 = 0x0009;
const MSG_CHANNEL_BIND_RESP: u16 = 0x0109;
const MSG_SEND_IND: u16 = 0x0016;
const MSG_DATA_IND: u16 = 0x0017;

const ATTR_USERNAME: u16 = 0x0006;
const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
const ATTR_ERROR_CODE: u16 = 0x0009;
const ATTR_CHANNEL_NUMBER: u16 = 0x000C;
const ATTR_LIFETIME: u16 = 0x000D;
const ATTR_XOR_PEER_ADDRESS: u16 = 0x0012;
const ATTR_DATA: u16 = 0x0013;
const ATTR_REALM: u16 = 0x0014;
const ATTR_NONCE: u16 = 0x0015;
const ATTR_XOR_RELAYED_ADDRESS: u16 = 0x0016;
const ATTR_REQUESTED_TRANSPORT: u16 = 0x0019;

const CHANNEL_MIN: u16 = 0x4000;
const CHANNEL_MAX: u16 = 0x7FFF;
const DEFAULT_CHANNEL: u16 = 0x4000;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_LIFETIME_SECS: u32 = 600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnServerConfig {
    pub server: String,
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnMaskConfig {
    pub servers: Vec<TurnServerConfig>,
    pub timeout: Duration,
    pub lifetime_secs: u32,
    pub idle_secs: u64,
    pub no_channel_bind: bool,
}

/// Parses a TURN server address matching Go's `turn.ParseServer`.
pub fn parse_turn_server(raw: &str) -> Result<String, String> {
    let mut v = raw.trim();
    if v.is_empty() {
        return Err("empty server".into());
    }
    let low = v.to_ascii_lowercase();
    if low.starts_with("turns:") {
        return Err("TURN over TLS is not supported".into());
    }
    if low.starts_with("stun:") || low.starts_with("stuns:") {
        return Err("a STUN server cannot allocate a relay".into());
    }
    if low.starts_with("turn://") {
        v = &v[7..];
    } else if low.starts_with("turn:") {
        v = &v[5..];
    } else if low.contains("://") {
        return Err("unsupported scheme".into());
    }
    if let Some((before_q, query)) = v.split_once('?') {
        for kv in query.split('&') {
            if let Some((k, val)) = kv.split_once('=') {
                if k == "transport" && !val.eq_ignore_ascii_case("udp") {
                    return Err(r#"only "transport=udp" is supported"#.into());
                }
            }
        }
        v = before_q;
    }
    if v.contains('/') || v.contains('@') {
        return Err("unexpected server address".into());
    }
    let (host, port_str) = if let Some(rest) = v.strip_prefix('[') {
        let (h, after) = rest.split_once(']').ok_or("invalid IPv6 server address")?;
        if let Some(p) = after.strip_prefix(':') {
            (h, p)
        } else if after.is_empty() {
            (h, "3478")
        } else {
            return Err(format!("invalid server address: {v}"));
        }
    } else if let Some((h, p)) = v.rsplit_once(':') {
        if h.contains(':') {
            return Err(format!("invalid server address: {v}"));
        }
        (h, p)
    } else {
        (v, "3478")
    };
    if host.is_empty() {
        return Err("empty server host".into());
    }
    let port: u16 = port_str
        .parse()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| format!("invalid server port: {port_str}"))?;
    if host.contains(':') {
        Ok(format!("[{host}]:{port}"))
    } else {
        Ok(format!("{host}:{port}"))
    }
}

/// Parses `streamSettings.finalmask.udp` for a `turn` mask configuration.
pub fn parse_turn_mask(stream: &Value) -> Result<Option<TurnMaskConfig>, String> {
    let Some(udp) = stream.pointer("/finalmask/udp").and_then(Value::as_array) else {
        return Ok(None);
    };
    for mask in udp {
        let kind = mask.get("type").and_then(Value::as_str).unwrap_or("");
        if !kind.eq_ignore_ascii_case("turn") {
            continue;
        }
        let settings = mask.get("settings").unwrap_or(&Value::Null);
        let Some(obj) = settings.as_object() else {
            return Err("turn settings must be an object".into());
        };
        let Some(raw_servers) = obj.get("servers").and_then(Value::as_array) else {
            return Err(r#"turn "servers" cannot be empty"#.into());
        };
        if raw_servers.is_empty() {
            return Err(r#"turn "servers" cannot be empty"#.into());
        }
        let mut servers = Vec::with_capacity(raw_servers.len());
        for entry in raw_servers {
            let Some(s) = entry.as_object() else {
                return Err(r#"empty entry in "servers""#.into());
            };
            let raw_srv = s.get("server").and_then(Value::as_str).unwrap_or("");
            let server = parse_turn_server(raw_srv)
                .map_err(|e| format!(r#"invalid "servers" entry: {raw_srv}: {e}"#))?;
            let username = s
                .get("username")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let password = s
                .get("password")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if username.is_empty() || password.is_empty() {
                return Err(format!(
                    r#""username" and "password" are required for {raw_srv}"#
                ));
            }
            servers.push(TurnServerConfig {
                server,
                username,
                password,
            });
        }
        let timeout_ms = obj.get("timeout").and_then(Value::as_u64).unwrap_or(0);
        let lifetime = obj
            .get("lifetime")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_LIFETIME_SECS);
        let idle_secs = obj.get("idle").and_then(Value::as_u64).unwrap_or(0);
        let no_channel_bind = obj
            .get("noChannelBind")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        return Ok(Some(TurnMaskConfig {
            servers,
            timeout: if timeout_ms > 0 {
                Duration::from_millis(timeout_ms)
            } else {
                DEFAULT_TIMEOUT
            },
            lifetime_secs: lifetime,
            idle_secs,
            no_channel_bind,
        }));
    }
    Ok(None)
}

fn stun_key(username: &str, realm: &str, password: &str) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(username.as_bytes());
    h.update(b":");
    h.update(realm.as_bytes());
    h.update(b":");
    h.update(password.as_bytes());
    h.finalize().into()
}

fn append_attr(buf: &mut Vec<u8>, attr_type: u16, value: &[u8]) {
    buf.extend_from_slice(&attr_type.to_be_bytes());
    buf.extend_from_slice(&(value.len() as u16).to_be_bytes());
    buf.extend_from_slice(value);
    let pad = (4 - (value.len() & 3)) & 3;
    buf.resize(buf.len() + pad, 0);
}

fn encode_xor_addr(addr: SocketAddr, tx_id: &[u8; 12]) -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    out.push(0);
    let xport = addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&xport.to_be_bytes());
            let xip = u32::from(v4) ^ STUN_MAGIC_COOKIE;
            out.extend_from_slice(&xip.to_be_bytes());
        }
        IpAddr::V6(v6) => {
            out.push(0x02);
            out.extend_from_slice(&xport.to_be_bytes());
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..16].copy_from_slice(tx_id);
            let mut octets = v6.octets();
            for i in 0..16 {
                octets[i] ^= mask[i];
            }
            out.extend_from_slice(&octets);
        }
    }
    out
}

fn decode_xor_addr(val: &[u8], tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if val.len() < 8 {
        return None;
    }
    let family = val[1];
    let port = u16::from_be_bytes([val[2], val[3]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    match family {
        0x01 if val.len() >= 8 => {
            let xip = u32::from_be_bytes([val[4], val[5], val[6], val[7]]) ^ STUN_MAGIC_COOKIE;
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(xip)), port))
        }
        0x02 if val.len() >= 20 => {
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..16].copy_from_slice(tx_id);
            let mut octets = [0u8; 16];
            for i in 0..16 {
                octets[i] = val[4 + i] ^ mask[i];
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}

fn build_stun_message(
    msg_type: u16,
    tx_id: &[u8; 12],
    attrs: &[(u16, Vec<u8>)],
    integrity_key: Option<&[u8; 16]>,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(128);
    msg.extend_from_slice(&msg_type.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes()); // placeholder length
    msg.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    msg.extend_from_slice(tx_id);
    for (t, v) in attrs {
        append_attr(&mut msg, *t, v);
    }
    if let Some(key) = integrity_key {
        // Length covers everything up to and including MESSAGE-INTEGRITY (24 bytes).
        let len_with_mi = (msg.len() - STUN_HEADER_LEN + 24) as u16;
        msg[2..4].copy_from_slice(&len_with_mi.to_be_bytes());
        let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(key).expect("HMAC key");
        mac.update(&msg);
        let tag = mac.finalize().into_bytes();
        append_attr(&mut msg, ATTR_MESSAGE_INTEGRITY, &tag);
    } else {
        let len = (msg.len() - STUN_HEADER_LEN) as u16;
        msg[2..4].copy_from_slice(&len.to_be_bytes());
    }
    msg
}

struct ParsedStun {
    msg_type: u16,
    tx_id: [u8; 12],
    error_code: Option<u16>,
    realm: Option<String>,
    nonce: Option<String>,
    relayed: Option<SocketAddr>,
    peer: Option<SocketAddr>,
    data: Option<Vec<u8>>,
    lifetime: Option<u32>,
}

fn parse_stun_message(raw: &[u8]) -> Option<ParsedStun> {
    if raw.len() < STUN_HEADER_LEN || (raw[0] & 0xC0) != 0 {
        return None;
    }
    let msg_type = u16::from_be_bytes([raw[0], raw[1]]);
    let msg_len = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
    let cookie = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
    if cookie != STUN_MAGIC_COOKIE || STUN_HEADER_LEN + msg_len > raw.len() {
        return None;
    }
    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&raw[8..20]);
    let mut out = ParsedStun {
        msg_type,
        tx_id,
        error_code: None,
        realm: None,
        nonce: None,
        relayed: None,
        peer: None,
        data: None,
        lifetime: None,
    };
    let mut pos = STUN_HEADER_LEN;
    let end = STUN_HEADER_LEN + msg_len;
    while pos + 4 <= end {
        let atype = u16::from_be_bytes([raw[pos], raw[pos + 1]]);
        let alen = usize::from(u16::from_be_bytes([raw[pos + 2], raw[pos + 3]]));
        pos += 4;
        if pos + alen > end {
            break;
        }
        let val = &raw[pos..pos + alen];
        match atype {
            ATTR_ERROR_CODE if val.len() >= 4 => {
                let class = u16::from(val[2] & 0x07);
                let num = u16::from(val[3]);
                out.error_code = Some(class * 100 + num);
            }
            ATTR_REALM => out.realm = Some(String::from_utf8_lossy(val).into_owned()),
            ATTR_NONCE => out.nonce = Some(String::from_utf8_lossy(val).into_owned()),
            ATTR_XOR_RELAYED_ADDRESS => out.relayed = decode_xor_addr(val, &tx_id),
            ATTR_XOR_PEER_ADDRESS => out.peer = decode_xor_addr(val, &tx_id),
            ATTR_DATA => out.data = Some(val.to_vec()),
            ATTR_LIFETIME if val.len() == 4 => {
                out.lifetime = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            _ => {}
        }
        let pad = (4 - (alen & 3)) & 3;
        pos = pos.saturating_add(alen + pad);
    }
    Some(out)
}

fn encode_channel_data(channel: u16, payload: &[u8]) -> Vec<u8> {
    let n = 4 + payload.len();
    let pad = (4 - (n & 3)) & 3;
    let mut out = vec![0u8; n + pad];
    out[0..2].copy_from_slice(&channel.to_be_bytes());
    out[2..4].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    out[4..4 + payload.len()].copy_from_slice(payload);
    out
}

fn parse_channel_data(raw: &[u8]) -> Option<(u16, &[u8])> {
    if raw.len() < 4 || (raw[0] & 0xC0) != 0x40 {
        return None;
    }
    let ch = u16::from_be_bytes([raw[0], raw[1]]);
    if !(CHANNEL_MIN..=CHANNEL_MAX).contains(&ch) {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
    if 4 + len > raw.len() {
        return None;
    }
    Some((ch, &raw[4..4 + len]))
}

/// Active TURN UDP relay bound to a single peer address.
pub struct TurnUdpRelay {
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    #[allow(dead_code)]
    relayed_addr: Option<SocketAddr>,
    channel: Option<u16>,
    refresh_task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for TurnUdpRelay {
    fn drop(&mut self) {
        if let Some(h) = self.refresh_task.take() {
            h.abort();
        }
    }
}

impl TurnUdpRelay {
    #[cfg(test)]
    pub fn relayed_addr(&self) -> Option<SocketAddr> {
        self.relayed_addr
    }

    pub async fn allocate(config: &TurnMaskConfig, peer: SocketAddr) -> io::Result<Self> {
        let mut last_err = io::Error::other("turn: no servers configured");
        for srv in &config.servers {
            match Self::allocate_one(srv, config, peer).await {
                Ok(relay) => return Ok(relay),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    async fn allocate_one(
        srv: &TurnServerConfig,
        config: &TurnMaskConfig,
        peer: SocketAddr,
    ) -> io::Result<Self> {
        let server_addr: SocketAddr = tokio::net::lookup_host(&srv.server)
            .await?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "turn server resolve failed"))?;
        let bind_addr = if server_addr.is_ipv4() {
            SocketAddr::from(([0, 0, 0, 0], 0))
        } else {
            SocketAddr::from(([0u16; 8], 0))
        };
        let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
        socket.connect(server_addr).await?;

        let mut tx_id = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut tx_id);
        let req1 = build_stun_message(
            MSG_ALLOCATE_REQ,
            &tx_id,
            &[(ATTR_REQUESTED_TRANSPORT, vec![17, 0, 0, 0])],
            None,
        );
        let resp1 = stun_exchange(&socket, &req1, &tx_id, config.timeout).await?;

        let (realm, nonce, relayed, lifetime) =
            if resp1.msg_type == MSG_ALLOCATE_ERR && resp1.error_code == Some(401) {
                let realm = resp1.realm.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "turn: missing realm")
                })?;
                let nonce = resp1.nonce.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "turn: missing nonce")
                })?;
                let key = stun_key(&srv.username, &realm, &srv.password);
                rand::thread_rng().fill_bytes(&mut tx_id);
                let req2 = build_stun_message(
                    MSG_ALLOCATE_REQ,
                    &tx_id,
                    &[
                        (ATTR_REQUESTED_TRANSPORT, vec![17, 0, 0, 0]),
                        (ATTR_LIFETIME, config.lifetime_secs.to_be_bytes().to_vec()),
                        (ATTR_USERNAME, srv.username.as_bytes().to_vec()),
                        (ATTR_REALM, realm.as_bytes().to_vec()),
                        (ATTR_NONCE, nonce.as_bytes().to_vec()),
                    ],
                    Some(&key),
                );
                let resp2 = stun_exchange(&socket, &req2, &tx_id, config.timeout).await?;
                if resp2.msg_type != MSG_ALLOCATE_RESP {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("turn allocate rejected: {:?}", resp2.error_code),
                    ));
                }
                (
                    realm,
                    nonce,
                    resp2.relayed,
                    resp2.lifetime.unwrap_or(config.lifetime_secs),
                )
            } else if resp1.msg_type == MSG_ALLOCATE_RESP {
                (
                    String::new(),
                    String::new(),
                    resp1.relayed,
                    resp1.lifetime.unwrap_or(config.lifetime_secs),
                )
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("turn allocate failed: {:?}", resp1.error_code),
                ));
            };

        let key = if realm.is_empty() {
            None
        } else {
            Some(stun_key(&srv.username, &realm, &srv.password))
        };

        // CreatePermission for peer
        rand::thread_rng().fill_bytes(&mut tx_id);
        let mut perm_attrs = vec![(ATTR_XOR_PEER_ADDRESS, encode_xor_addr(peer, &tx_id))];
        if !realm.is_empty() {
            perm_attrs.push((ATTR_USERNAME, srv.username.as_bytes().to_vec()));
            perm_attrs.push((ATTR_REALM, realm.as_bytes().to_vec()));
            perm_attrs.push((ATTR_NONCE, nonce.as_bytes().to_vec()));
        }
        let perm_req = build_stun_message(MSG_CREATE_PERM_REQ, &tx_id, &perm_attrs, key.as_ref());
        let perm_resp = stun_exchange(&socket, &perm_req, &tx_id, config.timeout).await?;
        if perm_resp.msg_type != MSG_CREATE_PERM_RESP {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("turn CreatePermission failed: {:?}", perm_resp.error_code),
            ));
        }

        // Optional ChannelBind
        let mut channel = None;
        if !config.no_channel_bind {
            rand::thread_rng().fill_bytes(&mut tx_id);
            let mut ch_attrs = vec![
                (
                    ATTR_CHANNEL_NUMBER,
                    ((u32::from(DEFAULT_CHANNEL)) << 16).to_be_bytes().to_vec(),
                ),
                (ATTR_XOR_PEER_ADDRESS, encode_xor_addr(peer, &tx_id)),
            ];
            if !realm.is_empty() {
                ch_attrs.push((ATTR_USERNAME, srv.username.as_bytes().to_vec()));
                ch_attrs.push((ATTR_REALM, realm.as_bytes().to_vec()));
                ch_attrs.push((ATTR_NONCE, nonce.as_bytes().to_vec()));
            }
            let ch_req = build_stun_message(MSG_CHANNEL_BIND_REQ, &tx_id, &ch_attrs, key.as_ref());
            if let Ok(resp) = stun_exchange(&socket, &ch_req, &tx_id, config.timeout).await {
                if resp.msg_type == MSG_CHANNEL_BIND_RESP {
                    channel = Some(DEFAULT_CHANNEL);
                }
            }
        }

        // Periodic Refresh task
        let refresh_secs = (lifetime / 2).max(30);
        let sock_bg = Arc::clone(&socket);
        let user_bg = srv.username.clone();
        let realm_bg = realm;
        let nonce_bg = nonce;
        let refresh_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(u64::from(refresh_secs)));
            interval.tick().await;
            loop {
                interval.tick().await;
                let mut tid = [0u8; 12];
                rand::thread_rng().fill_bytes(&mut tid);
                let mut attrs = vec![(ATTR_LIFETIME, lifetime.to_be_bytes().to_vec())];
                if !realm_bg.is_empty() {
                    attrs.push((ATTR_USERNAME, user_bg.as_bytes().to_vec()));
                    attrs.push((ATTR_REALM, realm_bg.as_bytes().to_vec()));
                    attrs.push((ATTR_NONCE, nonce_bg.as_bytes().to_vec()));
                }
                let req = build_stun_message(MSG_REFRESH_REQ, &tid, &attrs, key.as_ref());
                if sock_bg.send(&req).await.is_err() {
                    break;
                }
            }
        });

        Ok(Self {
            socket,
            peer,
            relayed_addr: relayed,
            channel,
            refresh_task: Some(refresh_task),
        })
    }

    pub async fn send(&self, payload: &[u8]) -> io::Result<usize> {
        if let Some(ch) = self.channel {
            let frame = encode_channel_data(ch, payload);
            self.socket.send(&frame).await?;
            return Ok(payload.len());
        }
        let mut tx_id = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut tx_id);
        let msg = build_stun_message(
            MSG_SEND_IND,
            &tx_id,
            &[
                (ATTR_XOR_PEER_ADDRESS, encode_xor_addr(self.peer, &tx_id)),
                (ATTR_DATA, payload.to_vec()),
            ],
            None,
        );
        self.socket.send(&msg).await?;
        Ok(payload.len())
    }

    pub async fn recv(&self, out: &mut [u8]) -> io::Result<usize> {
        let mut pooled = crate::vless::PooledBuffer::acquire(65535);
        loop {
            let n = self.socket.recv(&mut pooled.buf).await?;
            let raw = &pooled.buf[..n];
            if let Some((ch, data)) = parse_channel_data(raw) {
                if self.channel == Some(ch) {
                    let take = data.len().min(out.len());
                    out[..take].copy_from_slice(&data[..take]);
                    return Ok(take);
                }
                continue;
            }
            if let Some(stun) = parse_stun_message(raw) {
                if stun.msg_type == MSG_DATA_IND {
                    if let Some(data) = stun.data {
                        let take = data.len().min(out.len());
                        out[..take].copy_from_slice(&data[..take]);
                        return Ok(take);
                    }
                }
            }
        }
    }
}

async fn stun_exchange(
    socket: &UdpSocket,
    req: &[u8],
    tx_id: &[u8; 12],
    timeout_dur: Duration,
) -> io::Result<ParsedStun> {
    let deadline = tokio::time::Instant::now() + timeout_dur;
    let mut rto = Duration::from_millis(500);
    let mut pooled = crate::vless::PooledBuffer::acquire(4096);
    loop {
        socket.send(req).await?;
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "turn: timed out"));
        }
        let wait = rto.min(deadline - now);
        match tokio::time::timeout(wait, socket.recv(&mut pooled.buf)).await {
            Ok(Ok(n)) => {
                if let Some(parsed) = parse_stun_message(&pooled.buf[..n]) {
                    if parsed.tx_id == *tx_id {
                        return Ok(parsed);
                    }
                }
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                rto = (rto * 2).min(Duration::from_secs(2));
                if tokio::time::Instant::now() >= deadline {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "turn: timed out"));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_turn_server_matches_go() {
        assert_eq!(
            parse_turn_server("turn.example.com").unwrap(),
            "turn.example.com:3478"
        );
        assert_eq!(
            parse_turn_server("turn:1.2.3.4:5349?transport=udp").unwrap(),
            "1.2.3.4:5349"
        );
        assert_eq!(
            parse_turn_server("turn://[::1]:3478").unwrap(),
            "[::1]:3478"
        );
        assert!(parse_turn_server("turns:example.com").is_err());
        assert!(parse_turn_server("stun:example.com").is_err());
        assert!(parse_turn_server("turn:example.com?transport=tcp").is_err());
    }

    #[tokio::test]
    async fn turn_allocate_channel_bind_and_relay_roundtrip() {
        let mock_turn = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let turn_addr = mock_turn.local_addr().unwrap();
        let peer: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let relayed: SocketAddr = "203.0.113.5:50000".parse().unwrap();

        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let mut authed = false;
            loop {
                let (n, from) = mock_turn.recv_from(&mut buf).await.unwrap();
                let raw = &buf[..n];
                if let Some((ch, payload)) = parse_channel_data(raw) {
                    let echo = encode_channel_data(ch, payload);
                    mock_turn.send_to(&echo, from).await.unwrap();
                    break;
                }
                if let Some(msg) = parse_stun_message(raw) {
                    match msg.msg_type {
                        MSG_ALLOCATE_REQ if !authed => {
                            authed = true;
                            let err = build_stun_message(
                                MSG_ALLOCATE_ERR,
                                &msg.tx_id,
                                &[
                                    (ATTR_ERROR_CODE, vec![0, 0, 4, 1]),
                                    (ATTR_REALM, b"test-realm".to_vec()),
                                    (ATTR_NONCE, b"test-nonce".to_vec()),
                                ],
                                None,
                            );
                            mock_turn.send_to(&err, from).await.unwrap();
                        }
                        MSG_ALLOCATE_REQ => {
                            let ok = build_stun_message(
                                MSG_ALLOCATE_RESP,
                                &msg.tx_id,
                                &[
                                    (
                                        ATTR_XOR_RELAYED_ADDRESS,
                                        encode_xor_addr(relayed, &msg.tx_id),
                                    ),
                                    (ATTR_LIFETIME, 600u32.to_be_bytes().to_vec()),
                                ],
                                None,
                            );
                            mock_turn.send_to(&ok, from).await.unwrap();
                        }
                        MSG_CREATE_PERM_REQ => {
                            let ok =
                                build_stun_message(MSG_CREATE_PERM_RESP, &msg.tx_id, &[], None);
                            mock_turn.send_to(&ok, from).await.unwrap();
                        }
                        MSG_CHANNEL_BIND_REQ => {
                            let ok =
                                build_stun_message(MSG_CHANNEL_BIND_RESP, &msg.tx_id, &[], None);
                            mock_turn.send_to(&ok, from).await.unwrap();
                        }
                        _ => {}
                    }
                }
            }
        });

        let cfg = TurnMaskConfig {
            servers: vec![TurnServerConfig {
                server: turn_addr.to_string(),
                username: "u".into(),
                password: "p".into(),
            }],
            timeout: Duration::from_secs(2),
            lifetime_secs: 600,
            idle_secs: 0,
            no_channel_bind: false,
        };
        let relay = TurnUdpRelay::allocate(&cfg, peer).await.unwrap();
        assert_eq!(relay.relayed_addr(), Some(relayed));
        relay.send(b"hello turn").await.unwrap();
        let mut got = [0u8; 64];
        let n = relay.recv(&mut got).await.unwrap();
        assert_eq!(&got[..n], b"hello turn");
        server_task.await.unwrap();
    }
}
