//! Cleanroom TUIC v5 client outbound over QUIC (`quinn`).
//!
//! Supports both TCP (`CMD_CONNECT` over bidirectional QUIC streams) and
//! Full-Cone UDP (`CMD_PACKET` over native QUIC datagrams or unidirectional
//! streams + `CMD_DISSOCIATE` cleanup).

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, Mutex};
use xray_transport::{TlsClientConfig, TlsConnector};

use crate::outbound::Stream;
use crate::tuic::{
    TuicAddr, TuicPacketHeader, CMD_AUTHENTICATE, CMD_CONNECT, CMD_DISSOCIATE, CMD_HEARTBEAT,
    CMD_PACKET, TUIC_VERSION,
};
use crate::vless::{resolve, resolve_all, Host};

const UDP_CHAN_CAP: usize = 256;

struct TuicBiStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl AsyncRead for TuicBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for TuicBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(io::Error::from)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_flush(cx)
            .map_err(io::Error::from)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_shutdown(cx)
            .map_err(io::Error::from)
    }
}

type UdpAssocMap = Arc<StdMutex<HashMap<u16, mpsc::Sender<(SocketAddr, Bytes)>>>>;

struct TuicSession {
    _endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    udp_native: bool,
    next_assoc: AtomicU16,
    next_pkt: AtomicU16,
    udp_assocs: UdpAssocMap,
}

impl TuicSession {
    async fn connect(
        address: &str,
        port: u16,
        uuid: [u8; 16],
        password: &str,
        tls_config: &TlsClientConfig,
        udp_native: bool,
    ) -> io::Result<Arc<Self>> {
        let host = match address
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
        {
            Ok(ip) => Host::Ip(ip),
            Err(_) => Host::Domain(address.to_owned()),
        };
        let addrs = resolve_all(&host, port).await?;
        let target_addr = addrs.into_iter().next().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "tuic: could not resolve server")
        })?;

        let alpn = tls_config
            .alpn
            .first()
            .map(|a| a.as_bytes())
            .unwrap_or(b"h3");
        let connector = TlsConnector::system().map_err(io::Error::other)?;
        let rustls_cfg = connector
            .quic_client_config_for(tls_config, alpn)
            .map_err(io::Error::other)?;
        let quic_client_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg)
            .map_err(|e| io::Error::other(format!("tuic quic tls: {e}")))?;

        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(Duration::from_secs(30)).unwrap(),
        ));
        transport.max_concurrent_bidi_streams(1024u32.into());
        transport.max_concurrent_uni_streams(1024u32.into());
        transport.datagram_receive_buffer_size(Some(1024 * 1024));
        transport.datagram_send_buffer_size(1024 * 1024);
        transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));

        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_client_crypto));
        client_cfg.transport_config(Arc::new(transport));

        let bind_addr: SocketAddr = if target_addr.is_ipv4() {
            SocketAddr::from(([0, 0, 0, 0], 0))
        } else {
            SocketAddr::from(([0u16; 8], 0))
        };
        let mut endpoint = quinn::Endpoint::client(bind_addr)?;
        endpoint.set_default_client_config(client_cfg);

        let conn = endpoint
            .connect(target_addr, &tls_config.server_name)
            .map_err(io::Error::other)?
            .await
            .map_err(|e| io::Error::other(format!("tuic quic connect failed: {e}")))?;

        // TUIC v5 Authenticate over a unidirectional stream:
        // version[1] || CMD_AUTHENTICATE[1] || uuid[16] || token[32]
        let mut token = [0u8; 32];
        conn.export_keying_material(&mut token, &uuid, password.as_bytes())
            .map_err(|_| io::Error::other("tuic export_keying_material failed"))?;
        let mut auth_buf = [0u8; 50];
        auth_buf[0] = TUIC_VERSION;
        auth_buf[1] = CMD_AUTHENTICATE;
        auth_buf[2..18].copy_from_slice(&uuid);
        auth_buf[18..50].copy_from_slice(&token);

        let mut auth_stream = conn.open_uni().await.map_err(io::Error::other)?;
        auth_stream.write_all(&auth_buf).await?;
        let _ = auth_stream.finish();

        let udp_assocs: UdpAssocMap = Arc::new(StdMutex::new(HashMap::new()));

        // Background datagram receiver for native UDP replies.
        let dg_conn = conn.clone();
        let dg_assocs = udp_assocs.clone();
        tokio::spawn(async move {
            while let Ok(dgram) = dg_conn.read_datagram().await {
                if dgram.len() < 2 || dgram[0] != TUIC_VERSION {
                    continue;
                }
                if dgram[1] == CMD_HEARTBEAT {
                    continue;
                }
                if dgram[1] == CMD_PACKET {
                    dispatch_reply(&dg_assocs, &dgram);
                }
            }
            dg_assocs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
        });

        // Background uni-stream receiver for QUIC-stream UDP replies.
        let uni_conn = conn.clone();
        let uni_assocs = udp_assocs.clone();
        tokio::spawn(async move {
            while let Ok(mut recv) = uni_conn.accept_uni().await {
                let assocs = uni_assocs.clone();
                tokio::spawn(async move {
                    let mut hdr = [0u8; 2];
                    if recv.read_exact(&mut hdr).await.is_err()
                        || hdr[0] != TUIC_VERSION
                        || hdr[1] != CMD_PACKET
                    {
                        return;
                    }
                    let Ok(rest) = recv.read_to_end(65536).await else {
                        return;
                    };
                    let mut full = Vec::with_capacity(2 + rest.len());
                    full.extend_from_slice(&hdr);
                    full.extend_from_slice(&rest);
                    dispatch_reply(&assocs, &full);
                });
            }
        });

        Ok(Arc::new(Self {
            _endpoint: endpoint,
            conn,
            udp_native,
            next_assoc: AtomicU16::new(1),
            next_pkt: AtomicU16::new(1),
            udp_assocs,
        }))
    }

    fn is_live(&self) -> bool {
        self.conn.close_reason().is_none()
    }

    async fn open_tcp(&self, host: &Host, port: u16) -> io::Result<Box<dyn Stream>> {
        let (mut send, recv) = self.conn.open_bi().await.map_err(io::Error::other)?;
        let addr = match host {
            Host::Ip(ip) => TuicAddr::Socket(SocketAddr::new(*ip, port)),
            Host::Domain(d) => TuicAddr::Domain(d.clone(), port),
        };
        let mut head = Vec::with_capacity(32);
        head.push(TUIC_VERSION);
        head.push(CMD_CONNECT);
        addr.encode(&mut head);
        send.write_all(&head).await?;
        Ok(Box::new(TuicBiStream { send, recv }))
    }

    fn open_cone_udp(self: &Arc<Self>) -> TuicConeUdp {
        let assoc_id = self.next_assoc.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(UDP_CHAN_CAP);
        self.udp_assocs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(assoc_id, tx);
        TuicConeUdp {
            session: self.clone(),
            assoc_id,
            rx: Mutex::new(rx),
        }
    }
}

fn dispatch_reply(assocs: &UdpAssocMap, raw: &[u8]) {
    let Some((hdr, off)) = TuicPacketHeader::decode(raw) else {
        return;
    };
    let end = off.saturating_add(hdr.size as usize).min(raw.len());
    let payload = Bytes::copy_from_slice(&raw[off..end]);
    let from = match hdr.addr {
        TuicAddr::Socket(s) => s,
        _ => SocketAddr::from(([0, 0, 0, 0], 0)),
    };
    let tx = assocs
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&hdr.assoc_id)
        .cloned();
    if let Some(tx) = tx {
        let _ = tx.try_send((from, payload));
    }
}

pub struct TuicConeUdp {
    session: Arc<TuicSession>,
    assoc_id: u16,
    rx: Mutex<mpsc::Receiver<(SocketAddr, Bytes)>>,
}

impl TuicConeUdp {
    pub async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<()> {
        let pkt_id = self.session.next_pkt.fetch_add(1, Ordering::Relaxed);
        let hdr = TuicPacketHeader {
            assoc_id: self.assoc_id,
            pkt_id,
            frag_total: 1,
            frag_id: 0,
            size: data.len().min(u16::MAX as usize) as u16,
            addr: TuicAddr::Socket(addr),
        };
        let wire = hdr.encode(data);

        let fits_datagram = self
            .session
            .conn
            .max_datagram_size()
            .is_some_and(|max| wire.len() <= max);

        if self.session.udp_native && fits_datagram {
            self.session
                .conn
                .send_datagram(Bytes::from(wire))
                .map_err(io::Error::other)?;
        } else {
            let mut uni = self
                .session
                .conn
                .open_uni()
                .await
                .map_err(io::Error::other)?;
            uni.write_all(&wire).await?;
            let _ = uni.finish();
        }
        Ok(())
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (from, payload) = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
        let n = payload.len().min(buf.len());
        buf[..n].copy_from_slice(&payload[..n]);
        Ok((n, from))
    }
}

impl Drop for TuicConeUdp {
    fn drop(&mut self) {
        self.session
            .udp_assocs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.assoc_id);
        let conn = self.session.conn.clone();
        let assoc_id = self.assoc_id;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Ok(mut uni) = conn.open_uni().await {
                    let mut buf = [0u8; 4];
                    buf[0] = TUIC_VERSION;
                    buf[1] = CMD_DISSOCIATE;
                    buf[2..4].copy_from_slice(&assoc_id.to_be_bytes());
                    let _ = uni.write_all(&buf).await;
                    let _ = uni.finish();
                }
            });
        }
    }
}

pub struct TuicUdpLink {
    cone: TuicConeUdp,
    target: SocketAddr,
}

impl TuicUdpLink {
    pub async fn send(&self, data: &[u8]) -> io::Result<()> {
        self.cone.send_to(data, self.target).await
    }

    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let (n, _) = self.cone.recv_from(buf).await?;
        Ok(n)
    }
}

pub struct TuicOutbound {
    pub tag: String,
    pub address: String,
    pub port: u16,
    uuid: [u8; 16],
    password: String,
    pub tls_config: TlsClientConfig,
    pub udp_native: bool,
    session: Mutex<Option<Arc<TuicSession>>>,
}

impl fmt::Debug for TuicOutbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TuicOutbound")
            .field("tag", &self.tag)
            .field("address", &self.address)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl TuicOutbound {
    pub fn parse(tag: &str, outbound: &Value) -> Result<Self, String> {
        let err = |m: &str| format!("outbound {tag:?} (tuic): {m}");
        let settings = outbound.get("settings").unwrap_or(&Value::Null);
        let server_obj = settings
            .get("servers")
            .and_then(Value::as_array)
            .and_then(|s| s.first())
            .unwrap_or(settings);

        let address = server_obj
            .get("address")
            .or_else(|| server_obj.get("server"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| err("missing server address"))?
            .to_owned();

        let port = server_obj
            .get("port")
            .or_else(|| server_obj.get("server_port"))
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p != 0)
            .ok_or_else(|| err("invalid or missing port"))?;

        let uuid_str = server_obj
            .get("uuid")
            .or_else(|| server_obj.get("id"))
            .and_then(Value::as_str)
            .ok_or_else(|| err("missing uuid"))?;
        let uuid = *uuid::Uuid::parse_str(uuid_str)
            .map_err(|e| err(&format!("invalid uuid {uuid_str:?}: {e}")))?
            .as_bytes();

        let password = server_obj
            .get("password")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();

        let udp_relay_mode = server_obj
            .get("udpRelayMode")
            .or_else(|| server_obj.get("udp_relay_mode"))
            .and_then(Value::as_str)
            .unwrap_or("native");
        let udp_native = !udp_relay_mode.eq_ignore_ascii_case("quic");

        let stream = outbound.get("streamSettings").unwrap_or(&Value::Null);
        let tls_settings = stream.get("tlsSettings").unwrap_or(&Value::Null);
        let server_name = tls_settings
            .get("serverName")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| address.clone());
        let allow_insecure = tls_settings
            .get("allowInsecure")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let alpn: Vec<String> = tls_settings
            .get("alpn")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .filter(|v: &Vec<String>| !v.is_empty())
            .unwrap_or_else(|| vec!["h3".to_owned()]);

        let tls_config = TlsClientConfig {
            server_name,
            allow_insecure,
            pinned_peer_cert_sha256: Vec::new(),
            verify_peer_cert_by_name: Vec::new(),
            custom_roots: Vec::new(),
            alpn,
            fingerprint: None,
        };

        Ok(Self {
            tag: tag.to_owned(),
            address,
            port,
            uuid,
            password,
            tls_config,
            udp_native,
            session: Mutex::new(None),
        })
    }

    async fn get_session(&self) -> io::Result<Arc<TuicSession>> {
        let mut guard = self.session.lock().await;
        if let Some(s) = &*guard {
            if s.is_live() {
                return Ok(s.clone());
            }
        }
        let s = TuicSession::connect(
            &self.address,
            self.port,
            self.uuid,
            &self.password,
            &self.tls_config,
            self.udp_native,
        )
        .await?;
        *guard = Some(s.clone());
        Ok(s)
    }

    pub async fn connect(&self, host: &Host, port: u16) -> io::Result<Box<dyn Stream>> {
        let session = self.get_session().await?;
        session.open_tcp(host, port).await
    }

    pub async fn open_cone_udp(&self) -> io::Result<TuicConeUdp> {
        let session = self.get_session().await?;
        Ok(session.open_cone_udp())
    }

    pub async fn open_udp(&self, host: &Host, port: u16) -> io::Result<TuicUdpLink> {
        let target = resolve(host, port).await?;
        let cone = self.open_cone_udp().await?;
        Ok(TuicUdpLink { cone, target })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    #[test]
    fn parse_tuic_outbound_fields() {
        let bad = serde_json::json!({"settings": {"address": "example.com", "port": 443}});
        assert!(TuicOutbound::parse("t", &bad).is_err());

        let ok = serde_json::json!({
            "settings": {
                "address": "example.com",
                "port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555",
                "password": "pw",
                "udpRelayMode": "quic"
            },
            "streamSettings": {
                "security": "tls",
                "tlsSettings": {"serverName": "tuic.example.com", "allowInsecure": true}
            }
        });
        let parsed = TuicOutbound::parse("t", &ok).unwrap();
        assert_eq!(parsed.tag, "t");
        assert_eq!(parsed.port, 443);
        assert!(!parsed.udp_native);
        assert_eq!(parsed.tls_config.server_name, "tuic.example.com");
        assert!(parsed.tls_config.allow_insecure);
    }

    #[tokio::test]
    async fn tuic_client_server_tcp_and_udp_roundtrip() {
        // TCP echo server.
        let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_echo_addr = tcp_echo.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        // UDP echo server.
        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_echo_addr = udp_echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = udp_echo.recv_from(&mut buf).await {
                let _ = udp_echo.send_to(&buf[..n], from).await;
            }
        });

        // Generate self-signed cert for loopback TUIC server.
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_pem = cert.cert.pem();
        let key_pem = cert.signing_key.serialize_pem();
        let free_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let tuic_port = free_udp.local_addr().unwrap().port();
        drop(free_udp);

        let uuid_str = "11111111-2222-3333-4444-555555555555";
        let uuid_bytes = *uuid::Uuid::parse_str(uuid_str).unwrap().as_bytes();

        let cfg_json = serde_json::json!({
            "inbounds": [{
                "tag": "tuic-in",
                "listen": "127.0.0.1",
                "port": tuic_port,
                "protocol": "tuic",
                "settings": {
                    "users": [{"uuid": uuid_str, "password": "tuic-secret", "email": "u@test"}]
                },
                "streamSettings": {
                    "security": "tls",
                    "tlsSettings": {
                        "alpn": ["h3"],
                        "certificates": [{
                            "certificate": cert_pem.lines().collect::<Vec<_>>(),
                            "key": key_pem.lines().collect::<Vec<_>>()
                        }]
                    }
                }
            }]
        });
        let parsed_cfg = crate::config::parse(&cfg_json.to_string()).unwrap();
        let inbound = &parsed_cfg.inbounds[0];
        let router = Arc::new(crate::routing::Router::build(&serde_json::json!({}), &[]).unwrap());
        let ctx = Arc::new(crate::vless::Context {
            tag: "tuic-in".into(),
            protocol: "tuic",
            port: tuic_port,
            users: Default::default(),
            ss_users: Default::default(),
            ss_method: Default::default(),
            ss_password: Default::default(),
            hysteria_users: Default::default(),
            tuic_users: std::sync::RwLock::new(vec![crate::tuic::TuicUser {
                uuid: uuid_bytes,
                password: "tuic-secret".into(),
                email: "u@test".into(),
                level: 0,
            }]),
            anytls_users: Default::default(),
            socks_auth: Default::default(),
            router: router.clone(),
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

        let handle = crate::tuic::start(inbound, ctx, router).await.unwrap();

        let out_cfg = serde_json::json!({
            "settings": {
                "address": "127.0.0.1",
                "port": tuic_port,
                "uuid": uuid_str,
                "password": "tuic-secret"
            },
            "streamSettings": {
                "security": "tls",
                "tlsSettings": {"serverName": "localhost", "allowInsecure": true, "alpn": ["h3"]}
            }
        });
        let outbound = TuicOutbound::parse("tuic-out", &out_cfg).unwrap();

        // 1. TCP roundtrip.
        let mut tcp = outbound
            .connect(&Host::Ip(tcp_echo_addr.ip()), tcp_echo_addr.port())
            .await
            .unwrap();
        tcp.write_all(b"hello-tuic-tcp").await.unwrap();
        let mut tcp_reply = [0u8; 14];
        tcp.read_exact(&mut tcp_reply).await.unwrap();
        assert_eq!(&tcp_reply, b"hello-tuic-tcp");

        // 2. UDP roundtrip (Full Cone).
        let udp = outbound.open_cone_udp().await.unwrap();
        udp.send_to(b"hello-tuic-udp", udp_echo_addr).await.unwrap();
        let mut udp_reply = [0u8; 64];
        let (n, from) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut udp_reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&udp_reply[..n], b"hello-tuic-udp");
        assert_eq!(from, udp_echo_addr);

        handle.abort();
    }
}
