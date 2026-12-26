//! Cleanroom AnyTLS client outbound (sing-box AnyTLS v1/v2 wire protocol).
//!
//! Multiplexes logical TCP streams over a single TLS/REALITY carrier using
//! `ServerConnector` (inheriting uTLS fingerprints, ALPN, `sockopt`, and
//! `dialerProxy` support).

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, Mutex};

use crate::anytls::{
    encode_socks5_addr, Frame, CMD_ALERT, CMD_FIN, CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_PSH,
    CMD_SERVER_SETTINGS, CMD_SETTINGS, CMD_SYN, CMD_SYNACK, CMD_UPDATE_PADDING_SCHEME, CMD_WASTE,
};
use crate::outbound::Stream;
use crate::outbound_transport::ServerConnector;
use crate::vless::{Host, CONNECT_TIMEOUT};

const STREAM_CHAN_CAP: usize = 64;
const DUPLEX_BUF_SIZE: usize = 32 * 1024;
const MAX_WRITE_CHUNK: usize = 32 * 1024;

struct StreamEntry {
    tx: mpsc::Sender<Vec<u8>>,
    synack: Option<oneshot::Sender<Result<(), String>>>,
}

struct AnyTlsSession {
    write_tx: mpsc::Sender<Frame>,
    streams: Arc<StdMutex<HashMap<u32, StreamEntry>>>,
    next_id: AtomicU32,
    alive: Arc<AtomicBool>,
}

impl AnyTlsSession {
    async fn connect(
        connector: &ServerConnector,
        password_hash: [u8; 32],
    ) -> io::Result<Arc<Self>> {
        let mut carrier = connector.connect().await?;

        // Step 1: 32-byte SHA-256(password) + 2-byte padding_len (0).
        let mut auth = [0u8; 34];
        auth[..32].copy_from_slice(&password_hash);
        carrier.write_all(&auth).await?;

        // Step 2: advertise AnyTLS v2 so the server sends SynAck on stream open.
        let settings = Frame {
            cmd: CMD_SETTINGS,
            stream_id: 0,
            data: b"v=2\n".to_vec(),
        };
        carrier.write_all(&settings.encode()).await?;
        carrier.flush().await?;

        let (mut carrier_r, mut carrier_w) = tokio::io::split(carrier);
        let (write_tx, mut write_rx) = mpsc::channel::<Frame>(256);
        let streams: Arc<StdMutex<HashMap<u32, StreamEntry>>> =
            Arc::new(StdMutex::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));

        let alive_w = alive.clone();
        tokio::spawn(async move {
            while let Some(frame) = write_rx.recv().await {
                let wire = frame.encode();
                if carrier_w.write_all(&wire).await.is_err() {
                    break;
                }
                if write_rx.is_empty() && carrier_w.flush().await.is_err() {
                    break;
                }
            }
            alive_w.store(false, Ordering::Relaxed);
            let _ = carrier_w.shutdown().await;
        });

        let streams_r = streams.clone();
        let write_tx_r = write_tx.clone();
        let alive_r = alive.clone();
        tokio::spawn(async move {
            loop {
                let frame = match Frame::read_from(&mut carrier_r).await {
                    Ok(f) => f,
                    Err(_) => break,
                };
                match frame.cmd {
                    CMD_WASTE
                    | CMD_ALERT
                    | CMD_UPDATE_PADDING_SCHEME
                    | CMD_HEART_RESPONSE
                    | CMD_SERVER_SETTINGS => {}
                    CMD_HEART_REQUEST => {
                        let _ = write_tx_r
                            .send(Frame {
                                cmd: CMD_HEART_RESPONSE,
                                stream_id: frame.stream_id,
                                data: Vec::new(),
                            })
                            .await;
                    }
                    CMD_SYNACK => {
                        let synack = {
                            let mut map = streams_r
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            map.get_mut(&frame.stream_id).and_then(|e| e.synack.take())
                        };
                        if let Some(tx) = synack {
                            let res = if frame.data.is_empty() {
                                Ok(())
                            } else {
                                Err(String::from_utf8_lossy(&frame.data).into_owned())
                            };
                            let _ = tx.send(res);
                        }
                    }
                    CMD_PSH => {
                        let tx = {
                            let map = streams_r
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            map.get(&frame.stream_id).map(|e| e.tx.clone())
                        };
                        if let Some(tx) = tx {
                            if tx.send(frame.data).await.is_err() {
                                streams_r
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .remove(&frame.stream_id);
                            }
                        }
                    }
                    CMD_FIN => {
                        let entry = streams_r
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .remove(&frame.stream_id);
                        if let Some(mut entry) = entry {
                            if let Some(tx) = entry.synack.take() {
                                let msg = if frame.data.is_empty() {
                                    "anytls stream closed before synack".to_owned()
                                } else {
                                    String::from_utf8_lossy(&frame.data).into_owned()
                                };
                                let _ = tx.send(Err(msg));
                            }
                        }
                    }
                    _ => {}
                }
            }
            alive_r.store(false, Ordering::Relaxed);
            let mut map = streams_r
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (_, mut entry) in map.drain() {
                if let Some(tx) = entry.synack.take() {
                    let _ = tx.send(Err("anytls session closed".to_owned()));
                }
            }
        });

        Ok(Arc::new(Self {
            write_tx,
            streams,
            next_id: AtomicU32::new(1),
            alive,
        }))
    }

    fn is_live(&self) -> bool {
        self.alive.load(Ordering::Relaxed) && !self.write_tx.is_closed()
    }

    async fn open_stream(&self, host: &Host, port: u16) -> io::Result<Box<dyn Stream>> {
        let stream_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (rx_tx, mut rx_rx) = mpsc::channel::<Vec<u8>>(STREAM_CHAN_CAP);
        let (synack_tx, synack_rx) = oneshot::channel();

        {
            let mut map = self
                .streams
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            map.insert(
                stream_id,
                StreamEntry {
                    tx: rx_tx,
                    synack: Some(synack_tx),
                },
            );
        }

        let send_open = async {
            self.write_tx
                .send(Frame {
                    cmd: CMD_SYN,
                    stream_id,
                    data: Vec::new(),
                })
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "anytls session closed"))?;
            self.write_tx
                .send(Frame {
                    cmd: CMD_PSH,
                    stream_id,
                    data: encode_socks5_addr(host, port),
                })
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "anytls session closed"))?;
            Ok::<(), io::Error>(())
        };

        if let Err(e) = send_open.await {
            self.streams
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&stream_id);
            return Err(e);
        }

        match tokio::time::timeout(CONNECT_TIMEOUT, synack_rx).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(msg))) => {
                self.streams
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&stream_id);
                return Err(io::Error::other(format!(
                    "anytls server rejected stream: {msg}"
                )));
            }
            Ok(Err(_)) => {
                self.streams
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&stream_id);
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "anytls stream closed during handshake",
                ));
            }
            Err(_) => {
                self.streams
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&stream_id);
                let _ = self.write_tx.try_send(Frame {
                    cmd: CMD_FIN,
                    stream_id,
                    data: Vec::new(),
                });
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "anytls synack timeout",
                ));
            }
        }

        let (client, server) = tokio::io::duplex(DUPLEX_BUF_SIZE);
        let (mut app_r, mut app_w) = tokio::io::split(server);
        let write_tx = self.write_tx.clone();
        let streams = self.streams.clone();

        tokio::spawn(async move {
            let up = async {
                let mut buf = vec![0u8; MAX_WRITE_CHUNK];
                loop {
                    match app_r.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if write_tx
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
                let _ = write_tx
                    .send(Frame {
                        cmd: CMD_FIN,
                        stream_id,
                        data: Vec::new(),
                    })
                    .await;
            };

            let down = async {
                while let Some(chunk) = rx_rx.recv().await {
                    if chunk.is_empty() {
                        continue;
                    }
                    if app_w.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                let _ = app_w.shutdown().await;
            };

            let _ = tokio::join!(up, down);
            streams
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&stream_id);
        });

        Ok(Box::new(client))
    }
}

pub struct AnyTlsOutbound {
    pub tag: String,
    pub connector: ServerConnector,
    password_hash: [u8; 32],
    session: Mutex<Option<Arc<AnyTlsSession>>>,
}

impl fmt::Debug for AnyTlsOutbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnyTlsOutbound")
            .field("tag", &self.tag)
            .field("server", &self.connector.server)
            .finish_non_exhaustive()
    }
}

impl AnyTlsOutbound {
    pub fn parse(tag: &str, outbound: &Value) -> Result<Self, String> {
        let err = |m: &str| format!("outbound {tag:?} (anytls): {m}");
        let connector = ServerConnector::parse(tag, "anytls", outbound)?;
        let settings = outbound.get("settings").unwrap_or(&Value::Null);

        let password = settings
            .get("password")
            .and_then(Value::as_str)
            .or_else(|| {
                settings
                    .get("servers")
                    .and_then(Value::as_array)
                    .and_then(|s| s.first())
                    .and_then(|s| s.get("password"))
                    .and_then(Value::as_str)
            })
            .filter(|p| !p.is_empty())
            .ok_or_else(|| err("missing password in settings"))?;

        let password_hash: [u8; 32] = Sha256::digest(password.as_bytes()).into();

        Ok(Self {
            tag: tag.to_owned(),
            connector,
            password_hash,
            session: Mutex::new(None),
        })
    }

    pub async fn connect(&self, host: &Host, port: u16) -> io::Result<Box<dyn Stream>> {
        let session = {
            let mut guard = self.session.lock().await;
            match &*guard {
                Some(s) if s.is_live() => s.clone(),
                _ => {
                    let s = AnyTlsSession::connect(&self.connector, self.password_hash).await?;
                    *guard = Some(s.clone());
                    s
                }
            }
        };
        session.open_stream(host, port).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn parse_requires_password_and_server() {
        let bad = serde_json::json!({"settings": {"address": "example.com", "port": 443}});
        assert!(AnyTlsOutbound::parse("a", &bad).is_err());

        let ok = serde_json::json!({
            "settings": {"address": "example.com", "port": 443, "password": "secret"},
            "streamSettings": {"security": "tls", "tlsSettings": {"serverName": "example.com"}}
        });
        let parsed = AnyTlsOutbound::parse("a", &ok).unwrap();
        assert_eq!(parsed.tag, "a");
        assert_eq!(parsed.connector.server.1, 443);
    }

    #[tokio::test]
    async fn anytls_client_server_roundtrip() {
        // Echo TCP target on loopback.
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_listener.accept().await {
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

        // AnyTLS server on loopback (plain TCP carrier for unit test).
        let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();
        let router = Arc::new(crate::routing::Router::build(&serde_json::json!({}), &[]).unwrap());
        let ctx =
            Arc::new(crate::vless::Context {
                tag: "anytls-in".into(),
                protocol: "anytls",
                port: srv_addr.port(),
                users: Default::default(),
                ss_users: Default::default(),
                ss_method: Default::default(),
                ss_password: Default::default(),
                hysteria_users: Default::default(),
                tuic_users: Default::default(),
                anytls_users: std::sync::RwLock::new(vec![
                    crate::anytls::AnyTlsUser::from_password("roundtrip-pass", "u@test".into(), 0),
                ]),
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

        tokio::spawn(async move {
            if let Ok((stream, peer)) = srv_listener.accept().await {
                let (r, w) = tokio::io::split(stream);
                let _ = crate::anytls::serve(r, w, &ctx, peer).await;
            }
        });

        let cfg = serde_json::json!({
            "settings": {
                "address": "127.0.0.1",
                "port": srv_addr.port(),
                "password": "roundtrip-pass"
            },
            "streamSettings": {"security": "none"}
        });
        let outbound = AnyTlsOutbound::parse("anytls-out", &cfg).unwrap();

        // Open two multiplexed streams over the same AnyTLS session.
        for msg in [b"hello-anytls-1".as_slice(), b"hello-anytls-2".as_slice()] {
            let mut stream = outbound
                .connect(&Host::Ip(echo_addr.ip()), echo_addr.port())
                .await
                .unwrap();
            stream.write_all(msg).await.unwrap();
            let mut reply = vec![0u8; msg.len()];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, msg);
        }
    }
}
