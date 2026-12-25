use std::{
    collections::HashMap,
    fmt, io,
    io::IoSliceMut,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{
        atomic::{AtomicU32, AtomicU64, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use blake2::{digest::consts::U32, Blake2b, Digest};
use bytes::Bytes;
use quinn::{udp, AsyncUdpSocket, Runtime, UdpPoller};
use rand::{Rng, RngCore};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use zeroize::{Zeroize, Zeroizing};

use xray_proxy::hysteria::{
    decode_tcp_request, decode_udp_message, encode_tcp_response, encode_udp_message,
    fragment_udp_message, Reassembler, TcpResponse, UdpMessage, WireError,
};
use xray_transport::hysteria::gecko::{self, GeckoPacketSize, Reassembly};

use crate::{
    config::Inbound,
    outbound::{self, UdpLink},
    routing::Router,
    stats,
    vless::{self, Host, HysteriaUser, RouteRequest},
};
use xray_config::Network;

const GECKO_MAX_PEERS: usize = 4096;
/// About 2000 messages mid-reassembly (8 chunks of up to 2 KiB each).
const GECKO_MAX_BUFFERED: usize = 32 << 20;

type GeckoPeers = HashMap<SocketAddr, (Reassembly, Instant)>;

const SALT_LEN: usize = 8;

const MAX_REASSEMBLERS: usize = 256;
const MAX_UDP_SESSIONS: usize = 1024;

fn key(password: &str, salt: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2b::<U32>::new();
    hasher.update(password.as_bytes());
    hasher.update(salt);
    hasher.finalize().into()
}

fn encode(password: &str, salt: [u8; SALT_LEN], input: &[u8], output: &mut [u8]) {
    let mut mask = key(password, &salt);
    output[..SALT_LEN].copy_from_slice(&salt);
    for (i, byte) in input.iter().enumerate() {
        output[SALT_LEN + i] = byte ^ mask[i % mask.len()];
    }
    mask.zeroize();
}

fn decode(password: &str, buffer: &mut [u8], meta: &mut udp::RecvMeta) {
    if meta.stride <= SALT_LEN
        || meta.len > buffer.len()
        || (!meta.len.is_multiple_of(meta.stride) && meta.len % meta.stride <= SALT_LEN)
    {
        meta.len = 0;
        meta.stride = 1;
        return;
    }
    let mut written = 0;
    for offset in (0..meta.len).step_by(meta.stride) {
        let end = (offset + meta.stride).min(meta.len);
        let mut mask = key(password, &buffer[offset..offset + SALT_LEN]);
        for i in 0..end - offset - SALT_LEN {
            buffer[written + i] = buffer[offset + SALT_LEN + i] ^ mask[i % mask.len()];
        }
        written += end - offset - SALT_LEN;
        mask.zeroize();
    }
    meta.len = written;
    meta.stride -= SALT_LEN;
}

pub(crate) struct ServerCarrierSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    password: Arc<Zeroizing<String>>,
    gecko: Option<GeckoPacketSize>,
    last_message: AtomicU32,
    scratch: Mutex<Box<[u8]>>,
    send_buffer: Mutex<Vec<u8>>,
    /// Pre-auth Gecko reassembly per source address, plus the payload bytes it holds.
    reassemblies: Mutex<(GeckoPeers, usize)>,
}

impl ServerCarrierSocket {
    pub(crate) fn new(
        inner: Arc<dyn AsyncUdpSocket>,
        password: Arc<Zeroizing<String>>,
        gecko: Option<GeckoPacketSize>,
    ) -> Self {
        Self {
            inner,
            password,
            gecko,
            last_message: AtomicU32::new(0),
            scratch: Mutex::new(vec![0u8; 65536].into_boxed_slice()),
            send_buffer: Mutex::new(Vec::with_capacity(2048)),
            reassemblies: Mutex::new((HashMap::new(), 0)),
        }
    }

    fn next_message(&self) -> u8 {
        self.last_message
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1) as u8
    }
}

impl fmt::Debug for ServerCarrierSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerCarrierSocket")
            .field("gecko", &self.gecko)
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for ServerCarrierSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &udp::Transmit) -> io::Result<()> {
        let mut buffer = self.send_buffer.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(gecko) = self
            .gecko
            .as_ref()
            .filter(|_| gecko::is_fragmented(transmit.contents))
        {
            let message = self.next_message();
            let frames =
                gecko::fragment(transmit.contents, message, *gecko, &mut rand::thread_rng());
            for (index, frame) in frames.iter().enumerate() {
                buffer.resize(frame.len() + SALT_LEN, 0);
                let mut salt = [0u8; SALT_LEN];
                rand::thread_rng().fill_bytes(&mut salt);
                encode(&self.password, salt, frame, &mut buffer);
                let fragment = udp::Transmit {
                    destination: transmit.destination,
                    ecn: transmit.ecn,
                    contents: &buffer,
                    segment_size: None,
                    src_ip: transmit.src_ip,
                };
                match self.inner.try_send(&fragment) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock && index > 0 => {
                        return Ok(());
                    }
                    Err(error) => return Err(error),
                }
            }
            return Ok(());
        }

        buffer.resize(transmit.contents.len() + SALT_LEN, 0);
        let mut salt = [0u8; SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        encode(&self.password, salt, transmit.contents, &mut buffer);
        let rewritten = udp::Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &buffer,
            segment_size: None,
            src_ip: transmit.src_ip,
        };
        self.inner.try_send(&rewritten)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            let mut scratch = self.scratch.lock().unwrap_or_else(|e| e.into_inner());
            let mut wire = [IoSliceMut::new(&mut scratch)];
            let count = std::task::ready!(self.inner.poll_recv(cx, &mut wire, &mut meta[..1]))?;
            if count == 0 {
                return Poll::Ready(Ok(0));
            }
            if meta[0].len <= SALT_LEN {
                continue;
            }

            decode(&self.password, &mut scratch, &mut meta[0]);
            if meta[0].len == 0 {
                continue;
            }

            if let Some(_gecko) = &self.gecko {
                let datagram = &scratch[..meta[0].len];
                if gecko::is_fragmented(datagram) {
                    if let Some(frame) = gecko::parse_frame(datagram) {
                        let now = Instant::now();
                        let completed = {
                            let mut guard =
                                self.reassemblies.lock().unwrap_or_else(|e| e.into_inner());
                            let (reassemblies, buffered) = &mut *guard;
                            if reassemblies.len() >= GECKO_MAX_PEERS
                                || *buffered >= GECKO_MAX_BUFFERED
                            {
                                reassemblies.retain(|_, (r, last)| {
                                    let keep = now.duration_since(*last) < Duration::from_secs(10);
                                    if !keep {
                                        *buffered -= r.buffered();
                                    }
                                    keep
                                });
                                // Source addresses are spoofable before auth, so the
                                // byte budget, not the peer count, bounds memory.
                                if *buffered >= GECKO_MAX_BUFFERED
                                    || (reassemblies.len() >= GECKO_MAX_PEERS
                                        && !reassemblies.contains_key(&meta[0].addr))
                                {
                                    continue;
                                }
                            }
                            let entry = reassemblies
                                .entry(meta[0].addr)
                                .or_insert_with(|| (Reassembly::default(), now));
                            entry.1 = now;
                            let before = entry.0.buffered();
                            let done = entry.0.accept(now, frame);
                            *buffered = *buffered - before + entry.0.buffered();
                            done
                        };
                        if let Some(msg) = completed {
                            meta[0].len = msg.len();
                            meta[0].stride = msg.len();
                            if msg.len() <= bufs[0].len() {
                                bufs[0][..msg.len()].copy_from_slice(&msg);
                            } else {
                                meta[0].len = 0;
                                meta[0].stride = 1;
                            }
                            return Poll::Ready(Ok(1));
                        }
                    }
                    continue;
                }
            }

            if meta[0].len <= bufs[0].len() {
                bufs[0][..meta[0].len].copy_from_slice(&scratch[..meta[0].len]);
            } else {
                meta[0].len = 0;
                meta[0].stride = 1;
            }
            return Poll::Ready(Ok(1));
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

fn parse_host_port(s: &str) -> Option<(Host, u16)> {
    if let Some(rest) = s.strip_prefix('[') {
        let (ip_str, port_str) = rest.split_once("]:")?;
        let ip = ip_str.parse::<IpAddr>().ok()?;
        let port = port_str.parse::<u16>().ok()?;
        Some((Host::Ip(ip), port))
    } else {
        let (host_str, port_str) = s.rsplit_once(':')?;
        let port = port_str.parse::<u16>().ok()?;
        if let Ok(ip) = host_str.parse::<IpAddr>() {
            Some((Host::Ip(ip), port))
        } else {
            Some((Host::Domain(host_str.to_owned()), port))
        }
    }
}

fn random_padding(min: usize, max: usize) -> String {
    let mut rng = rand::thread_rng();
    let len = rng.gen_range(min..=max);
    (0..len)
        .map(|_| rng.gen_range(b'a'..=b'z') as char)
        .collect()
}

pub async fn start(
    inbound: &Inbound,
    ctx: Arc<vless::Context>,
    _router: Arc<Router>,
) -> Result<tokio::task::AbortHandle, String> {
    if inbound.has_udphop {
        let addr_str = if inbound.listen.is_empty() {
            "0.0.0.0"
        } else {
            &inbound.listen
        };
        return Err(format!(
            "failed to listen on address: {}:{} > transport/internet/finalmask/udphop: udphop: client only",
            addr_str, inbound.port
        ));
    }

    let tls_settings = inbound.tls.as_ref().ok_or("Hysteria requires TLS")?;
    let rustls_config =
        crate::build_rustls_server_config(tls_settings, vec![b"h3".to_vec()], true)?;
    let quic_server_crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(rustls_config))
            .map_err(|e| format!("quic server tls: {e}"))?;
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
    // Xray's hub: reno when asked, otherwise BBR; quinn's own default is Cubic, which
    // collapses on long or lossy links.
    let params = inbound.quic_params.as_ref();
    match params.map(|p| p.congestion) {
        Some(xray_config::QuicCongestion::Reno) => {
            transport.congestion_controller_factory(Arc::new(
                quinn::congestion::NewRenoConfig::default(),
            ));
        }
        Some(xray_config::QuicCongestion::Brutal | xray_config::QuicCongestion::ForceBrutal)
            if params.is_some_and(|p| p.brutal_up_bytes_per_sec > 0) =>
        {
            let p = params.unwrap();
            transport.congestion_controller_factory(xray_transport::brutal_controller_factory(
                p.brutal_up_bytes_per_sec,
                p.brutal_disable_loss_compensation,
            ));
        }
        _ => {
            transport
                .congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        }
    }
    server_config.transport_config(Arc::new(transport));

    let listen_addr: SocketAddr = if inbound.listen.is_empty() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), inbound.port)
    } else {
        inbound
            .listen
            .parse::<IpAddr>()
            .map(|ip| SocketAddr::new(ip, inbound.port))
            .map_err(|e| format!("invalid listen address: {e}"))?
    };

    let std_socket = std::net::UdpSocket::bind(listen_addr)
        .map_err(|e| format!("failed to bind UDP socket on {listen_addr}: {e}"))?;
    let tokio_socket = quinn::TokioRuntime
        .wrap_udp_socket(std_socket)
        .map_err(|e| e.to_string())?;

    let abstract_socket: Arc<dyn AsyncUdpSocket> = if let Some(pwd) = &inbound.hysteria_salamander {
        Arc::new(ServerCarrierSocket::new(
            tokio_socket,
            Arc::new(Zeroizing::new(pwd.clone())),
            inbound.hysteria_gecko,
        ))
    } else {
        tokio_socket
    };

    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(server_config),
        abstract_socket,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(|e| e.to_string())?;

    let udp_idle_timeout = Duration::from_secs(inbound.hysteria_udp_idle_timeout.unwrap_or(60));
    let masq = inbound.hysteria_masq.clone();

    let task = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let ctx = ctx.clone();
            let masq = masq.clone();
            // The handshake runs in its own task: one stalled peer must not hold up the rest.
            tokio::spawn(async move {
                match incoming.await {
                    Ok(connection) => {
                        handle_connection(connection, ctx, udp_idle_timeout, masq).await
                    }
                    Err(e) => crate::log::debug!("quic handshake failed: {e}"),
                }
            });
        }
    });

    Ok(task.abort_handle())
}

async fn serve_masq<S>(
    response: &mut h3::server::RequestStream<S, Bytes>,
    masq: Option<&crate::config::HysteriaMasqConfig>,
    req_path: &str,
) where
    S: h3::quic::BidiStream<Bytes>,
{
    match masq {
        None
        | Some(crate::config::HysteriaMasqConfig {
            masq_type: crate::config::HysteriaMasqType::NotFound,
            ..
        }) => {
            let resp = http::Response::builder()
                .status(http::StatusCode::NOT_FOUND)
                .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
                .body(())
                .ok();
            if let Some(resp) = resp {
                if response.send_response(resp).await.is_ok() {
                    let _ = response
                        .send_data(Bytes::from_static(b"404 page not found\n"))
                        .await;
                }
            }
        }
        Some(crate::config::HysteriaMasqConfig {
            masq_type: crate::config::HysteriaMasqType::String,
            masq_string,
            masq_string_headers,
            masq_string_status_code,
            ..
        }) => {
            let status = if *masq_string_status_code != 0 {
                http::StatusCode::from_u16(*masq_string_status_code).unwrap_or(http::StatusCode::OK)
            } else {
                http::StatusCode::OK
            };
            let mut builder = http::Response::builder().status(status);
            for (k, v) in masq_string_headers {
                builder = builder.header(k.as_str(), v.as_str());
            }
            if let Ok(resp) = builder.body(()) {
                if response.send_response(resp).await.is_ok() {
                    if let Some(s) = masq_string {
                        let _ = response
                            .send_data(Bytes::copy_from_slice(s.as_bytes()))
                            .await;
                    }
                }
            }
        }
        Some(crate::config::HysteriaMasqConfig {
            masq_type: crate::config::HysteriaMasqType::File,
            masq_file,
            ..
        }) => {
            let mut served = false;
            if let Some(dir) = masq_file {
                let clean_path = req_path.trim_start_matches('/');
                let target_path = std::path::Path::new(dir).join(clean_path);
                if let (Ok(canonical_dir), Ok(canonical_target)) = (
                    std::fs::canonicalize(dir),
                    std::fs::canonicalize(&target_path),
                ) {
                    if canonical_target.starts_with(&canonical_dir) && canonical_target.is_file() {
                        if let Ok(contents) = std::fs::read(&canonical_target) {
                            let resp = http::Response::builder()
                                .status(http::StatusCode::OK)
                                .body(())
                                .ok();
                            if let Some(resp) = resp {
                                if response.send_response(resp).await.is_ok() {
                                    let _ = response.send_data(Bytes::from(contents)).await;
                                    served = true;
                                }
                            }
                        }
                    }
                }
            }
            if !served {
                let resp = http::Response::builder()
                    .status(http::StatusCode::NOT_FOUND)
                    .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
                    .body(())
                    .ok();
                if let Some(resp) = resp {
                    if response.send_response(resp).await.is_ok() {
                        let _ = response
                            .send_data(Bytes::from_static(b"404 page not found\n"))
                            .await;
                    }
                }
            }
        }
        Some(crate::config::HysteriaMasqConfig {
            masq_type: crate::config::HysteriaMasqType::Proxy,
            ..
        }) => {
            let resp = http::Response::builder()
                .status(http::StatusCode::BAD_GATEWAY)
                .body(())
                .ok();
            if let Some(resp) = resp {
                let _ = response.send_response(resp).await;
            }
        }
    }
    let _ = response.finish().await;
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn handle_connection(
    connection: quinn::Connection,
    ctx: Arc<vless::Context>,
    udp_idle_timeout: Duration,
    masq: Option<crate::config::HysteriaMasqConfig>,
) {
    let masq_for_auth = masq.clone();
    let auth_res = tokio::time::timeout(Duration::from_secs(4), async {
        let mut h3_conn: h3::server::Connection<_, Bytes> =
            h3::server::Connection::new(h3_quinn::Connection::new(connection.clone()))
                .await
                .ok()?;
        let request = h3_conn.accept().await.ok()??;
        let (request, mut response) = request.resolve_request().await.ok()?;

        let is_auth_path = request.uri().path().ends_with("/auth") || request.uri().path() == "/";
        if request.method() != http::Method::POST || !is_auth_path {
            serve_masq(&mut response, masq_for_auth.as_ref(), request.uri().path()).await;
            return None;
        }
        let auth_header = match request
            .headers()
            .get("hysteria-auth")
            .and_then(|h| h.to_str().ok())
        {
            Some(a) => a,
            None => {
                serve_masq(&mut response, masq_for_auth.as_ref(), request.uri().path()).await;
                return None;
            }
        };

        let user = {
            let users = ctx
                .hysteria_users
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            users
                .iter()
                .find(|u| constant_time_eq(u.auth.as_bytes(), auth_header.as_bytes()))
                .cloned()
        };
        let user = match user {
            Some(u) => u,
            None => {
                serve_masq(&mut response, masq_for_auth.as_ref(), request.uri().path()).await;
                return None;
            }
        };

        let padding = random_padding(256, 1024);
        let resp = http::Response::builder()
            .status(http::StatusCode::from_u16(233).unwrap())
            .header("hysteria-udp", "true")
            .header("hysteria-cc-rx", "0")
            .header("hysteria-padding", padding)
            .body(())
            .ok()?;
        response.send_response(resp).await.ok()?;
        response.finish().await.ok()?;

        // h3::server::Connection::drop sends H3_NO_ERROR closing the underlying
        // QUIC connection. In Hysteria 2, HTTP/3 is only used for the initial auth
        // exchange; keep it alive until the QUIC connection is gone.
        let closed = connection.clone();
        tokio::spawn(async move {
            closed.closed().await;
            drop(h3_conn);
        });
        Some(user)
    })
    .await;

    let user = match auth_res {
        Ok(Some(u)) => u,
        _ => {
            connection.close(0x100u32.into(), b"unauthorized");
            return;
        }
    };

    let peer_addr = connection.remote_address();
    let _online = match stats::get().try_connect(&user.email, user.level, peer_addr.ip()) {
        Ok(guard) => guard,
        Err(reason) => {
            crate::log::warn!(
                "hysteria: rejected {} ({}): {reason}",
                crate::log::mask(peer_addr),
                user.email
            );
            connection.close(0x100u32.into(), reason.as_bytes());
            return;
        }
    };

    let conn_for_tcp = connection.clone();
    let ctx_for_tcp = ctx.clone();
    let user_for_tcp = user.clone();

    let tcp_task = tokio::spawn(handle_tcp_streams(conn_for_tcp, ctx_for_tcp, user_for_tcp));
    let udp_task = tokio::spawn(handle_udp_datagrams(
        connection,
        ctx,
        user,
        udp_idle_timeout,
    ));

    let _ = tokio::join!(tcp_task, udp_task);
}

async fn handle_tcp_streams(
    connection: quinn::Connection,
    ctx: Arc<vless::Context>,
    user: HysteriaUser,
) {
    let peer = connection.remote_address();
    while let Ok((mut send, mut recv)) = connection.accept_bi().await {
        let ctx = ctx.clone();
        let user = user.clone();
        tokio::spawn(async move {
            let mut wire = Vec::new();
            let mut buf = [0u8; 2048];
            let header = tokio::time::timeout(crate::policy::get().handshake, async {
                loop {
                    let n = match recv.read(&mut buf).await {
                        Ok(Some(n)) => n,
                        _ => return None,
                    };
                    wire.extend_from_slice(&buf[..n]);
                    match decode_tcp_request(&wire) {
                        Ok(_) => return Some(()),
                        Err(WireError::Incomplete) => {
                            if wire.len() > 8192 {
                                return None;
                            }
                        }
                        Err(_) => return None,
                    }
                }
            })
            .await;
            let Ok(Some(())) = header else {
                return;
            };
            let Ok((req, consumed)) = decode_tcp_request(&wire) else {
                return;
            };

            let host_port = req.address;
            let (host, port) = match parse_host_port(host_port) {
                Some(hp) => hp,
                None => return,
            };

            let early = &wire[consumed..];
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

            let decision = match route.allow(&ctx.router, early).await {
                Some(d) => d,
                None => {
                    let resp = encode_tcp_response(&TcpResponse {
                        status: 1,
                        message: b"",
                        padding: b"",
                    })
                    .unwrap_or_default();
                    let _ = send.write_all(&resp).await;
                    let _ = send.finish();
                    return;
                }
            };

            let resp = encode_tcp_response(&TcpResponse {
                status: 0,
                message: b"",
                padding: b"",
            })
            .unwrap_or_default();
            if send.write_all(&resp).await.is_err() {
                return;
            }

            let mut outbound_stream =
                match outbound::connect(&ctx.router, &decision, &host, port).await {
                    Ok(s) => s,
                    Err(_) => return,
                };

            if !early.is_empty() && outbound_stream.write_all(early).await.is_err() {
                return;
            }

            crate::log::debug("[hysteria] connected outbound, relaying");

            let traffic = stats::get()
                .traffic(&ctx.tag, &user.email, user.level, &decision.tag)
                .with_access_close(decision.access_close.clone());
            let (mut out_r, mut out_w) = tokio::io::split(outbound_stream);

            let policy = crate::policy::for_level(user.level);
            let activity = vless::Activity::new();
            let _ = vless::relay_policy(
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
            )
            .await;
        });
    }
}

type SessionEntry = (mpsc::Sender<Vec<u8>>, Arc<AtomicU64>, u64);
type UdpSessions = Arc<Mutex<HashMap<u32, SessionEntry>>>;

fn insert_udp_session(
    sessions: &mut HashMap<u32, SessionEntry>,
    session_id: u32,
    entry: SessionEntry,
) {
    if !sessions.contains_key(&session_id) && sessions.len() >= MAX_UDP_SESSIONS {
        if let Some(victim) = sessions
            .iter()
            .min_by_key(|(_, (_, last_active, _))| last_active.load(Ordering::Relaxed))
            .map(|(id, _)| *id)
        {
            sessions.remove(&victim);
        }
    }
    sessions.insert(session_id, entry);
}

async fn handle_udp_datagrams(
    connection: quinn::Connection,
    ctx: Arc<vless::Context>,
    user: HysteriaUser,
    udp_idle_timeout: Duration,
) {
    let peer = connection.remote_address();
    let conn_start = Instant::now();
    let timeout_ms = udp_idle_timeout.as_millis() as u64;
    let sessions: UdpSessions = Arc::new(Mutex::new(HashMap::new()));
    let mut next_generation = 0u64;
    let reassemblers: Arc<Mutex<HashMap<u32, Reassembler>>> = Arc::new(Mutex::new(HashMap::new()));

    let sessions_sweep = sessions.clone();
    let reassemblers_sweep = reassemblers.clone();
    let sweep_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        loop {
            interval.tick().await;
            let now = Instant::now();
            let now_ms = conn_start.elapsed().as_millis() as u64;
            let mut s = sessions_sweep.lock().unwrap_or_else(|e| e.into_inner());
            s.retain(|_, (_, last_active, _)| {
                now_ms.saturating_sub(last_active.load(Ordering::Relaxed)) < timeout_ms
            });
            drop(s);
            let mut r = reassemblers_sweep.lock().unwrap_or_else(|e| e.into_inner());
            r.retain(|_, reassembler| {
                reassembler.expire(now);
                reassembler.buffered_payload_bytes() > 0
            });
        }
    });

    while let Ok(datagram) = connection.read_datagram().await {
        let message = match decode_udp_message(&datagram) {
            Ok(m) => m,
            Err(_) => continue,
        };

        let (address_str, payload) = if message.fragment_count <= 1 {
            (message.address.to_owned(), message.payload.to_vec())
        } else {
            let mut r_map = reassemblers.lock().unwrap_or_else(|e| e.into_inner());
            // Each partial packet holds up to 64 KiB; cap them per connection.
            if r_map.len() >= MAX_REASSEMBLERS && !r_map.contains_key(&message.session_id) {
                continue;
            }
            let reassembler = r_map.entry(message.session_id).or_insert_with(|| {
                Reassembler::new(message.session_id, 65535, Duration::from_secs(10))
                    .expect("valid reassembler")
            });
            match reassembler.feed(&message, Instant::now()) {
                Ok(Some(datagram)) => (datagram.address, datagram.payload),
                _ => continue,
            }
        };

        let session_id = message.session_id;
        let session_tx = {
            let s_map = sessions.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((tx, last_active, _)) = s_map.get(&session_id) {
                last_active.store(conn_start.elapsed().as_millis() as u64, Ordering::Relaxed);
                Some(tx.clone())
            } else {
                None
            }
        };

        if let Some(tx) = session_tx {
            let _ = tx.try_send(payload);
        } else {
            let (host, port) = match parse_host_port(&address_str) {
                Some(hp) => hp,
                None => continue,
            };
            let route = RouteRequest {
                ctx_tag: &ctx.tag,
                inbound_protocol: Some(ctx.protocol),
                inbound_port: ctx.port,
                email: &user.email,
                peer,
                network: Network::Udp,
                host: &host,
                port,
                sniffing: &ctx.sniffing,
                vless_route: None,
                from_prefix: "",
            };
            let decision = match route.allow(&ctx.router, &payload).await {
                Some(d) => d,
                None => continue,
            };
            let link = match UdpLink::open(&ctx.router, &decision, &host, port).await {
                Ok(l) => Arc::new(l),
                Err(_) => continue,
            };

            let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
            next_generation += 1;
            let generation = next_generation;
            let last_active = Arc::new(AtomicU64::new(conn_start.elapsed().as_millis() as u64));
            // The task sends the first packet so a slow target cannot stall this loop.
            let _ = tx.try_send(payload);
            {
                let mut s_map = sessions.lock().unwrap_or_else(|e| e.into_inner());
                insert_udp_session(
                    &mut s_map,
                    session_id,
                    (tx, last_active.clone(), generation),
                );
            }

            let conn = connection.clone();
            let sessions_for_task = sessions.clone();
            let traffic = stats::get()
                .traffic(&ctx.tag, &user.email, user.level, &decision.tag)
                .with_access_close(decision.access_close.clone());
            let addr_for_down = address_str.clone();

            tokio::spawn(async move {
                let link_up = link.clone();
                let traffic_up = traffic.clone();
                let up = async move {
                    while let Some(packet) = rx.recv().await {
                        traffic_up.up(packet.len());
                        if link_up.send(&packet).await.is_err() {
                            break;
                        }
                    }
                };

                let link_down = link;
                let traffic_down = traffic;
                let last_active_down = last_active;
                let down = async move {
                    let mut buf = vec![0u8; 65535];
                    let mut packet_id: u16 = 1;
                    loop {
                        let n = match link_down.recv(&mut buf).await {
                            Ok(n) if n > 0 => n,
                            _ => break,
                        };
                        last_active_down
                            .store(conn_start.elapsed().as_millis() as u64, Ordering::Relaxed);
                        traffic_down.down(n);
                        let max_dgram = conn.max_datagram_size().unwrap_or(1200);
                        let msg = UdpMessage {
                            session_id,
                            packet_id,
                            fragment_id: 0,
                            fragment_count: 1,
                            address: &addr_for_down,
                            payload: &buf[..n],
                        };
                        packet_id = packet_id.wrapping_add(1);

                        match fragment_udp_message(&msg, max_dgram) {
                            Ok(fragments) => {
                                for frag in fragments {
                                    if let Ok(encoded) = encode_udp_message(&frag) {
                                        if conn
                                            .send_datagram_wait(Bytes::from(encoded))
                                            .await
                                            .is_err()
                                        {
                                            return;
                                        }
                                    }
                                }
                            }
                            Err(_) => {
                                if let Ok(encoded) = encode_udp_message(&msg) {
                                    let _ = conn.send_datagram_wait(Bytes::from(encoded)).await;
                                }
                            }
                        }
                    }
                };

                tokio::select! {
                    _ = up => {},
                    _ = down => {},
                }

                let mut s_map = sessions_for_task.lock().unwrap_or_else(|e| e.into_inner());
                if s_map.get(&session_id).is_some_and(|e| e.2 == generation) {
                    s_map.remove(&session_id);
                }
            });
        }
    }

    sweep_task.abort();
    sessions.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_session_insert_evicts_least_recently_active() {
        let mut sessions = HashMap::new();
        for id in 0..MAX_UDP_SESSIONS as u32 {
            let (tx, _rx) = mpsc::channel(1);
            let last_active = Arc::new(AtomicU64::new(u64::from(id) + 10));
            insert_udp_session(&mut sessions, id, (tx, last_active, u64::from(id)));
        }
        // Session 0 was touched at t=10; simulate newer activity on it so session 1 (t=11) is LRU.
        sessions.get(&0).unwrap().1.store(99_999, Ordering::Relaxed);

        let (tx, _rx) = mpsc::channel(1);
        insert_udp_session(
            &mut sessions,
            MAX_UDP_SESSIONS as u32,
            (tx, Arc::new(AtomicU64::new(100_000)), 9_999),
        );

        assert_eq!(sessions.len(), MAX_UDP_SESSIONS);
        assert!(sessions.contains_key(&0));
        assert!(!sessions.contains_key(&1));
        assert!(sessions.contains_key(&(MAX_UDP_SESSIONS as u32)));
    }
}
