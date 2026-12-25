//! Inbound SOCKS5 and HTTP CONNECT proxy handlers.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::timeout;
use xray_config::Network;
use xray_proxy::inbound::{
    copy_body_chunked, copy_body_length, encode_socks5_udp_datagram, negotiate_socks5,
    parse_socks4_connect, parse_socks5_request_message, parse_socks5_udp_datagram,
    read_http_request_head, read_http_response, write_socks5_command_not_supported,
    write_socks5_success, write_socks5_success_with_bind, HttpBody, HttpInboundAccounts,
    PlainHttpError, PlainHttpRequest, SocksCommand, SocksInboundAuth, SOCKS4_GRANTED,
    SOCKS4_REJECTED, SOCKS4_VERSION,
};
use xray_routing::{Target, TargetAddr};

use crate::httpupgrade::PrefixedStream;
use crate::outbound::{self, ConeUdp};
use crate::routing::Action;
use crate::stats;
use crate::vless::{
    copy_buf, host_label, read_first, relay_policy, Activity, Context, Host, RouteRequest,
};

/// Xray's SOCKS inbound (also named `mixed`): the first byte picks SOCKS 5,
/// SOCKS 4/4a, or HTTP on the same port.
pub async fn serve_socks<S>(
    mut stream: S,
    auth: &SocksInboundAuth,
    udp_enabled: bool,
    ctx: &Context,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    level: u32,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut first = [0u8; 1];
    timeout(
        crate::policy::for_level(level).handshake,
        stream.read_exact(&mut first),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks handshake timeout"))??;
    match first[0] {
        SOCKS4_VERSION => serve_socks4(stream, auth, ctx, peer, level).await,
        5 => {
            let stream = PrefixedStream::new(stream, first.to_vec());
            serve_socks5(stream, auth, udp_enabled, ctx, peer, local, level).await
        }
        _ => {
            serve_http(
                PrefixedStream::new(stream, first.to_vec()),
                auth,
                ctx,
                peer,
                level,
            )
            .await
        }
    }
}

async fn serve_socks4<S>(
    mut stream: S,
    auth: &SocksInboundAuth,
    ctx: &Context,
    peer: SocketAddr,
    level: u32,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if matches!(auth, SocksInboundAuth::Password(_)) {
        stream.write_all(&SOCKS4_REJECTED).await?;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socks 4 is not allowed when auth is required.",
        ));
    }
    let request = timeout(
        crate::policy::for_level(level).handshake,
        parse_socks4_connect(&mut stream),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks handshake timeout"))?;
    let target = match request {
        Ok(target) => target,
        Err(e) => {
            stream.write_all(&SOCKS4_REJECTED).await?;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("socks4: {e}"),
            ));
        }
    };
    stream.write_all(&SOCKS4_GRANTED).await?;
    stream.flush().await?;
    let _online = stats::get().connect("", level, peer.ip());
    let (host, port) = target_to_host_port(&target);
    relay_tcp(
        stream,
        ctx,
        ("", level),
        peer,
        host,
        port,
        Vec::new(),
        "tcp",
    )
    .await
}

async fn serve_socks5<S>(
    mut stream: S,
    auth: &SocksInboundAuth,
    udp_enabled: bool,
    ctx: &Context,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    level: u32,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let deadline = tokio::time::Instant::now() + crate::policy::for_level(level).handshake;
    let auth_user = tokio::time::timeout_at(deadline, negotiate_socks5(&mut stream, auth))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks handshake timeout"))?
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("socks auth: {e}")))?;

    let email = auth_user
        .as_ref()
        .map(|u| u.as_str().to_owned())
        .unwrap_or_default();
    let _online = match stats::get().try_connect(&email, level, peer.ip()) {
        Ok(guard) => guard,
        Err(reason) => {
            crate::log::warn!(
                "socks: rejected {} ({}): {reason}",
                crate::log::mask(peer),
                email
            );
            return Ok(());
        }
    };

    let req = tokio::time::timeout_at(deadline, parse_socks5_request_message(&mut stream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks request timeout"))?;
    let req = match req {
        Ok(req) => req,
        // Xray answers BIND and unknown commands with "command not supported".
        Err(e @ xray_proxy::inbound::SocksParseError::UnsupportedCommand(_)) => {
            let _ = write_socks5_command_not_supported(&mut stream).await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("socks request: {e}"),
            ));
        }
        Err(e) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("socks request: {e}"),
            ))
        }
    };

    match req.command {
        SocksCommand::Connect => {
            // Like Xray, reply before dialing: the first payload is needed for routing.
            write_socks5_success(&mut stream)
                .await
                .map_err(|e| io::Error::other(format!("{e}")))?;
            stream.flush().await?;
            let (host, port) = target_to_host_port(&req.target);
            relay_tcp(
                stream,
                ctx,
                (&email, level),
                peer,
                host,
                port,
                Vec::new(),
                "tcp",
            )
            .await
        }
        SocksCommand::UdpAssociate => {
            if !udp_enabled {
                let _ = write_socks5_command_not_supported(&mut stream).await;
                return Ok(());
            }
            let relay_ip = local.map_or(IpAddr::V4(Ipv4Addr::LOCALHOST), |a| a.ip().to_canonical());
            let udp_relay = UdpSocket::bind((relay_ip, 0)).await?;
            write_socks5_success_with_bind(&mut stream, udp_relay.local_addr()?)
                .await
                .map_err(|e| io::Error::other(format!("{e}")))?;
            stream.flush().await?;

            // The association lives as long as its TCP connection.
            let tcp_closed = async {
                let mut discard = [0u8; 1];
                let _ = stream.read(&mut discard).await;
                Ok(())
            };
            tokio::select! {
                r = relay_udp(&udp_relay, ctx, &email, peer, level) => r,
                r = tcp_closed => r,
            }
        }
    }
}

/// Relays a SOCKS UDP association. The first datagram picks the outbound, like a
/// VLESS UDP session and later datagrams follow it, as in Xray.
async fn relay_udp(
    udp_relay: &UdpSocket,
    ctx: &Context,
    email: &str,
    peer: SocketAddr,
    level: u32,
) -> io::Result<()> {
    let policy = crate::policy::for_level(level);
    let (first, client) = loop {
        timeout(policy.conn_idle, udp_relay.readable())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "idle"))??;
        let mut pooled = crate::vless::PooledBuffer::acquire(65535);
        let (n, from) = match udp_relay.try_recv_from(&mut pooled.buf) {
            Ok(pair) => pair,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        };
        if from.ip().to_canonical() != peer.ip().to_canonical() {
            continue;
        }
        if let Ok(datagram) = parse_socks5_udp_datagram(&pooled.buf[..n]) {
            break (datagram, from);
        }
    };
    let (host, port) = target_to_host_port(&first.target);
    let route = RouteRequest {
        ctx_tag: &ctx.tag,
        inbound_protocol: Some(ctx.protocol),
        inbound_port: ctx.port,
        email,
        peer,
        network: Network::Udp,
        host: &host,
        port,
        sniffing: &ctx.sniffing,
        vless_route: None,
        from_prefix: "udp",
    };
    let decision = match route.allow(&ctx.router, &first.payload).await {
        Some(d) if !matches!(d.action, Action::Block(_)) => d,
        // Keep the association (its TCP control connection) open and drop the packets.
        _ => return std::future::pending().await,
    };
    let cone = ConeUdp::open(ctx.router.clone(), &decision).await?;
    let traffic = stats::get()
        .traffic(&ctx.tag, email, level, &decision.tag)
        .with_access_close(decision.access_close.clone());
    let activity = Activity::new();
    if let Ok(target) = cone.target(&host, port).await {
        cone.send_to(&first.payload, target).await?;
        traffic.up(first.payload.len());
    }

    let up = Box::pin(async {
        loop {
            udp_relay.readable().await?;
            let mut pooled = crate::vless::PooledBuffer::acquire(65535);
            let (n, from) = match udp_relay.try_recv_from(&mut pooled.buf) {
                Ok(pair) => pair,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            };
            if from != client {
                continue;
            }
            activity.touch();
            let parsed = parse_socks5_udp_datagram(&pooled.buf[..n]);
            drop(pooled);
            let Ok(datagram) = parsed else {
                continue;
            };
            let (host, port) = target_to_host_port(&datagram.target);
            if let Ok(target) = cone.target(&host, port).await {
                let _ = cone.send_to(&datagram.payload, target).await;
                traffic.up(datagram.payload.len());
            }
        }
    });
    let down = Box::pin(async {
        loop {
            let (pooled, n, from) = cone.recv_from_pooled().await?;
            activity.touch();
            let target = Target::new(
                TargetAddr::Ip(from.ip()),
                from.port(),
                xray_routing::Network::Udp,
            );
            let encoded = encode_socks5_udp_datagram(&target, &pooled.buf[..n]);
            drop(pooled);
            if let Ok(wire) = encoded {
                let _ = udp_relay.send_to(&wire, client).await;
                traffic.down(n);
            }
        }
    });
    relay_policy(up, down, &activity, policy).await
}

/// Waits for the first payload, routes it and relays a proxied TCP connection.
#[allow(clippy::too_many_arguments)]
async fn relay_tcp<S>(
    stream: S,
    ctx: &Context,
    (email, level): (&str, u32),
    peer: SocketAddr,
    mut host: Host,
    port: u16,
    mut early: Vec<u8>,
    from_prefix: &'static str,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let policy = crate::policy::for_level(level);
    let (mut uplink, mut downlink) = tokio::io::split(stream);
    if early.is_empty() && (ctx.router.needs_sniff() || ctx.sniffing.enabled()) {
        read_first(&mut uplink, &mut early).await;
    }
    let route = RouteRequest {
        ctx_tag: &ctx.tag,
        inbound_protocol: Some(ctx.protocol),
        inbound_port: ctx.port,
        email,
        peer,
        network: Network::Tcp,
        host: &host,
        port,
        sniffing: &ctx.sniffing,
        vless_route: None,
        from_prefix,
    };
    let Some(decision) = route.allow(&ctx.router, &early).await else {
        return Ok(());
    };
    // Only blackhole's http response gets here; connect plays it back.
    ctx.sniffing.override_host(&early, &mut host);
    let target = outbound::connect(&ctx.router, &decision, &host, port).await?;
    let traffic = stats::get()
        .traffic(&ctx.tag, email, level, &decision.tag)
        .with_access_close(decision.access_close.clone());
    let (mut target_r, mut target_w) = tokio::io::split(target);
    if !early.is_empty() {
        target_w
            .write_all(&early)
            .await
            .map_err(|e| io::Error::new(e.kind(), format!("target early write: {e}")))?;
        traffic.up(early.len());
    }
    let activity = Activity::new();
    relay_policy(
        async {
            copy_buf(
                &mut uplink,
                &mut target_w,
                &activity,
                |n| traffic.up(n),
                policy.buffer_size,
            )
            .await
            .map_err(|e| io::Error::new(e.kind(), format!("uplink copy: {e}")))
        },
        async {
            copy_buf(
                &mut target_r,
                &mut downlink,
                &activity,
                |n| traffic.down(n),
                policy.buffer_size,
            )
            .await
            .map_err(|e| io::Error::new(e.kind(), format!("downlink copy: {e}")))
        },
        &activity,
        policy,
    )
    .await
}

// The head is read before authentication; Go's net/http allows the same 1 MiB.
const MAX_HTTP_HEAD: u64 = 1 << 20;

const HTTP_CONNECT_ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";
const HTTP_PROXY_AUTH_REQUIRED: &[u8] =
    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\n\r\n";
const HTTP_BAD_REQUEST: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nProxy-Connection: close\r\nContent-Length: 0\r\n\r\n";
const HTTP_SERVICE_UNAVAILABLE: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nProxy-Connection: close\r\nContent-Length: 0\r\n\r\n";

/// Xray's HTTP server: `CONNECT` is answered before routing; other requests
/// are forwarded one by one, each routed on its own, and the connection takes
/// another request after a response of known length when the client sent
/// `Proxy-Connection: keep-alive`.
pub async fn serve_http<S>(
    mut stream: S,
    auth: &SocksInboundAuth,
    ctx: &Context,
    peer: SocketAddr,
    level: u32,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let policy = crate::policy::for_level(level);
    let accounts = HttpInboundAccounts::from(auth);
    loop {
        let head = timeout(
            policy.handshake,
            read_http_request_head(&mut (&mut stream).take(MAX_HTTP_HEAD)),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "http request timeout"))?;
        let head = match head {
            Ok(head) => head,
            Err(e) => {
                // Go's bufio has already read what the client sent, so closing sends
                // a FIN; bytes left unread here would turn it into a reset.
                let mut rest = [0u8; 4096];
                let _ = timeout(std::time::Duration::ZERO, stream.read(&mut rest)).await;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("http request: {e}"),
                ));
            }
        };
        let proxy_authorization = head.proxy_authorization.as_deref().map(|v| v.as_slice());
        let Some(user) = accounts.basic_user(proxy_authorization) else {
            stream.write_all(HTTP_PROXY_AUTH_REQUIRED).await?;
            stream.flush().await?;
            return Ok(());
        };
        let email = user
            .as_ref()
            .map(|u| u.as_str().to_owned())
            .unwrap_or_default();
        let _online = match stats::get().try_connect(&email, level, peer.ip()) {
            Ok(guard) => guard,
            Err(reason) => {
                crate::log::warn!(
                    "http: rejected {} ({}): {reason}",
                    crate::log::mask(peer),
                    email
                );
                return Ok(());
            }
        };

        if let Some(target) = head.connect_target() {
            let target = target.map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("http request: {e}"))
            })?;
            stream.write_all(HTTP_CONNECT_ESTABLISHED).await?;
            stream.flush().await?;
            let (host, port) = target_to_host_port(&target);
            return relay_tcp(
                stream,
                ctx,
                (&email, level),
                peer,
                host,
                port,
                Vec::new(),
                "",
            )
            .await;
        }
        let request = match PlainHttpRequest::new(&head) {
            Ok(request) => request,
            Err(PlainHttpError::NoHost) => {
                stream.write_all(HTTP_BAD_REQUEST).await?;
                stream.flush().await?;
                return Ok(());
            }
            Err(PlainHttpError::Malformed) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "http request: malformed",
                ))
            }
        };
        let reusable = forward_plain(&mut stream, &request, ctx, &email, peer, level).await?;
        if !(reusable && request.keep_alive) {
            return Ok(());
        }
    }
}

/// Sends one request on with `Connection: close` and its response back, and
/// tells whether the client connection can take another: when the response's
/// length was known and every byte went through.
async fn forward_plain<S>(
    stream: &mut S,
    request: &PlainHttpRequest,
    ctx: &Context,
    email: &str,
    peer: SocketAddr,
    level: u32,
) -> io::Result<bool>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let forwarded = request.forwarded_head();
    let (host, port) = target_to_host_port(&request.destination);
    let route = RouteRequest {
        ctx_tag: &ctx.tag,
        inbound_protocol: Some(ctx.protocol),
        inbound_port: ctx.port,
        email,
        peer,
        network: Network::Tcp,
        host: &host,
        port,
        sniffing: &crate::vless::Sniffing::default(),
        vless_route: None,
        from_prefix: "",
    };
    let Some(decision) = route.allow(&ctx.router, &forwarded).await else {
        stream.write_all(HTTP_SERVICE_UNAVAILABLE).await?;
        return Ok(false);
    };
    let target: Box<dyn outbound::Stream> = match &decision.action {
        // Xray reads the blackhole's `http` answer back like any response.
        Action::Block(block) => match block.response() {
            Some(response) => Box::new(tokio::io::join(
                std::io::Cursor::new(response.to_vec()),
                tokio::io::sink(),
            )),
            None => return Ok(false),
        },
        _ => match outbound::connect(&ctx.router, &decision, &host, port).await {
            Ok(target) => target,
            Err(e) => {
                crate::log::info!("http forward to {}:{port}: {e}", host_label(&host));
                stream.write_all(HTTP_SERVICE_UNAVAILABLE).await?;
                return Ok(false);
            }
        },
    };
    let traffic = stats::get()
        .traffic(&ctx.tag, email, level, &decision.tag)
        .with_access_close(decision.access_close.clone());
    let activity = Activity::new();
    let (target_r, mut target_w) = tokio::io::split(Touch {
        inner: target,
        activity: &activity,
    });
    let mut target_r = tokio::io::BufReader::new(target_r);
    let (mut client_r, mut client_w) = tokio::io::split(stream);

    let upload = async {
        target_w.write_all(&forwarded).await?;
        traffic.up(forwarded.len());
        let body = match request.body {
            HttpBody::Length(length) => {
                copy_body_length(&mut client_r, &mut target_w, length).await?;
                length
            }
            HttpBody::Chunked => copy_body_chunked(&mut client_r, &mut target_w).await?,
            HttpBody::None | HttpBody::UntilClose => 0,
        };
        traffic.up(body as usize);
        target_w.flush().await
    };
    let download = async {
        let response = match read_http_response(&mut target_r, &request.method).await {
            Ok(response) => response,
            Err(e) => {
                crate::log::info!("http response from {}:{port}: {e}", host_label(&host));
                client_w.write_all(HTTP_SERVICE_UNAVAILABLE).await?;
                return Ok(false);
            }
        };
        if let Some(informational) = &response.informational {
            client_w.write_all(informational).await?;
        }
        let head = response.head;
        let client_head = head.client_head(&request.method);
        client_w.write_all(&client_head).await?;
        let body = match head.body {
            HttpBody::Length(length) => {
                copy_body_length(&mut target_r, &mut client_w, length).await?;
                length
            }
            HttpBody::Chunked => copy_body_chunked(&mut target_r, &mut client_w).await?,
            HttpBody::UntilClose => tokio::io::copy(&mut target_r, &mut client_w).await?,
            HttpBody::None => 0,
        };
        traffic.down(client_head.len() + body as usize);
        client_w.flush().await?;
        io::Result::Ok(head.keeps_alive())
    };
    let policy = crate::policy::for_level(level);
    tokio::select! {
        (uploaded, downloaded) = async { tokio::join!(upload, download) } => {
            Ok(uploaded.is_ok() && downloaded.unwrap_or(false))
        }
        () = crate::vless::idle_for(&activity, policy.conn_idle) => Ok(false),
    }
}

/// Marks activity whenever bytes move to or from the target.
struct Touch<'a, S> {
    inner: S,
    activity: &'a Activity,
}

impl<S: AsyncRead + Unpin> AsyncRead for Touch<'_, S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let filled = buf.filled().len();
        let poll = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if buf.filled().len() > filled {
            self.activity.touch();
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Touch<'_, S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let poll = std::pin::Pin::new(&mut self.inner).poll_write(cx, data);
        if matches!(poll, std::task::Poll::Ready(Ok(n)) if n > 0) {
            self.activity.touch();
        }
        poll
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn target_to_host_port(target: &Target) -> (Host, u16) {
    let host = match &target.addr {
        TargetAddr::Ip(ip) => Host::Ip(*ip),
        TargetAddr::Domain(d) => Host::Domain(d.clone()),
    };
    (host, target.port)
}
