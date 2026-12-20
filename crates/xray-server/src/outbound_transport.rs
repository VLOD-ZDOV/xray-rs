//! Shared transport dialer and connector for outbounds (VLESS, VMess, Trojan, Shadowsocks, HTTP).

use std::fmt;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use serde_json::Value;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::timeout;
use xray_routing::{Target, TargetAddr};
use xray_transport::stream::{
    resolve_user_agent, Authority, GrpcConfig, GrpcTransport, HttpUpgradeConfig, TransportLayer,
    WebSocketConfig, XhttpConnectTarget,
};
use xray_transport::{
    BoxedTransportStream, ConnectorConfig, HappyEyeballsConfig, RealityClientConfig,
    ResolvedTcpConnector, TlsClientConfig, TransportDialer, TransportError, TransportStream,
};

use crate::vless::{resolve_all, Host, CONNECT_TIMEOUT};

pub struct TransportStreamWrapper<S>(pub S);

impl<S: AsyncRead + AsyncWrite + Send + Unpin> AsyncRead for TransportStreamWrapper<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin> AsyncWrite for TransportStreamWrapper<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin> TransportStream for TransportStreamWrapper<S> {
    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(self, cx, output)
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, input)
    }
}

pub struct ChainedTcpConnector {
    pub router: Arc<crate::routing::Router>,
    pub proxy_tag: String,
}

#[async_trait::async_trait]
impl ResolvedTcpConnector for ChainedTcpConnector {
    async fn connect_resolved(
        &self,
        original_target: &Target,
        _candidates: &[std::net::SocketAddr],
        _happy_eyeballs: Option<&HappyEyeballsConfig>,
    ) -> Result<BoxedTransportStream, TransportError> {
        let decision = self.router.decision_for_tag(&self.proxy_tag);
        let host = match &original_target.addr {
            TargetAddr::Ip(ip) => Host::Ip(*ip),
            TargetAddr::Domain(d) => Host::Domain(d.clone()),
        };
        let stream = crate::outbound::connect(&self.router, &decision, &host, original_target.port)
            .await
            .map_err(TransportError::Tcp)?;
        Ok(Box::new(TransportStreamWrapper(stream)))
    }
}

pub struct OutboundProtector {
    pub sockopt: Option<Arc<crate::config::SockoptSettings>>,
    pub send_through: Option<crate::routing::SendThrough>,
    pub inner: Option<Arc<dyn xray_transport::SocketProtector>>,
}

impl OutboundProtector {
    pub fn new(
        sockopt: Option<Arc<crate::config::SockoptSettings>>,
        send_through: Option<crate::routing::SendThrough>,
        inner: Option<Arc<dyn xray_transport::SocketProtector>>,
    ) -> Self {
        Self {
            sockopt,
            send_through,
            inner,
        }
    }
}

impl xray_transport::SocketProtector for OutboundProtector {
    fn protect(&self, socket: xray_transport::SocketHandle) -> io::Result<()> {
        if let Some(inner) = &self.inner {
            inner.protect(socket)?;
        }
        Ok(())
    }

    #[cfg(unix)]
    fn protect_fd(&self, socket: std::os::fd::BorrowedFd<'_>) -> io::Result<()> {
        if let Some(inner) = &self.inner {
            inner.protect_fd(socket)?;
        }
        Ok(())
    }

    fn apply_tcp_socket(&self, socket: &tokio::net::TcpSocket) -> io::Result<()> {
        if let Some(st) = &self.send_through {
            if let Some(ip) = st.resolve_ip() {
                socket.bind(std::net::SocketAddr::new(ip, 0))?;
            }
        }
        if let Some(sockopt) = &self.sockopt {
            crate::sockopt::apply_dial(socket, sockopt)?;
        }
        if let Some(inner) = &self.inner {
            inner.apply_tcp_socket(socket)?;
        }
        Ok(())
    }

    fn apply_std_udp_socket(&self, socket: &std::net::UdpSocket) -> io::Result<()> {
        if let Some(sockopt) = &self.sockopt {
            crate::sockopt::apply_dial_udp(socket, sockopt)?;
        }
        if let Some(inner) = &self.inner {
            inner.apply_std_udp_socket(socket)?;
        }
        Ok(())
    }

    fn apply_udp_socket(&self, socket: &tokio::net::UdpSocket) -> io::Result<()> {
        if let Some(sockopt) = &self.sockopt {
            crate::sockopt::apply_dial_udp(socket, sockopt)?;
        }
        if let Some(inner) = &self.inner {
            inner.apply_udp_socket(socket)?;
        }
        Ok(())
    }
}

pub struct ServerConnector {
    pub tag: String,
    pub protocol: String,
    pub server: (Host, u16),
    pub dialer: std::sync::RwLock<TransportDialer>,
    pub connector: ConnectorConfig,
    pub transport: TransportLayer,
    pub download: Option<Arc<crate::xhttp_outbound::XhttpDownloadTarget>>,
    pub sockopt: Option<Arc<crate::config::SockoptSettings>>,
    pub send_through: Option<crate::routing::SendThrough>,
    pub kcp: Option<Arc<crate::kcp::KcpSettings>>,
}

impl fmt::Debug for ServerConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConnector")
            .field("tag", &self.tag)
            .field("protocol", &self.protocol)
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

impl ServerConnector {
    pub fn parse(tag: &str, protocol: &str, outbound: &Value) -> Result<Self, String> {
        let err = |m: &str| format!("outbound {tag:?} ({protocol}): {m}");
        let settings = outbound.get("settings").unwrap_or(&Value::Null);

        let (address, port) = if let Some(vnext) = settings
            .get("vnext")
            .and_then(Value::as_array)
            .and_then(|v| v.first())
        {
            let addr = vnext
                .get("address")
                .and_then(Value::as_str)
                .ok_or_else(|| err("missing vnext address"))?;
            let p = vnext
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok())
                .filter(|p| *p != 0)
                .ok_or_else(|| err("invalid vnext port"))?;
            (addr.to_owned(), p)
        } else if let Some(server) = settings
            .get("servers")
            .and_then(Value::as_array)
            .and_then(|s| s.first())
        {
            let addr = server
                .get("address")
                .and_then(Value::as_str)
                .ok_or_else(|| err("missing servers address"))?;
            let p = server
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok())
                .filter(|p| *p != 0)
                .ok_or_else(|| err("invalid servers port"))?;
            (addr.to_owned(), p)
        } else if let Some(addr) = settings.get("address").and_then(Value::as_str) {
            let p = settings
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok())
                .filter(|p| *p != 0)
                .ok_or_else(|| err("invalid port"))?;
            (addr.to_owned(), p)
        } else {
            return Err(err("missing server address and port in settings"));
        };

        let host = match address
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
        {
            Ok(ip) => Host::Ip(ip),
            Err(_) => Host::Domain(address),
        };

        let stream = outbound.get("streamSettings").unwrap_or(&Value::Null);
        let network = stream
            .get("method")
            .or_else(|| stream.get("network"))
            .or_else(|| stream.get("transport"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        let security = stream
            .get("security")
            .and_then(Value::as_str)
            .unwrap_or_default();

        let connector = match security {
            "" | "none" => ConnectorConfig::Tcp,
            "tls" => parse_tls(stream.get("tlsSettings").unwrap_or(&Value::Null), &host)?,
            "reality" => {
                parse_reality(stream.get("realitySettings").unwrap_or(&Value::Null), &host)?
            }
            other => {
                return Err(err(&format!(
                    "unsupported streamSettings.security {other:?}"
                )))
            }
        };

        if matches!(connector, ConnectorConfig::Reality(_)) && matches!(network, "kcp" | "mkcp") {
            return Err(err("REALITY only supports RAW, XHTTP and gRPC for now."));
        }

        let host_fallback = match &connector {
            ConnectorConfig::Tls(tls) if !tls.server_name.is_empty() => tls.server_name.clone(),
            ConnectorConfig::Reality(reality) if !reality.server_name.is_empty() => {
                reality.server_name.clone()
            }
            _ => match &host {
                Host::Domain(domain) => domain.clone(),
                Host::Ip(ip) => ip.to_string(),
            },
        };

        let mut download = None;
        let kcp = if matches!(network, "kcp" | "mkcp") {
            Some(Arc::new(crate::config::parse_kcp(stream)?))
        } else {
            None
        };
        let transport = match network {
            "" | "tcp" | "raw" | "kcp" | "mkcp" => TransportLayer::Raw,
            "ws" | "websocket" => {
                let ws = stream.get("wsSettings").unwrap_or(&Value::Null);
                let path = ws
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or("/")
                    .to_owned();
                let ws_host = ws
                    .get("headers")
                    .and_then(|h| h.get("Host").or_else(|| h.get("host")))
                    .and_then(Value::as_str)
                    .or_else(|| ws.get("host").and_then(Value::as_str))
                    .map(str::to_owned)
                    .unwrap_or_else(|| host_fallback.clone());
                let mut headers = Vec::new();
                if let Some(obj) = ws.get("headers").and_then(Value::as_object) {
                    for (k, v) in obj {
                        if let Some(v_str) = v.as_str() {
                            headers.push((k.clone(), v_str.to_owned()));
                        }
                    }
                }
                TransportLayer::WebSocket(WebSocketConfig {
                    path,
                    host: ws_host,
                    headers,
                    early_data_bytes: 0,
                    heartbeat_period_secs: 0,
                })
            }
            "httpupgrade" => {
                let hu = stream.get("httpupgradeSettings").unwrap_or(&Value::Null);
                let path = hu
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or("/")
                    .to_owned();
                let hu_host = hu
                    .get("host")
                    .and_then(Value::as_str)
                    .or_else(|| {
                        hu.get("headers")
                            .and_then(|h| h.get("Host").or_else(|| h.get("host")))
                            .and_then(Value::as_str)
                    })
                    .map(str::to_owned)
                    .unwrap_or_else(|| host_fallback.clone());
                let mut headers = Vec::new();
                if let Some(obj) = hu.get("headers").and_then(Value::as_object) {
                    for (k, v) in obj {
                        if let Some(v_str) = v.as_str() {
                            headers.push((k.clone(), v_str.to_owned()));
                        }
                    }
                }
                TransportLayer::HttpUpgrade(HttpUpgradeConfig {
                    path,
                    host: hu_host,
                    headers,
                })
            }
            "grpc" | "gun" => {
                let grpc = stream.get("grpcSettings").unwrap_or(&Value::Null);
                let service_name = grpc
                    .get("serviceName")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let multi_mode = grpc
                    .get("multiMode")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let authority_str = grpc
                    .get("authority")
                    .and_then(Value::as_str)
                    .filter(|a| !a.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| host_fallback.clone());
                let authority = authority_str
                    .parse::<Authority>()
                    .map_err(|e| err(&format!("invalid grpc authority {authority_str:?}: {e}")))?;
                let user_agent = resolve_user_agent(grpc.get("user_agent").and_then(Value::as_str))
                    .map_err(|e| err(&format!("invalid grpc user_agent: {e}")))?;
                let idle_timeout_secs = grpc
                    .get("idle_timeout")
                    .and_then(Value::as_u64)
                    .map_or(Ok(0), u32::try_from)
                    .map_err(|_| err("grpcSettings.idle_timeout is out of range"))?;
                let health_check_timeout_secs = grpc
                    .get("health_check_timeout")
                    .and_then(Value::as_u64)
                    .map_or(Ok(20), u32::try_from)
                    .map_err(|_| err("grpcSettings.health_check_timeout is out of range"))?;
                let permit_without_stream = grpc
                    .get("permit_without_stream")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let initial_windows_size = grpc
                    .get("initial_windows_size")
                    .and_then(Value::as_u64)
                    .map_or(Ok(0), u32::try_from)
                    .map_err(|_| err("grpcSettings.initial_windows_size is out of range"))?;
                TransportLayer::Grpc(GrpcTransport::new(GrpcConfig {
                    service_name,
                    multi_mode,
                    authority,
                    user_agent,
                    idle_timeout_secs,
                    health_check_timeout_secs,
                    permit_without_stream,
                    initial_windows_size,
                }))
            }
            "xhttp" | "splithttp" => {
                let (tl, dl) = crate::xhttp_outbound::transport(stream, &host_fallback)
                    .map_err(|e| err(&e))?;
                download = dl;
                tl
            }
            other => {
                return Err(err(&format!(
                    "unsupported streamSettings.network {other:?}"
                )))
            }
        };

        let send_through = crate::routing::parse_send_through(outbound.get("sendThrough"))?;
        let _dialer_proxy = crate::routing::parse_dialer_proxy(outbound, tag)?;
        let sockopt = crate::config::parse_sockopt(
            stream.get("sockopt").unwrap_or(&Value::Null),
            &format!("outbound {tag:?}"),
        )?
        .map(Arc::new);

        let mut dialer =
            TransportDialer::system().map_err(|e| err(&format!("dialer error: {e}")))?;
        if sockopt.is_some() || send_through.is_some() {
            let inner = dialer.socket_protector_arc();
            dialer = dialer.with_socket_protector(Arc::new(OutboundProtector::new(
                sockopt.clone(),
                send_through.clone(),
                inner,
            )));
        }

        if let Some(tcp_fragment) = crate::finalmask::parse_finalmask_tcp_fragment(stream)? {
            dialer = dialer.with_tcp_fragment(tcp_fragment);
        }
        dialer = crate::tcp_mask::apply_outbound(dialer, stream).map_err(|e| err(&e))?;

        Ok(Self {
            tag: tag.to_owned(),
            protocol: protocol.to_owned(),
            server: (host, port),
            dialer: std::sync::RwLock::new(dialer),
            connector,
            transport,
            download,
            sockopt,
            send_through,
            kcp,
        })
    }

    pub fn set_chained_connector(&self, connector: Arc<dyn ResolvedTcpConnector>) {
        let dialer = self
            .dialer
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .with_resolved_tcp_connector(connector);
        *self
            .dialer
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = dialer;
    }

    pub async fn connect(&self) -> io::Result<BoxedTransportStream> {
        let candidates = resolve_all(&self.server.0, self.server.1).await?;
        if candidates.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("failed to resolve server address {:?}", self.server.0),
            ));
        }

        let target = Target::new(
            match &self.server.0 {
                Host::Ip(ip) => TargetAddr::Ip(*ip),
                Host::Domain(d) => TargetAddr::Domain(d.clone()),
            },
            self.server.1,
            xray_routing::Network::Tcp,
        );

        let dialer = self
            .dialer
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        timeout(CONNECT_TIMEOUT, async {
            if let Some(kcp_settings) = &self.kcp {
                let candidate = candidates[0];
                let protector = OutboundProtector::new(None, None, dialer.socket_protector_arc());
                let duplex = crate::kcp::dial(candidate, kcp_settings, Some(&protector)).await?;
                let base: BoxedTransportStream = Box::new(TransportStreamWrapper(duplex));
                return match &self.connector {
                    ConnectorConfig::Tls(tls_cfg) => dialer
                        .tls_connector()
                        .connect_stream(base, tls_cfg)
                        .await
                        .map_err(|e| {
                            io::Error::new(io::ErrorKind::ConnectionRefused, e.to_string())
                        }),
                    _ => Ok(base),
                };
            }
            if let (Some(down), TransportLayer::Xhttp(up)) = (&self.download, &self.transport) {
                let down_candidates = resolve_all(&down.server.0, down.server.1).await?;
                if down_candidates.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!(
                            "failed to resolve download server address {:?}",
                            down.server.0
                        ),
                    ));
                }
                let down_target = Target::new(
                    match &down.server.0 {
                        Host::Ip(ip) => TargetAddr::Ip(*ip),
                        Host::Domain(d) => TargetAddr::Domain(d.clone()),
                    },
                    down.server.1,
                    xray_routing::Network::Tcp,
                );
                up.open_split_stream(
                    &dialer,
                    XhttpConnectTarget {
                        connector: &self.connector,
                        target: &target,
                        candidates: &candidates,
                        happy_eyeballs: None,
                    },
                    &down.transport,
                    &dialer,
                    XhttpConnectTarget {
                        connector: &down.connector,
                        target: &down_target,
                        candidates: &down_candidates,
                        happy_eyeballs: None,
                    },
                )
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::ConnectionRefused, e.to_string()))
            } else {
                dialer
                    .connect_stream(&self.connector, &self.transport, &target, &candidates, None)
                    .await
                    .map_err(|e| io::Error::new(io::ErrorKind::ConnectionRefused, e.to_string()))
            }
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "connect to {} outbound {:?} timed out",
                    self.protocol, self.tag
                ),
            )
        })?
    }
}

pub struct PrefixedStream<S> {
    prefix: io::Cursor<Vec<u8>>,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            prefix: io::Cursor::new(prefix),
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if (this.prefix.position() as usize) < this.prefix.get_ref().len() {
            let available = &this.prefix.get_ref()[this.prefix.position() as usize..];
            let to_read = available.len().min(buf.remaining());
            buf.put_slice(&available[..to_read]);
            this.prefix
                .set_position(this.prefix.position() + to_read as u64);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub(crate) fn parse_tls(tls: &Value, host: &Host) -> Result<ConnectorConfig, String> {
    let server_name = tls
        .get("serverName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| match host {
            Host::Domain(d) => d.clone(),
            Host::Ip(ip) => ip.to_string(),
        });
    if tls
        .get("allowInsecure")
        .is_some_and(|value| !value.is_null())
        && tls.get("allowInsecure").and_then(Value::as_bool).is_none()
    {
        return Err("tlsSettings.allowInsecure must be a boolean".into());
    }
    if tls
        .get("allowInsecure")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Err("The feature \"allowInsecure\" has been removed and migrated to \"pinnedPeerCertSha256\"(pcs) and \"verifyPeerCertByName\"(vcn). Please update your config(s) according to release note and documentation.".into());
    }
    let mut pinned_peer_cert_sha256 = Vec::new();
    let pin_list: Vec<&str> = match tls.get("pinnedPeerCertSha256") {
        Some(Value::String(s)) => s.split(',').collect(),
        Some(Value::Array(pins)) => pins.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    for pin in pin_list {
        let pin = pin.trim();
        if pin.is_empty() {
            continue;
        }
        let bytes = decode_hex(&pin.replace(':', ""))?;
        let arr = <[u8; 32]>::try_from(bytes.as_slice())
            .map_err(|_| format!("incorrect pinnedPeerCertSha256 length: {pin}"))?;
        pinned_peer_cert_sha256.push(arr);
    }
    let custom_roots = tls_custom_roots(tls)?;

    let allow_insecure = false;

    let fingerprint = tls
        .get("fingerprint")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let alpn = tls
        .get("alpn")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let verify_peer_cert_by_name = match tls.get("verifyPeerCertByName") {
        Some(Value::String(s)) => s
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    };

    Ok(ConnectorConfig::Tls(TlsClientConfig {
        server_name,
        allow_insecure,
        pinned_peer_cert_sha256,
        verify_peer_cert_by_name,
        custom_roots,
        alpn,
        fingerprint,
    }))
}

pub(crate) fn parse_reality(reality: &Value, host: &Host) -> Result<ConnectorConfig, String> {
    let server_name = reality
        .get("serverName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| match host {
            Host::Domain(d) => d.clone(),
            Host::Ip(ip) => ip.to_string(),
        });
    let fingerprint = reality
        .get("fingerprint")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("chrome")
        .to_owned();
    let public_key_str = reality
        .get("password")
        .filter(|v| v.as_str().is_some_and(|s| !s.is_empty()))
        .or_else(|| reality.get("publicKey"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing reality publicKey".to_string())?;
    let public_key = decode_base64_32(public_key_str)?;
    let short_id_str = reality
        .get("shortId")
        .and_then(Value::as_str)
        .or_else(|| {
            reality
                .get("shortIds")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
        })
        .unwrap_or_default();
    let short_id = decode_hex(short_id_str)?;
    let spider_x = reality
        .get("spiderX")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();

    Ok(ConnectorConfig::Reality(RealityClientConfig {
        server_name,
        fingerprint,
        public_key,
        short_id,
        spider_x,
        mldsa65_verify: None,
    }))
}

fn decode_base64_32(s: &str) -> Result<[u8; 32], String> {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
    use base64::Engine;
    let bytes = URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| URL_SAFE.decode(s))
        .or_else(|_| STANDARD.decode(s))
        .map_err(|e| format!("invalid base64: {e}"))?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| "publicKey must be 32 bytes".to_string())
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    let hex = hex.trim();
    if hex.is_empty() {
        return Ok(Vec::new());
    }
    if !hex.len().is_multiple_of(2) {
        return Err("odd hex string length".into());
    }
    if !hex.is_ascii() {
        return Err("invalid hex character".into());
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&hex[i..i + 2], 16)
                .map_err(|e| format!("invalid hex character: {e}"))
        })
        .collect()
}

/// `tlsSettings.certificates` as Xray's client `getCertPool` reads them: every
/// certificate joins the system roots.
pub(crate) fn tls_custom_roots(tls: &Value) -> Result<Vec<CertificateDer<'static>>, String> {
    let mut roots = Vec::new();
    for cert in tls
        .get("certificates")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let content = if let Some(file) = cert.get("certificateFile").and_then(Value::as_str) {
            std::fs::read(file)
                .map_err(|e| format!("failed to read certificate file {file}: {e}"))?
        } else if let Some(lines) = cert.get("certificate").and_then(Value::as_array) {
            lines
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("\n")
                .into_bytes()
        } else {
            continue;
        };
        let mut added = false;
        for der in CertificateDer::pem_slice_iter(&content) {
            roots.push(
                der.map_err(|e| format!("invalid certificate PEM: {e}"))?
                    .into_owned(),
            );
            added = true;
        }
        if !added {
            return Err("append cert to root".into());
        }
    }
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host() -> Host {
        Host::Domain("example.com".into())
    }

    #[test]
    fn tls_rejects_allow_insecure() {
        let tls = serde_json::json!({"allowInsecure": true});
        assert!(parse_tls(&tls, &host())
            .unwrap_err()
            .contains("allowInsecure"));
    }

    #[test]
    fn tls_pins_accept_xray_string_form() {
        let pin = "ab".repeat(32);
        let colons = pin
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(":");
        let tls = serde_json::json!({"pinnedPeerCertSha256": format!("{colons}, {pin}")});
        let Ok(ConnectorConfig::Tls(cfg)) = parse_tls(&tls, &host()) else {
            panic!("expected tls");
        };
        assert_eq!(cfg.pinned_peer_cert_sha256, vec![[0xab; 32], [0xab; 32]]);
        let bad = serde_json::json!({"pinnedPeerCertSha256": "abcd"});
        assert!(parse_tls(&bad, &host()).is_err());
    }

    #[test]
    fn decode_hex_rejects_non_ascii() {
        assert!(decode_hex("a\u{20ac}").is_err());
        assert_eq!(decode_hex("0aFf").unwrap(), vec![0x0a, 0xff]);
    }
}
