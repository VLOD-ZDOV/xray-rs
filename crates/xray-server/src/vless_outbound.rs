//! VLESS outbound supporting TCP, UDP, and common transports (RAW, WebSocket, HTTPUpgrade, gRPC).

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use uuid::Uuid;
use xray_proxy::vless::{
    encode_request_header, encode_udp_packet, UdpResponseReader, VisionStream, VisionStreamIo,
    VlessCommand, VlessRequest, VlessResponseStream, DEFAULT_VISION_SEED,
};
use xray_routing::{Target, TargetAddr};
use xray_transport::stream::{
    resolve_user_agent, Authority, GrpcConfig, GrpcTransport, HttpUpgradeConfig, TransportLayer,
    WebSocketConfig, XhttpConnectTarget,
};
use xray_transport::{
    BoxedTransportStream, ConnectorConfig, RealityClientConfig, TlsClientConfig, TransportDialer,
};

use crate::vless::{resolve, resolve_all, Host, CONNECT_TIMEOUT};

pub struct VisionTransportStream {
    inner: BoxedTransportStream,
    pending_header: Option<Vec<u8>>,
    header_written: usize,
}

impl VisionTransportStream {
    pub fn new(inner: BoxedTransportStream) -> Self {
        Self {
            inner,
            pending_header: None,
            header_written: 0,
        }
    }

    pub fn new_with_header(inner: BoxedTransportStream, header: Vec<u8>) -> Self {
        Self {
            inner,
            pending_header: Some(header),
            header_written: 0,
        }
    }

    fn flush_pending_header(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(ref hdr) = self.pending_header {
            if self.header_written < hdr.len() {
                match Pin::new(&mut *self.inner).poll_write(cx, &hdr[self.header_written..]) {
                    Poll::Ready(Ok(0)) => {
                        crate::log::warn!(
                            "vless outbound transport made no progress on header: {}/{} bytes written",
                            self.header_written,
                            hdr.len()
                        );
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "failed to write header",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.header_written += n;
                        if self.header_written >= hdr.len() {
                            self.pending_header = None;
                            self.header_written = 0;
                            break;
                        }
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            } else {
                self.pending_header = None;
                self.header_written = 0;
                break;
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for VisionTransportStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.flush_pending_header(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut *this.inner).poll_read(cx, output),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for VisionTransportStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(ref hdr) = this.pending_header {
            if this.header_written < hdr.len() {
                let remaining_hdr = &hdr[this.header_written..];
                let mut combined = Vec::with_capacity(remaining_hdr.len() + input.len());
                combined.extend_from_slice(remaining_hdr);
                combined.extend_from_slice(input);
                return match Pin::new(&mut *this.inner).poll_write(cx, &combined) {
                    Poll::Ready(Ok(0)) => {
                        crate::log::warn!(
                            "vless outbound header write: inner made no progress, header {}/{}, input {}",
                            this.header_written,
                            hdr.len(),
                            input.len()
                        );
                        Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "failed to write header",
                        )))
                    }
                    Poll::Ready(Ok(n)) if n < remaining_hdr.len() => {
                        // Only part of the request header was accepted. No
                        // caller byte has been written yet, so `Ok(0)` would
                        // be mistaken for a closed writer by `write_all`;
                        // retry the same input after the progress is kept.
                        this.header_written += n;
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                    Poll::Ready(Ok(n)) => {
                        let written_input = n - remaining_hdr.len();
                        this.pending_header = None;
                        this.header_written = 0;
                        if written_input == 0 && !input.is_empty() {
                            // The transport took the whole header and none of
                            // the caller's bytes. `Ok(0)` would look like a
                            // closed writer, so retry the payload.
                            cx.waker().wake_by_ref();
                            Poll::Pending
                        } else {
                            Poll::Ready(Ok(written_input))
                        }
                    }
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    Poll::Pending => Poll::Pending,
                };
            }
        }
        let poll = Pin::new(&mut *this.inner).poll_write(cx, input);
        if let Poll::Ready(Ok(0)) = poll {
            crate::log::warn!(
                "vless outbound payload write: inner made no progress, input {}",
                input.len()
            );
        }
        poll
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.flush_pending_header(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut *this.inner).poll_flush(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.flush_pending_header(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut *this.inner).poll_shutdown(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl VisionStreamIo for VisionTransportStream {
    fn release_record_alignment(&mut self) {
        self.inner.release_record_alignment();
    }

    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.flush_pending_header(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut *this.inner).poll_read_direct(cx, output),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    #[cfg(target_os = "linux")]
    fn raw_read_direct(&mut self) -> xray_proxy::vless::RawRead<'_> {
        if self.pending_header.is_some() {
            return xray_proxy::vless::RawRead::NotYet;
        }
        self.inner.raw_read_direct()
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.get_mut().inner).poll_write_direct(cx, input)
    }

    fn poll_flush_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_flush_direct(cx)
    }

    fn poll_shutdown_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_shutdown_direct(cx)
    }
}

pub struct VlessOutbound {
    pub tag: String,
    pub server: (Host, u16),
    pub user_id: Uuid,
    pub flow: Option<String>,
    pub packet_encoding: Option<String>,
    pub dialer: std::sync::RwLock<TransportDialer>,
    pub connector: ConnectorConfig,
    pub transport: TransportLayer,
    pub mux_settings: Option<crate::mux::MuxSettings>,
    pub mux_pool: Option<Arc<crate::mux::MuxClientPool>>,
    pub download: Option<Arc<crate::xhttp_outbound::XhttpDownloadTarget>>,
    pub sockopt: Option<Arc<crate::config::SockoptSettings>>,
    pub send_through: Option<crate::routing::SendThrough>,
    pub reverse: Option<String>,
    pub testseed: [u32; 4],
    pub kcp: Option<Arc<crate::kcp::KcpSettings>>,
    pub xdrive: Option<Arc<crate::xdrive::XdriveConfig>>,
    pub encryption: Option<xray_vless_encryption::Client>,
}

impl fmt::Debug for VlessOutbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VlessOutbound")
            .field("tag", &self.tag)
            .field("server", &self.server)
            .field("user_id", &"<redacted>")
            .field("flow", &self.flow)
            .field("packet_encoding", &self.packet_encoding)
            .field("connector", &self.connector)
            .field("transport", &self.transport)
            .field("sockopt", &self.sockopt)
            .field("send_through", &self.send_through)
            .finish()
    }
}

impl VlessOutbound {
    pub fn parse(tag: &str, outbound: &Value) -> Result<Self, String> {
        let err = |m: &str| format!("outbound {tag:?} (vless): {m}");
        let settings = outbound.get("settings").unwrap_or(&Value::Null);

        if let Some(vnext_arr) = settings.get("vnext").and_then(Value::as_array) {
            for vn in vnext_arr {
                if let Some(users) = vn.get("users").and_then(Value::as_array) {
                    for u in users {
                        if u.get("reverse").is_some_and(|r| !r.is_null()) {
                            return Err(r#"VLESS users: please use simplified outbound's config style to use "reverse""#.into());
                        }
                    }
                }
            }
        }

        let reverse = if let Some(rev) = settings.get("reverse") {
            if !rev.is_null() {
                let rtag = rev.get("tag").and_then(Value::as_str).unwrap_or("");
                if rtag.is_empty() {
                    return Err(r#"VLESS reverse: "tag" can't be empty"#.into());
                }
                Some(rtag.to_string())
            } else {
                None
            }
        } else {
            None
        };

        let vnext = settings
            .get("vnext")
            .and_then(Value::as_array)
            .and_then(|v| v.first())
            .unwrap_or(settings);
        let address = vnext
            .get("address")
            .or_else(|| settings.get("address"))
            .and_then(Value::as_str)
            .filter(|a| !a.is_empty())
            .ok_or_else(|| err("missing server address"))?;
        let port = vnext
            .get("port")
            .or_else(|| settings.get("port"))
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p != 0)
            .ok_or_else(|| err("invalid server port"))?;

        let host = match address
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
        {
            Ok(ip) => Host::Ip(ip),
            Err(_) => Host::Domain(address.to_owned()),
        };

        let user = vnext
            .get("users")
            .and_then(Value::as_array)
            .and_then(|u| u.first())
            .unwrap_or(vnext);
        let id_str = user
            .get("id")
            .or_else(|| settings.get("id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| err("missing user id"))?;
        let user_id = Uuid::parse_str(id_str)
            .unwrap_or_else(|_| Uuid::new_v5(&Uuid::nil(), id_str.as_bytes()));
        let flow = user
            .get("flow")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|f| !f.is_empty())
            .map(str::to_owned);
        let testseed = crate::config::parse_testseed(
            user.get("testseed").or_else(|| settings.get("testseed")),
            DEFAULT_VISION_SEED,
        );

        let enc_value = user
            .get("encryption")
            .or_else(|| settings.get("encryption"));
        let enc_str = match enc_value {
            Some(Value::String(value)) => value.as_str(),
            Some(Value::Null) | None => {
                return Err(
                    r#"VLESS users: please add/set "encryption":"none" for every user"#.into(),
                )
            }
            Some(_) => return Err("VLESS users: invalid user".into()),
        };
        if enc_str.is_empty() {
            return Err(r#"VLESS users: please add/set "encryption":"none" for every user"#.into());
        }
        let encryption = if enc_str != "none" {
            let enc: xray_vless_encryption::Encryption = enc_str
                .parse()
                .map_err(|e| err(&format!("invalid vless encryption {enc_str:?}: {e:?}")))?;
            enc.client()
                .cloned()
                .map(xray_vless_encryption::Client::new)
        } else {
            None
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
        let is_xdrive = network == "xdrive";
        let xdrive = if is_xdrive {
            let xs = stream.get("xdriveSettings").unwrap_or(&Value::Null);
            Some(Arc::new(
                crate::xdrive::parse_xdrive_settings(xs).map_err(|e| err(&e))?,
            ))
        } else {
            None
        };
        let transport = match network {
            "" | "tcp" | "raw" | "kcp" | "mkcp" | "xdrive" => TransportLayer::Raw,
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
                    .map_or(Ok(0), |v| i32::try_from(v).map(|v| v as u32))
                    .map_err(|_| err("grpc idle_timeout is out of range"))?;
                let health_check_timeout_secs = grpc
                    .get("health_check_timeout")
                    .and_then(Value::as_u64)
                    .map_or(Ok(20), |v| i32::try_from(v).map(|v| v as u32))
                    .map_err(|_| err("grpc health_check_timeout is out of range"))?;
                let permit_without_stream = grpc
                    .get("permit_without_stream")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let initial_windows_size = grpc
                    .get("initial_windows_size")
                    .and_then(Value::as_u64)
                    .map_or(Ok(0), |v| i32::try_from(v).map(|v| v as u32))
                    .map_err(|_| err("grpc initial_windows_size is out of range"))?;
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

        let mut dialer =
            TransportDialer::system().map_err(|e| err(&format!("dialer error: {e}")))?;
        let send_through = crate::routing::parse_send_through(outbound.get("sendThrough"))?;
        let _dialer_proxy = crate::routing::parse_dialer_proxy(outbound, tag)?;
        let sockopt = crate::config::parse_sockopt(
            stream.get("sockopt").unwrap_or(&Value::Null),
            &format!("outbound {tag:?}"),
        )?
        .map(Arc::new);
        let mux_settings = crate::mux::MuxSettings::parse(outbound.get("mux"))
            .map_err(|e| err(&format!("mux: {e}")))?;
        let mux_pool = mux_settings.as_ref().map(|m| {
            Arc::new(crate::mux::MuxClientPool::new(if m.concurrency <= 0 {
                8
            } else {
                m.concurrency as u16
            }))
        });

        if sockopt.is_some() || send_through.is_some() {
            let inner = dialer.socket_protector_arc();
            dialer = dialer.with_socket_protector(Arc::new(
                crate::outbound_transport::OutboundProtector::new(
                    sockopt.clone(),
                    send_through.clone(),
                    inner,
                ),
            ));
        }

        if let Some(tcp_fragment) = crate::finalmask::parse_finalmask_tcp_fragment(stream)? {
            dialer = dialer.with_tcp_fragment(tcp_fragment);
        }
        dialer = crate::tcp_mask::apply_outbound(dialer, stream).map_err(|e| err(&e))?;

        let packet_encoding = settings
            .get("packetEncoding")
            .or_else(|| outbound.get("packetEncoding"))
            .and_then(Value::as_str)
            .map(str::to_owned);

        Ok(Self {
            tag: tag.to_owned(),
            server: (host, port),
            user_id,
            flow,
            packet_encoding,
            dialer: std::sync::RwLock::new(dialer),
            connector,
            transport,
            mux_settings,
            mux_pool,
            download,
            sockopt,
            send_through,
            reverse,
            testseed,
            kcp,
            xdrive,
            encryption,
        })
    }

    pub fn start_reverse_bridge(self: Arc<Self>, router: Arc<crate::routing::Router>) {
        let Some(ref reverse_tag) = self.reverse else {
            return;
        };
        let tag = reverse_tag.clone();
        let outbound = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            loop {
                let connect_res = outbound
                    .open_raw_stream(
                        &Host::Domain("v1.rvs.cool".into()),
                        0,
                        VlessCommand::Reverse,
                        false,
                    )
                    .await;
                match connect_res {
                    Ok(stream) => {
                        let (mut r, mut w) = tokio::io::split(stream);
                        let info = crate::mux::Info {
                            peer: "127.0.0.1:0".parse().unwrap(),
                            tag: tag.clone(),
                            port: 0,
                            email: String::new(),
                            level: 0,
                            router: router.clone(),
                            sniffing: crate::vless::Sniffing::default(),
                            vless_route: None,
                        };
                        let _ = crate::mux::serve(&mut r, &mut w, &info).await;
                    }
                    Err(e) => {
                        crate::log::warn!("reverse bridge {tag} connect error: {e}");
                    }
                }
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
        });
    }

    pub fn set_chained_connector(&self, connector: Arc<dyn xray_transport::ResolvedTcpConnector>) {
        let new_dialer = self
            .dialer
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .with_resolved_tcp_connector(connector);
        *self
            .dialer
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = new_dialer;
    }

    pub fn is_xudp(&self) -> bool {
        self.packet_encoding
            .as_deref()
            .map(|s| s.eq_ignore_ascii_case("xudp"))
            .unwrap_or(true)
    }

    async fn open_raw_stream(
        &self,
        host: &Host,
        port: u16,
        command: VlessCommand,
        vision: bool,
    ) -> io::Result<VlessResponseStream<VisionTransportStream>> {
        if let Some(ref xdrive_cfg) = self.xdrive {
            let carrier = timeout(CONNECT_TIMEOUT, async {
                let stream = crate::xdrive::dial(xdrive_cfg).await?;
                let base: BoxedTransportStream =
                    Box::new(crate::outbound_transport::TransportStreamWrapper(stream));
                Ok::<BoxedTransportStream, io::Error>(base)
            })
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("connect to vless outbound {:?} timed out", self.tag),
                )
            })??;

            let carrier = if let Some(ref enc) = self.encryption {
                let enc_stream = enc
                    .connect(carrier)
                    .await
                    .map_err(|e| io::Error::other(e.to_string()))?;
                Box::new(crate::outbound_transport::TransportStreamWrapper(
                    enc_stream,
                )) as BoxedTransportStream
            } else {
                carrier
            };

            let req_target = Target::new(
                match host {
                    Host::Ip(ip) => TargetAddr::Ip(*ip),
                    Host::Domain(d) => TargetAddr::Domain(d.clone()),
                },
                port,
                match command {
                    VlessCommand::Tcp => xray_routing::Network::Tcp,
                    VlessCommand::Udp => xray_routing::Network::Udp,
                    _ => xray_routing::Network::Tcp,
                },
            );

            let flow = if command == VlessCommand::Tcp || vision {
                self.flow.clone()
            } else {
                None
            };

            let request = VlessRequest {
                user_id: self.user_id,
                command,
                target: req_target,
                flow,
            };

            let header = encode_request_header(&request)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

            return Ok(VlessResponseStream::new(
                VisionTransportStream::new_with_header(carrier, header),
            ));
        }

        let (server_host, server_port) = match &self.server.0 {
            Host::Domain(d) => {
                if let Some(strategy) = self.sockopt.as_ref().map(|s| s.address_port_strategy) {
                    let (h, p) =
                        crate::sockopt::resolve_address_port_strategy(d, self.server.1, strategy)
                            .await
                            .unwrap_or_else(|_| (d.clone(), self.server.1));
                    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
                        (Host::Ip(ip), p)
                    } else {
                        (Host::Domain(h), p)
                    }
                } else {
                    (self.server.0.clone(), self.server.1)
                }
            }
            Host::Ip(_) => (self.server.0.clone(), self.server.1),
        };
        let candidates = resolve_all(&server_host, server_port).await?;
        if candidates.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("failed to resolve server address {:?}", server_host),
            ));
        }

        let target = Target::new(
            match &server_host {
                Host::Ip(ip) => TargetAddr::Ip(*ip),
                Host::Domain(d) => TargetAddr::Domain(d.clone()),
            },
            server_port,
            xray_routing::Network::Tcp,
        );

        let happy_eyeballs = self
            .sockopt
            .as_ref()
            .and_then(|s| s.happy_eyeballs.as_ref())
            .and_then(|he| {
                if he.try_delay_ms == 0 {
                    return None;
                }
                let max_concurrent = std::num::NonZeroUsize::new(he.max_concurrent_try as usize)
                    .unwrap_or(std::num::NonZeroUsize::MIN);
                Some(xray_transport::HappyEyeballsConfig {
                    prioritize_ipv6: he.prioritize_ipv6,
                    interleave: he.interleave as usize,
                    try_delay: Duration::from_millis(he.try_delay_ms as u64),
                    max_concurrent,
                })
            });

        let dialer = self
            .dialer
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let carrier = timeout(CONNECT_TIMEOUT, async {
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
                        happy_eyeballs: happy_eyeballs.as_ref(),
                    },
                    &down.transport,
                    &dialer,
                    XhttpConnectTarget {
                        connector: &down.connector,
                        target: &down_target,
                        candidates: &down_candidates,
                        happy_eyeballs: happy_eyeballs.as_ref(),
                    },
                )
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::ConnectionRefused, e.to_string()))
            } else if let Some(kcp_settings) = &self.kcp {
                let candidate = candidates[0];
                let protector = crate::outbound_transport::OutboundProtector::new(
                    self.sockopt.clone(),
                    self.send_through.clone(),
                    None,
                );
                let duplex = crate::kcp::dial(candidate, kcp_settings, Some(&protector)).await?;
                let base: BoxedTransportStream =
                    Box::new(crate::outbound_transport::TransportStreamWrapper(duplex));
                match &self.connector {
                    ConnectorConfig::Tls(tls_cfg) => dialer
                        .tls_connector()
                        .connect_stream(base, tls_cfg)
                        .await
                        .map_err(|e| {
                            io::Error::new(io::ErrorKind::ConnectionRefused, e.to_string())
                        }),
                    _ => Ok(base),
                }
            } else {
                dialer
                    .connect_stream(
                        &self.connector,
                        &self.transport,
                        &target,
                        &candidates,
                        happy_eyeballs.as_ref(),
                    )
                    .await
                    .map_err(|e| io::Error::new(io::ErrorKind::ConnectionRefused, e.to_string()))
            }
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("connect to vless outbound {:?} timed out", self.tag),
            )
        })??;

        let carrier = if let Some(ref enc) = self.encryption {
            let enc_stream = enc
                .connect(carrier)
                .await
                .map_err(|e| io::Error::other(e.to_string()))?;
            Box::new(crate::outbound_transport::TransportStreamWrapper(
                enc_stream,
            )) as BoxedTransportStream
        } else {
            carrier
        };

        let req_target = Target::new(
            match host {
                Host::Ip(ip) => TargetAddr::Ip(*ip),
                Host::Domain(d) => TargetAddr::Domain(d.clone()),
            },
            port,
            match command {
                VlessCommand::Tcp => xray_routing::Network::Tcp,
                VlessCommand::Udp => xray_routing::Network::Udp,
                _ => xray_routing::Network::Tcp,
            },
        );

        let flow = if command == VlessCommand::Tcp || vision {
            self.flow.clone()
        } else {
            None
        };

        let request = VlessRequest {
            user_id: self.user_id,
            command,
            target: req_target,
            flow,
        };

        let header = encode_request_header(&request)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

        Ok(VlessResponseStream::new(
            VisionTransportStream::new_with_header(carrier, header),
        ))
    }

    pub async fn connect(
        self: &Arc<Self>,
        host: &Host,
        port: u16,
    ) -> io::Result<Box<dyn crate::outbound::Stream>> {
        if let Some(ref pool) = self.mux_pool {
            let this = Arc::clone(self);
            let h = host.clone();
            return pool
                .open_sub_session(
                    move || async move {
                        this.connect_unmultiplexed(&Host::Domain("v1.mux.cool".to_string()), 666)
                            .await
                    },
                    &h,
                    port,
                )
                .await;
        }
        self.connect_unmultiplexed(host, port).await
    }

    async fn connect_unmultiplexed(
        &self,
        host: &Host,
        port: u16,
    ) -> io::Result<Box<dyn crate::outbound::Stream>> {
        let command = match host {
            Host::Domain(d) if d == "v1.mux.cool" => VlessCommand::Mux,
            _ => VlessCommand::Tcp,
        };
        let is_vision = matches!(
            self.flow.as_deref(),
            Some("xtls-rprx-vision" | "xtls-rprx-vision-udp443")
        );
        let response_stream = self.open_raw_stream(host, port, command, is_vision).await?;
        if is_vision {
            let vision_stream =
                VisionStream::new(response_stream, *self.user_id.as_bytes(), self.testseed);
            Ok(Box::new(vision_stream))
        } else {
            Ok(Box::new(response_stream))
        }
    }

    pub async fn open_udp(&self, host: &Host, port: u16) -> io::Result<VlessUdpLink> {
        let stream = self
            .open_raw_stream(host, port, VlessCommand::Udp, false)
            .await?;
        Ok(VlessUdpLink::new(stream))
    }

    pub fn open_cone_udp(self: &Arc<Self>) -> VlessConeUdp {
        VlessConeUdp::new(Arc::clone(self))
    }

    pub async fn udp_target(&self, host: &Host, port: u16) -> io::Result<SocketAddr> {
        resolve(host, port).await
    }
}

pub struct VlessUdpLink {
    writer: Mutex<tokio::io::WriteHalf<VlessResponseStream<VisionTransportStream>>>,
    reader: Mutex<(
        tokio::io::ReadHalf<VlessResponseStream<VisionTransportStream>>,
        UdpResponseReader,
    )>,
}

impl VlessUdpLink {
    pub fn new(stream: VlessResponseStream<VisionTransportStream>) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            writer: Mutex::new(writer),
            reader: Mutex::new((reader, UdpResponseReader::default())),
        }
    }

    pub async fn send(&self, data: &[u8]) -> io::Result<()> {
        let packet = encode_udp_packet(data)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let mut writer = self.writer.lock().await;
        writer.write_all(&packet).await?;
        writer.flush().await?;
        Ok(())
    }

    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut guard = self.reader.lock().await;
        let (ref mut reader, ref mut response_reader) = *guard;
        match response_reader.read_udp_packet(reader).await {
            Ok(packet) => {
                let n = packet.len().min(buf.len());
                buf[..n].copy_from_slice(&packet[..n]);
                Ok(n)
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(0),
            Err(e) => Err(e),
        }
    }
}

struct XudpSessions {
    by_addr: HashMap<SocketAddr, u16>,
    by_id: HashMap<u16, (SocketAddr, [u8; 8])>,
    next_id: u16,
}

struct XudpConn {
    writer: Mutex<tokio::io::WriteHalf<VlessResponseStream<VisionTransportStream>>>,
    sessions: Arc<Mutex<XudpSessions>>,
    task: JoinHandle<()>,
}

impl XudpConn {
    fn abort(&self) {
        self.task.abort();
    }

    async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<()> {
        let wire = {
            let mut s = self.sessions.lock().await;
            if let Some(&session_id) = s.by_addr.get(&addr) {
                let frame = xray_proxy::mux::Frame {
                    session_id,
                    status: xray_proxy::mux::Status::Keep,
                    error: false,
                    target: None,
                    global_id: None,
                    payload: Some(data),
                };
                xray_proxy::mux::encode(&frame)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?
            } else {
                let mut session_id = s.next_id;
                while s.by_id.contains_key(&session_id) {
                    session_id = session_id.checked_add(1).unwrap_or(1);
                    if session_id == s.next_id {
                        return Err(io::Error::other("too many xudp sessions"));
                    }
                }
                s.next_id = session_id.checked_add(1).unwrap_or(1);
                s.by_addr.insert(addr, session_id);
                // Xray keys XUDP takeover by this id; every flow needs its own.
                let mut global_id = [0u8; 8];
                rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut global_id);
                s.by_id.insert(session_id, (addr, global_id));
                let target = Target::new(
                    TargetAddr::Ip(addr.ip()),
                    addr.port(),
                    xray_routing::Network::Udp,
                );
                let frame = xray_proxy::mux::Frame {
                    session_id,
                    status: xray_proxy::mux::Status::New,
                    error: false,
                    target: Some(target),
                    global_id: Some(global_id),
                    payload: Some(data),
                };
                xray_proxy::mux::encode(&frame)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?
            }
        };

        let mut w = self.writer.lock().await;
        if let Err(e) = w.write_all(&wire).await {
            self.abort();
            return Err(e);
        }
        if let Err(e) = w.flush().await {
            self.abort();
            return Err(e);
        }
        Ok(())
    }
}

type VlessFlow = (Arc<VlessUdpLink>, JoinHandle<()>);

pub struct VlessConeUdp {
    vless: Arc<VlessOutbound>,
    xudp_conn: Mutex<Option<Arc<XudpConn>>>,
    per_conn_sessions: Mutex<HashMap<SocketAddr, VlessFlow>>,
    tx: mpsc::Sender<(SocketAddr, Bytes)>,
    rx: Mutex<mpsc::Receiver<(SocketAddr, Bytes)>>,
}

impl VlessConeUdp {
    pub fn new(vless: Arc<VlessOutbound>) -> Self {
        let (tx, rx) = mpsc::channel(256);
        Self {
            vless,
            xudp_conn: Mutex::new(None),
            per_conn_sessions: Mutex::new(HashMap::new()),
            tx,
            rx: Mutex::new(rx),
        }
    }

    pub async fn udp_target(&self, host: &Host, port: u16) -> io::Result<SocketAddr> {
        self.vless.udp_target(host, port).await
    }

    async fn open_xudp_conn(&self) -> io::Result<Arc<XudpConn>> {
        let stream = self
            .vless
            .open_raw_stream(
                &Host::Domain("v1.mux.cool".into()),
                666,
                VlessCommand::Mux,
                false,
            )
            .await?;
        let (mut reader, writer) = tokio::io::split(stream);
        let sessions = Arc::new(Mutex::new(XudpSessions {
            by_addr: HashMap::new(),
            by_id: HashMap::new(),
            next_id: 1,
        }));
        let (tx, sessions_clone) = (self.tx.clone(), Arc::clone(&sessions));
        let task = tokio::spawn(async move {
            while let Ok(frame) = crate::mux::read_frame(&mut reader).await {
                if frame.status == crate::mux::STATUS_END {
                    let mut s = sessions_clone.lock().await;
                    if let Some((addr, _)) = s.by_id.remove(&frame.id) {
                        s.by_addr.remove(&addr);
                    }
                    continue;
                }
                let from_opt = match frame.target {
                    Some((_, Host::Ip(ip), port)) => Some(SocketAddr::new(ip, port)),
                    _ => {
                        let s = sessions_clone.lock().await;
                        s.by_id.get(&frame.id).map(|(addr, _)| *addr)
                    }
                };
                if let Some(from_addr) = from_opt {
                    if let Some(data) = frame.data {
                        if tx.send((from_addr, Bytes::from(data))).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        Ok(Arc::new(XudpConn {
            writer: Mutex::new(writer),
            sessions,
            task,
        }))
    }

    async fn get_or_open_xudp_conn(&self) -> io::Result<Arc<XudpConn>> {
        let existing = {
            let guard = self.xudp_conn.lock().await;
            if let Some(ref conn) = *guard {
                if !conn.task.is_finished() {
                    Some(Arc::clone(conn))
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(conn) = existing {
            return Ok(conn);
        }

        let new_conn = self.open_xudp_conn().await?;

        let mut guard = self.xudp_conn.lock().await;
        if let Some(ref conn) = *guard {
            if !conn.task.is_finished() {
                new_conn.abort();
                return Ok(Arc::clone(conn));
            }
        }
        *guard = Some(Arc::clone(&new_conn));
        Ok(new_conn)
    }

    async fn send_to_per_conn(&self, data: &[u8], addr: SocketAddr) -> io::Result<()> {
        let mut link_opt = None;
        {
            let sessions = self.per_conn_sessions.lock().await;
            if let Some((link, task)) = sessions.get(&addr) {
                if !task.is_finished() {
                    link_opt = Some(link.clone());
                }
            }
        }
        let link = match link_opt {
            Some(link) => link,
            None => {
                let new_link = Arc::new(
                    self.vless
                        .open_udp(&Host::Ip(addr.ip()), addr.port())
                        .await?,
                );
                let (reader, tx) = (new_link.clone(), self.tx.clone());
                let task = tokio::spawn(async move {
                    let mut pooled = crate::vless::PooledBuffer::acquire(65535);
                    let buf = &mut pooled.buf;
                    while let Ok(n) = reader.recv(buf).await {
                        if n == 0 {
                            break;
                        }
                        let packet = Bytes::copy_from_slice(&buf[..n]);
                        if tx.send((addr, packet)).await.is_err() {
                            break;
                        }
                    }
                });
                let mut sessions = self.per_conn_sessions.lock().await;
                // Drop finished flows so their sockets close.
                sessions.retain(|a, (_, t)| *a == addr || !t.is_finished());
                if let Some((existing_link, existing_task)) = sessions.get(&addr) {
                    if !existing_task.is_finished() {
                        task.abort();
                        existing_link.clone()
                    } else {
                        if let Some((_, old)) = sessions.insert(addr, (new_link.clone(), task)) {
                            old.abort();
                        }
                        new_link
                    }
                } else {
                    sessions.insert(addr, (new_link.clone(), task));
                    new_link
                }
            }
        };
        link.send(data).await
    }

    pub async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<()> {
        if let Some(ref mux) = self.vless.mux_settings {
            if addr.port() == 443 {
                match mux.udp443 {
                    crate::mux::MuxUdp443::Reject => {
                        return Err(io::Error::other("XUDP rejected UDP/443 traffic"));
                    }
                    crate::mux::MuxUdp443::Skip => {
                        return self.send_to_per_conn(data, addr).await;
                    }
                    crate::mux::MuxUdp443::Allow => {}
                }
            }
        }
        if self.vless.is_xudp() {
            let conn = self.get_or_open_xudp_conn().await?;
            conn.send_to(data, addr).await
        } else {
            self.send_to_per_conn(data, addr).await
        }
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (from, packet) = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
        let n = packet.len().min(buf.len());
        buf[..n].copy_from_slice(&packet[..n]);
        Ok((n, from))
    }

    pub fn abort_all(&mut self) {
        if let Some(conn) = self.xudp_conn.get_mut() {
            conn.abort();
        }
        for (_, task) in self.per_conn_sessions.get_mut().values() {
            task.abort();
        }
    }
}

impl Drop for VlessConeUdp {
    fn drop(&mut self) {
        self.abort_all();
    }
}

fn parse_tls(tls: &Value, host: &Host) -> Result<ConnectorConfig, String> {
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
    let pins: Vec<&str> = match tls.get("pinnedPeerCertSha256") {
        Some(Value::String(s)) => s.split(',').collect(),
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    for pin in pins {
        let pin = pin.trim();
        if pin.is_empty() {
            continue;
        }
        let bytes = decode_hex(&pin.replace(':', ""))?;
        let arr = <[u8; 32]>::try_from(bytes.as_slice())
            .map_err(|_| format!("incorrect pinnedPeerCertSha256 length: {pin}"))?;
        pinned_peer_cert_sha256.push(arr);
    }
    let custom_roots = crate::outbound_transport::tls_custom_roots(tls)?;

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
        allow_insecure: false,
        pinned_peer_cert_sha256,
        verify_peer_cert_by_name,
        custom_roots,
        alpn,
        fingerprint,
    }))
}

fn parse_reality(reality: &Value, host: &Host) -> Result<ConnectorConfig, String> {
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
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tls_rejects_allow_insecure_and_bad_pins() {
        let host = Host::Domain("example.com".into());
        assert!(parse_tls(&json!({"allowInsecure": true}), &host).is_err());
        assert!(parse_tls(&json!({"pinnedPeerCertSha256": ["zz"]}), &host).is_err());
        assert!(parse_tls(&json!({"pinnedPeerCertSha256": "abcd"}), &host).is_err());
        assert!(parse_tls(&json!({"pinnedPeerCertSha256": ["aé"]}), &host).is_err());
        let pin = "ab".repeat(32);
        let ok = parse_tls(&json!({ "pinnedPeerCertSha256": pin }), &host).unwrap();
        assert!(matches!(ok, ConnectorConfig::Tls(t) if t.pinned_peer_cert_sha256.len() == 1));
    }
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[test]
    fn parses_vless_outbound_variants() {
        let nested = json!({
            "tag": "vless-tcp",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "127.0.0.1",
                    "port": 443,
                    "users": [{
                        "id": "5055b881-2090-410e-b762-fe36e4f16b25",
                        "flow": "xtls-rprx-vision",
                        "encryption": "none"
                    }]
                }]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "serverName": "example.com",
                    "fingerprint": "chrome",
                    "alpn": ["h2", "http/1.1"]
                }
            }
        });
        let out = VlessOutbound::parse("vless-tcp", &nested).unwrap();
        assert_eq!(out.tag, "vless-tcp");
        assert_eq!(out.server.1, 443);
        assert_eq!(out.flow.as_deref(), Some("xtls-rprx-vision"));
        assert!(matches!(out.transport, TransportLayer::Raw));
        if let ConnectorConfig::Tls(tls) = &out.connector {
            assert_eq!(tls.server_name, "example.com");
            assert!(!tls.allow_insecure);
            assert_eq!(tls.fingerprint.as_deref(), Some("chrome"));
            assert_eq!(tls.alpn, vec!["h2", "http/1.1"]);
        } else {
            panic!("expected tls connector");
        }

        let reality = json!({
            "settings": {
                "address": "1.2.3.4",
                "port": 8443,
                "id": "5055b881-2090-410e-b762-fe36e4f16b25",
                "encryption": "none"
            },
            "streamSettings": {
                "network": "ws",
                "security": "reality",
                "realitySettings": {
                    "serverName": "reality.example.com",
                    "publicKey": "dGVzdC1wdWJsaWMta2V5LTMyLWJ5dGVzLWxvbmctISE=",
                    "shortId": "0123456789abcdef",
                    "spiderX": "/api"
                },
                "wsSettings": {
                    "path": "/websocket",
                    "headers": {
                        "Host": "ws.example.com"
                    }
                }
            }
        });
        let out = VlessOutbound::parse("reality-ws", &reality).unwrap();
        assert!(matches!(out.transport, TransportLayer::WebSocket(_)));
        if let ConnectorConfig::Reality(r) = &out.connector {
            assert_eq!(r.server_name, "reality.example.com");
            assert_eq!(
                r.short_id,
                vec![0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
            );
            assert_eq!(r.spider_x, "/api");
        } else {
            panic!("expected reality connector");
        }

        let grpc = json!({
            "settings": {
                "vnext": [{
                    "address": "127.0.0.1",
                    "port": 50051,
                    "users": [{"id": "5055b881-2090-410e-b762-fe36e4f16b25", "encryption": "none"}]
                }]
            },
            "streamSettings": {
                "network": "grpc",
                "security": "none",
                "grpcSettings": {
                    "serviceName": "GunService",
                    "multiMode": true,
                    "authority": "grpc.example.com"
                }
            }
        });
        let out = VlessOutbound::parse("grpc-out", &grpc).unwrap();
        assert!(matches!(out.transport, TransportLayer::Grpc(_)));
        assert!(matches!(out.connector, ConnectorConfig::Tcp));
    }

    #[tokio::test]
    async fn vless_tcp_outbound_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();

        let user_id = Uuid::new_v4();
        let server_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = [0u8; 1 + 16 + 1];
            socket.read_exact(&mut head).await.unwrap();
            assert_eq!(head[0], 0); // VLESS version 0
            assert_eq!(&head[1..17], user_id.as_bytes());
            assert_eq!(head[17], 0); // addons length 0
            let mut rest = [0u8; 1 + 2 + 1 + 4]; // cmd (1) + port (2) + addr_type (1) + ipv4 (4)
            socket.read_exact(&mut rest).await.unwrap();
            assert_eq!(rest[0], 1); // command TCP

            // Write VLESS response header: version 0, addons length 0
            socket.write_all(&[0, 0]).await.unwrap();

            // Echo payload
            let mut buf = [0u8; 128];
            let n = socket.read(&mut buf).await.unwrap();
            socket.write_all(&buf[..n]).await.unwrap();
        });

        let config = json!({
            "settings": {
                "address": server_addr.ip().to_string(),
                "port": server_addr.port(),
                "id": user_id.to_string(),
                "encryption": "none"
            },
            "streamSettings": {
                "network": "tcp",
                "security": "none"
            }
        });

        let outbound = Arc::new(VlessOutbound::parse("vless-test", &config).unwrap());
        let mut stream = outbound
            .connect(&Host::Ip("1.2.3.4".parse().unwrap()), 80)
            .await
            .unwrap();

        stream.write_all(b"hello vless tcp").await.unwrap();
        let mut resp = [0u8; 15];
        stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"hello vless tcp");

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn vless_udp_outbound_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();

        let user_id = Uuid::new_v4();
        let server_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = [0u8; 1 + 16 + 1];
            socket.read_exact(&mut head).await.unwrap();
            assert_eq!(head[0], 0);
            assert_eq!(&head[1..17], user_id.as_bytes());
            assert_eq!(head[17], 0);
            let mut rest = [0u8; 1 + 2 + 1 + 4];
            socket.read_exact(&mut rest).await.unwrap();
            assert_eq!(rest[0], 2); // command UDP

            // VLESS response header: version 0, addons length 0
            socket.write_all(&[0, 0]).await.unwrap();

            // Read UDP packet: length-prefixed
            let len = socket.read_u16().await.unwrap();
            let mut payload = vec![0u8; len as usize];
            socket.read_exact(&mut payload).await.unwrap();

            // Echo packet back with length prefix
            socket.write_all(&(len.to_be_bytes())).await.unwrap();
            socket.write_all(&payload).await.unwrap();
        });

        let config = json!({
            "settings": {
                "address": server_addr.ip().to_string(),
                "port": server_addr.port(),
                "id": user_id.to_string(),
                "encryption": "none"
            },
            "streamSettings": {
                "network": "tcp",
                "security": "none"
            }
        });

        let outbound = VlessOutbound::parse("vless-udp-test", &config).unwrap();
        let link = outbound
            .open_udp(&Host::Ip("8.8.8.8".parse().unwrap()), 53)
            .await
            .unwrap();

        link.send(b"dns-query-packet").await.unwrap();
        let mut buf = [0u8; 64];
        let n = link.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"dns-query-packet");

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn vless_cone_xudp_multiplexing_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();

        let user_id = Uuid::new_v4();
        let server_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = [0u8; 1 + 16 + 1 + 1];
            socket.read_exact(&mut head).await.unwrap();
            assert_eq!(head[0], 0);
            assert_eq!(&head[1..17], user_id.as_bytes());
            assert_eq!(head[17], 0);
            assert_eq!(head[18], 3); // command Mux (3)

            // VLESS response header: version 0, addons length 0
            socket.write_all(&[0, 0]).await.unwrap();

            // Read Mux frame 1
            let frame1 = crate::mux::read_frame(&mut socket).await.unwrap();
            assert_eq!(frame1.status, crate::mux::STATUS_NEW);
            assert_eq!(frame1.id, 1);
            let target1 = frame1.target.unwrap();
            assert_eq!(target1.1, Host::Ip("8.8.8.8".parse().unwrap()));
            assert_eq!(target1.2, 53);
            assert_eq!(frame1.data.as_deref(), Some(&b"ping-8888"[..]));

            // Send reply for frame 1
            let resp_frame1 = crate::mux::encode_frame(
                1,
                crate::mux::STATUS_KEEP,
                crate::mux::OPTION_DATA,
                Some("8.8.8.8:53".parse().unwrap()),
                Some(b"reply-8888"),
            );
            socket.write_all(&resp_frame1).await.unwrap();

            // Read Mux frame 2 (to a different destination) over the same connection!
            let frame2 = crate::mux::read_frame(&mut socket).await.unwrap();
            assert_eq!(frame2.status, crate::mux::STATUS_NEW);
            assert_eq!(frame2.id, 2);
            let target2 = frame2.target.unwrap();
            assert_eq!(target2.1, Host::Ip("1.1.1.1".parse().unwrap()));
            assert_eq!(target2.2, 53);
            assert_eq!(frame2.data.as_deref(), Some(&b"ping-1111"[..]));

            // Send reply for frame 2
            let resp_frame2 = crate::mux::encode_frame(
                2,
                crate::mux::STATUS_KEEP,
                crate::mux::OPTION_DATA,
                Some("1.1.1.1:53".parse().unwrap()),
                Some(b"reply-1111"),
            );
            socket.write_all(&resp_frame2).await.unwrap();
        });

        let config = json!({
            "settings": {
                "address": server_addr.ip().to_string(),
                "port": server_addr.port(),
                "id": user_id.to_string(),
                "encryption": "none",
                "packetEncoding": "xudp"
            },
            "streamSettings": {
                "network": "tcp",
                "security": "none"
            }
        });

        let outbound = Arc::new(VlessOutbound::parse("vless-xudp-test", &config).unwrap());
        let cone = outbound.open_cone_udp();

        let dest1: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let dest2: SocketAddr = "1.1.1.1:53".parse().unwrap();

        cone.send_to(b"ping-8888", dest1).await.unwrap();
        let mut buf1 = [0u8; 64];
        let (n1, from1) = cone.recv_from(&mut buf1).await.unwrap();
        assert_eq!(&buf1[..n1], b"reply-8888");
        assert_eq!(from1, dest1);

        cone.send_to(b"ping-1111", dest2).await.unwrap();
        let mut buf2 = [0u8; 64];
        let (n2, from2) = cone.recv_from(&mut buf2).await.unwrap();
        assert_eq!(&buf2[..n2], b"reply-1111");
        assert_eq!(from2, dest2);

        server_task.await.unwrap();
    }

    #[test]
    fn parses_method_in_stream_settings() {
        let config = json!({
            "settings": {
                "address": "1.2.3.4",
                "port": 443,
                "id": "5055b881-2090-410e-b762-fe36e4f16b25",
                "encryption": "none"
            },
            "streamSettings": {
                "method": "ws",
                "security": "tls",
                "tlsSettings": {
                    "serverName": "example.com",
                    "verifyPeerCertByName": "cert1.example, cert2.example"
                },
                "wsSettings": {
                    "path": "/vless-ws"
                }
            }
        });
        let out = VlessOutbound::parse("outbound-ws", &config).unwrap();
        assert!(matches!(out.transport, TransportLayer::WebSocket(_)));
        if let ConnectorConfig::Tls(tls) = &out.connector {
            assert_eq!(tls.server_name, "example.com");
            assert_eq!(
                tls.verify_peer_cert_by_name,
                vec!["cert1.example", "cert2.example"]
            );
        } else {
            panic!("expected tls connector");
        }
    }
}
