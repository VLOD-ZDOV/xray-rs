//! Dialing the routed outbound: direct (freedom), WireGuard, SOCKS5, VLESS, VMess, Trojan, Shadowsocks, HTTP, DNS, Loopback.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use xray_config::Network;
use xray_wireguard::UdpSession;

use crate::dns_outbound::DnsUdpSession;
use crate::log;
use crate::routing::{
    Action, Decision, FreedomFragmentPackets, FreedomFragmentSetting, FreedomNoiseFamily,
    FreedomNoisePacket, FreedomNoiseSetting, FreedomSettings, FreedomStrategy, Query, Router,
};
use crate::shadowsocks_outbound::{ShadowsocksConeUdp, ShadowsocksUdpLink};
use crate::socks::SocksUdp;
use crate::trojan_outbound::{TrojanConeUdp, TrojanUdpLink};
use crate::tuic_outbound::{TuicConeUdp, TuicUdpLink};
use crate::vless::{resolve, resolve_all, Host, CONNECT_TIMEOUT};
use crate::vless_outbound::{VlessConeUdp, VlessUdpLink};
use crate::vmess_outbound::{VmessConeUdp, VmessUdpLink};
use crate::wg::{to_io, WgOutbound};

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send + std::any::Any {
    fn as_any(&self) -> &dyn std::any::Any;
}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Stream for T {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

pub async fn connect(
    router: &Router,
    decision: &Decision,
    host: &Host,
    port: u16,
) -> io::Result<Box<dyn Stream>> {
    match &decision.action {
        Action::Direct(settings) => {
            let (target_host, target_port) = match &settings.redirect {
                Some(r) => r.apply(host, port),
                None => (host.clone(), port),
            };
            connect_direct(
                router,
                &decision.tag,
                settings,
                &target_host,
                target_port,
                decision.default_final_rule,
            )
            .await
        }
        Action::Wireguard(wg) => Ok(Box::new(wg.connect(host, port).await?)),
        Action::Masque(masque) => Ok(Box::new(masque.connect(host, port).await?)),
        Action::Socks(socks) => Ok(Box::new(socks.connect(host, port).await?)),
        Action::Vless(vless) => Ok(vless.connect(host, port).await?),
        Action::Vmess(vmess) => Ok(vmess.connect(host, port).await?),
        Action::Trojan(trojan) => Ok(trojan.connect(host, port).await?),
        Action::Shadowsocks(ss) => Ok(ss.connect(host, port).await?),
        Action::Http(http) => Ok(http.connect(host, port).await?),
        Action::Dns(dns) => Ok(dns.connect(host, port).await?),
        Action::Hysteria(hysteria) => Ok(hysteria.connect(host, port).await?),
        Action::Tuic(tuic) => Ok(tuic.connect(host, port).await?),
        Action::AnyTls(anytls) => Ok(anytls.connect(host, port).await?),
        Action::Reverse(portal) => portal.connect(host, port).await,
        Action::Loopback(inbound_tag) => {
            let query = Query {
                inbound: inbound_tag,
                inbound_protocol: None,
                inbound_port: 0,
                user: "",
                source: "127.0.0.1:0".parse().unwrap(),
                network: Network::Tcp,
                domain: match host {
                    Host::Domain(d) => Some(d),
                    Host::Ip(_) => None,
                },
                ip: match host {
                    Host::Ip(ip) => Some(*ip),
                    Host::Domain(_) => None,
                },
                port,
                protocol: None,
                attributes: None,
                local_ip: None,
                vless_route: None,
                process_info: None,
            };
            let mut next = router.route(&query).await;
            next.default_final_rule = decision.default_final_rule;
            Box::pin(connect(router, &next, host, port)).await
        }
        Action::Metrics => {
            let (client, server) = tokio::io::duplex(64 * 1024);
            tokio::spawn(crate::metrics::serve(server));
            Ok(Box::new(client))
        }
        Action::Block(block) => {
            let Some(response) = block.response() else {
                return Err(blocked(&decision.tag));
            };
            // Xray's blackhole writes its response, waits a second, then closes.
            let response = response.to_vec();
            let (client, mut server) = tokio::io::duplex(1024);
            tokio::spawn(async move {
                let _ = tokio::io::AsyncWriteExt::write_all(&mut server, &response).await;
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            });
            Ok(Box::new(client))
        }
    }
}

/// Xray's freedom blackhole: the client's bytes are read and dropped until it
/// closes or the rule's delay runs out, and nothing comes back.
fn hold_blocked(rule: crate::routing::FinalBlock, addr: SocketAddr) -> Box<dyn Stream> {
    use crate::routing::FinalLog;
    let (min, max) = rule.delay;
    let (low, high) = (min.min(max), min.max(max));
    let secs = low + rand::random::<u64>() % (high - low + 1);
    let say = move |message: String| match rule.log {
        FinalLog::None => {}
        FinalLog::Debug => log::debug(message),
        FinalLog::Info => log::info(message),
        FinalLog::Warning => log::warn(message),
        FinalLog::Error => log::error(message),
    };
    say(format!(
        "target blocked by a finalrule: tcp:{addr}, blackholing connection for {secs}s"
    ));
    let (client, mut server) = tokio::io::duplex(16 * 1024);
    tokio::spawn(async move {
        let mut sink = tokio::io::sink();
        let drain = tokio::io::copy(&mut server, &mut sink);
        if tokio::time::timeout(Duration::from_secs(secs), drain)
            .await
            .is_err()
        {
            say(format!(
                "closed blackholed connection to blocked target: tcp:{addr}"
            ));
        }
    });
    Box::new(client)
}

pub fn check_final(
    router: &Router,
    outbound: &str,
    network: Network,
    addr: SocketAddr,
    default_final_rule: crate::routing::DefaultFinalRule,
) -> io::Result<()> {
    match router.final_action(outbound, network, addr, default_final_rule) {
        Action::Block(_) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{addr} blocked by finalRules of {outbound:?}"),
        )),
        _ => Ok(()),
    }
}

/// Applies freedom's domainStrategy filtering to candidate addresses.
/// Xray's freedom resolve strategy, for domains only: the preferred family,
/// else the fallback one; when neither has an address, `Force*` fails and
/// `Use*` dials what the resolver gave.
pub fn apply_strategy(
    host: &Host,
    addrs: &mut Vec<SocketAddr>,
    strategy: FreedomStrategy,
) -> io::Result<()> {
    let (mode, prefer, fallback) = strategy.table();
    if mode == 0 || matches!(host, Host::Ip(_)) {
        return Ok(());
    }
    let of = |family: u8| -> Vec<SocketAddr> {
        addrs
            .iter()
            .copied()
            .filter(|a| family == 0 || (family == 4) == a.is_ipv4())
            .collect()
    };
    let mut picked = of(prefer);
    if picked.is_empty() && fallback != 0 {
        picked = of(fallback);
    }
    if picked.is_empty() {
        if mode == 2 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no addresses matched freedom domainStrategy {strategy:?}"),
            ));
        }
        return Ok(());
    }
    *addrs = picked;
    Ok(())
}

fn rand_between(min: u64, max: u64) -> u64 {
    if min >= max {
        min
    } else {
        rand::thread_rng().gen_range(min..=max)
    }
}

pub struct FragmentWriterStream {
    inner: Box<dyn Stream>,
    setting: FreedomFragmentSetting,
    count: u64,
    pending: VecDeque<Vec<u8>>,
    current_offset: usize,
    sleep_timer: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl FragmentWriterStream {
    pub fn new(inner: Box<dyn Stream>, setting: FreedomFragmentSetting) -> Self {
        Self {
            inner,
            setting,
            count: 0,
            pending: VecDeque::new(),
            current_offset: 0,
            sleep_timer: None,
        }
    }

    fn poll_flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(chunk) = self.pending.front() {
            if let Some(ref mut timer) = self.sleep_timer {
                if timer.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                self.sleep_timer = None;
            }

            match Pin::new(&mut self.inner).poll_write(cx, &chunk[self.current_offset..]) {
                Poll::Ready(Ok(n)) => {
                    self.current_offset += n;
                    if self.current_offset == chunk.len() {
                        self.pending.pop_front();
                        self.current_offset = 0;
                        if !self.pending.is_empty() {
                            let delay_ms =
                                rand_between(self.setting.interval.0, self.setting.interval.1);
                            if delay_ms > 0 {
                                let mut timer = Box::pin(tokio::time::sleep(
                                    std::time::Duration::from_millis(delay_ms),
                                ));
                                if timer.as_mut().poll(cx).is_pending() {
                                    self.sleep_timer = Some(timer);
                                    return Poll::Pending;
                                }
                            }
                        }
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for FragmentWriterStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for FragmentWriterStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.poll_flush_pending(cx)?.is_pending() {
            return Poll::Pending;
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        self.count += 1;
        let count = self.count;

        let should_fragment_tls = match self.setting.packets {
            FreedomFragmentPackets::TlsHello => count == 1 && buf.len() > 5 && buf[0] == 22,
            _ => false,
        };

        if should_fragment_tls {
            let record_len = 5 + (((buf[3] as usize) << 8) | (buf[4] as usize));
            if buf.len() >= record_len {
                let data = &buf[5..record_len];
                let max_split = rand_between(self.setting.max_split.0, self.setting.max_split.1);
                let mut split_num = 0;
                let mut from = 0;
                let mut combined_hello = Vec::new();

                while from < data.len() {
                    let chunk_size =
                        rand_between(self.setting.length.0, self.setting.length.1) as usize;
                    split_num += 1;
                    let mut to = from + chunk_size;
                    if to > data.len() || (max_split > 0 && split_num >= max_split) {
                        to = data.len();
                    }
                    let l = to - from;
                    let header = [buf[0], buf[1], buf[2], (l >> 8) as u8, l as u8];
                    let mut chunk = Vec::with_capacity(5 + l);
                    chunk.extend_from_slice(&header);
                    chunk.extend_from_slice(&data[from..to]);
                    from = to;

                    if self.setting.interval.1 == 0 {
                        combined_hello.extend_from_slice(&chunk);
                    } else {
                        self.pending.push_back(chunk);
                    }
                }

                if self.setting.interval.1 == 0 && !combined_hello.is_empty() {
                    self.pending.push_back(combined_hello);
                }

                if buf.len() > record_len {
                    self.pending.push_back(buf[record_len..].to_vec());
                }

                let _ = self.poll_flush_pending(cx);
                return Poll::Ready(Ok(buf.len()));
            }
        }

        let in_range = match self.setting.packets {
            FreedomFragmentPackets::All => true,
            FreedomFragmentPackets::Range(from, to) => count >= from && count <= to,
            FreedomFragmentPackets::TlsHello => false,
        };

        if in_range {
            let max_split = rand_between(self.setting.max_split.0, self.setting.max_split.1);
            let mut split_num = 0;
            let mut from = 0;
            while from < buf.len() {
                let chunk_size =
                    rand_between(self.setting.length.0, self.setting.length.1) as usize;
                split_num += 1;
                let mut to = from + chunk_size;
                if to > buf.len() || (max_split > 0 && split_num >= max_split) {
                    to = buf.len();
                }
                self.pending.push_back(buf[from..to].to_vec());
                from = to;
            }
            let _ = self.poll_flush_pending(cx);
            return Poll::Ready(Ok(buf.len()));
        }

        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.poll_flush_pending(cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.poll_flush_pending(cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn send_udp_noises(
    socket: &UdpSocket,
    noises: &[FreedomNoiseSetting],
    target: SocketAddr,
) -> io::Result<()> {
    if target.port() == 53 || noises.is_empty() {
        return Ok(());
    }
    for n in noises {
        let is_v4 = target.ip().to_canonical().is_ipv4();
        let is_v6 = target.ip().to_canonical().is_ipv6();
        match n.apply_to {
            FreedomNoiseFamily::Ipv4 if !is_v4 => continue,
            FreedomNoiseFamily::Ipv6 if !is_v6 => continue,
            _ => {}
        }
        let noise_bytes: Vec<u8> = match &n.packet {
            FreedomNoisePacket::Bytes(b) => b.clone(),
            FreedomNoisePacket::Random(min, max) => {
                let len = rand_between(*min, *max) as usize;
                let mut b = vec![0u8; len];
                rand::thread_rng().fill(&mut b[..]);
                b
            }
        };
        socket.send_to(&noise_bytes, target).await?;
        let delay_ms = rand_between(n.delay_ms.0, n.delay_ms.1);
        if delay_ms > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
        }
    }
    Ok(())
}

/// Tries each resolved address that passes the outbound's finalRules and matches domainStrategy.
async fn connect_direct(
    router: &Router,
    outbound: &str,
    settings: &FreedomSettings,
    host: &Host,
    port: u16,
    default_final_rule: crate::routing::DefaultFinalRule,
) -> io::Result<Box<dyn Stream>> {
    if let Some(ref proxy_tag) = settings.dialer_proxy {
        let decision = Decision {
            default_final_rule,
            ..router.decision_for_tag(proxy_tag)
        };
        let stream = Box::pin(connect(router, &decision, host, port)).await?;
        if let Some(ref fragment) = settings.fragment {
            return Ok(Box::new(FragmentWriterStream::new(
                stream,
                fragment.clone(),
            )));
        }
        return Ok(stream);
    }

    let bind_ip = settings
        .send_through
        .as_ref()
        .and_then(|st| st.resolve_ip());
    let mut last_error = None;
    let mut addrs = resolve_all(host, port).await?;
    apply_strategy(host, &mut addrs, settings.strategy)?;
    // Xray blackholes the whole connection when any resolved address is blocked.
    for &addr in &addrs {
        if let Action::Block(crate::routing::BlockAction::Hold(rule)) =
            router.final_action(outbound, Network::Tcp, addr, default_final_rule)
        {
            return Ok(hold_blocked(rule, addr));
        }
    }
    if let Some(sockopt) = settings.sockopt.as_deref() {
        if let Some(ref he) = sockopt.happy_eyeballs {
            if he.try_delay_ms > 0 && he.max_concurrent_try > 0 && addrs.len() >= 2 {
                crate::sockopt::sort_ips_happy_eyeballs(
                    &mut addrs,
                    he.prioritize_ipv6,
                    he.interleave,
                );
                // Filter candidate addresses through final rules if needed
                let valid_addrs: Vec<SocketAddr> = addrs
                    .into_iter()
                    .filter(|&a| {
                        check_final(router, outbound, Network::Tcp, a, default_final_rule).is_ok()
                    })
                    .collect();
                if valid_addrs.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "all candidate addresses blocked by freedom finalRules",
                    ));
                }
                let timeout_duration = CONNECT_TIMEOUT;
                let boxed = crate::sockopt::connect_happy_eyeballs(
                    &valid_addrs,
                    bind_ip,
                    Some(sockopt),
                    Duration::from_millis(he.try_delay_ms as u64),
                    he.max_concurrent_try as usize,
                    timeout_duration,
                )
                .await?;
                if let Some(ref fragment) = settings.fragment {
                    return Ok(Box::new(FragmentWriterStream::new(boxed, fragment.clone())));
                }
                return Ok(boxed);
            }
        }
    }
    for addr in addrs {
        if let Err(e) = check_final(router, outbound, Network::Tcp, addr, default_final_rule) {
            last_error = Some(e);
            continue;
        }
        let connect_fut = async {
            let socket = if addr.is_ipv4() {
                tokio::net::TcpSocket::new_v4()?
            } else {
                tokio::net::TcpSocket::new_v6()?
            };
            if let Some(ip) = bind_ip {
                socket.bind(SocketAddr::new(ip, 0))?;
            }
            crate::sockopt::connect(socket, addr, settings.sockopt.as_deref()).await
        };
        match timeout(CONNECT_TIMEOUT, connect_fut).await {
            Ok(Ok(boxed)) => {
                if let Some(ref fragment) = settings.fragment {
                    return Ok(Box::new(FragmentWriterStream::new(boxed, fragment.clone())));
                }
                return Ok(boxed);
            }
            Ok(Err(e)) => last_error = Some(e),
            Err(_) => {
                last_error = Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("connect to {addr} timed out"),
                ))
            }
        }
    }
    Err(last_error.unwrap_or_else(|| io::ErrorKind::NotFound.into()))
}

/// UDP to one destination.
pub enum UdpLink {
    Direct(UdpSocket),
    Turn(crate::turn_mask::TurnUdpRelay),
    Masked(xray_transport::MaskedUdpSocket),
    Wireguard(UdpSession),
    Masque(UdpSession),
    Socks(SocksUdp, SocketAddr),
    Vless(VlessUdpLink),
    Vmess(VmessUdpLink),
    Trojan(TrojanUdpLink),
    Shadowsocks(ShadowsocksUdpLink),
    Tuic(TuicUdpLink),
    Dns(Arc<DnsUdpSession>),
}

impl UdpLink {
    pub async fn open(
        router: &Router,
        decision: &Decision,
        host: &Host,
        port: u16,
    ) -> io::Result<Self> {
        match &decision.action {
            Action::Direct(settings) => {
                let (target_host, target_port) = match &settings.redirect {
                    Some(r) => r.apply(host, port),
                    None => (host.clone(), port),
                };
                let mut addrs = resolve_all(&target_host, target_port).await?;
                apply_strategy(&target_host, &mut addrs, settings.strategy)?;
                let target = addrs[0];
                check_final(
                    router,
                    &decision.tag,
                    Network::Udp,
                    target,
                    decision.default_final_rule,
                )?;
                let bind_ip = settings
                    .send_through
                    .as_ref()
                    .and_then(|st| st.resolve_ip());
                let bind: SocketAddr = match bind_ip {
                    Some(ip) => SocketAddr::new(ip, 0),
                    None => {
                        if target.is_ipv4() {
                            ([0, 0, 0, 0], 0).into()
                        } else {
                            ([0u16; 8], 0).into()
                        }
                    }
                };
                if let Some(turn) = &settings.turn_mask {
                    let relay = crate::turn_mask::TurnUdpRelay::allocate(turn, target).await?;
                    return Ok(Self::Turn(relay));
                }
                let socket = crate::sockopt::bind_udp(bind, settings.sockopt.as_deref())?;
                if let Some(masks) = &settings.udp_masks {
                    let std_sock = socket.into_std()?;
                    let masked =
                        xray_transport::MaskedUdpSocket::connect(std_sock, target, masks, None)
                            .await?;
                    return Ok(Self::Masked(masked));
                }
                socket.connect(target).await?;
                send_udp_noises(&socket, &settings.noises, target).await?;
                Ok(Self::Direct(socket))
            }
            Action::Wireguard(wg) => Ok(Self::Wireguard(
                wg.open_udp(wg.udp_target(host, port).await?).await?,
            )),
            Action::Masque(masque) => Ok(Self::Masque(
                masque
                    .open_udp(masque.udp_target(host, port).await?)
                    .await?,
            )),
            Action::Socks(socks) => Ok(Self::Socks(
                socks.associate().await?,
                resolve(host, port).await?,
            )),
            Action::Vless(vless) => Ok(Self::Vless(vless.open_udp(host, port).await?)),
            Action::Vmess(vmess) => Ok(Self::Vmess(vmess.open_udp(host, port).await?)),
            Action::Trojan(trojan) => Ok(Self::Trojan(trojan.open_udp(host, port).await?)),
            Action::Shadowsocks(ss) => Ok(Self::Shadowsocks(ss.open_udp(host, port).await?)),
            Action::Tuic(tuic) => Ok(Self::Tuic(tuic.open_udp(host, port).await?)),
            Action::Dns(dns) => Ok(Self::Dns(Arc::new(DnsUdpSession::new(
                dns.clone(),
                Some((host.clone(), port)),
            )))),
            Action::Loopback(inbound_tag) => {
                let query = Query {
                    inbound: inbound_tag,
                    inbound_protocol: None,
                    inbound_port: 0,
                    user: "",
                    source: "127.0.0.1:0".parse().unwrap(),
                    network: Network::Udp,
                    domain: match host {
                        Host::Domain(d) => Some(d),
                        Host::Ip(_) => None,
                    },
                    ip: match host {
                        Host::Ip(ip) => Some(*ip),
                        Host::Domain(_) => None,
                    },
                    port,
                    protocol: None,
                    attributes: None,
                    local_ip: None,
                    vless_route: None,
                    process_info: None,
                };
                let mut next = router.route(&query).await;
                next.default_final_rule = decision.default_final_rule;
                Box::pin(Self::open(router, &next, host, port)).await
            }
            _ => Err(blocked(&decision.tag)),
        }
    }

    pub async fn send(&self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Direct(socket) => socket.send(data).await.map(|_| ()),
            Self::Turn(relay) => relay.send(data).await.map(|_| ()),
            Self::Masked(masked) => masked.send(data).await,
            Self::Wireguard(session) | Self::Masque(session) => {
                session.send(data).await.map_err(to_io)
            }
            Self::Socks(udp, target) => udp.send_to(data, *target).await,
            Self::Vless(vless) => vless.send(data).await,
            Self::Vmess(vmess) => vmess.send(data).await,
            Self::Trojan(trojan) => trojan.send(data).await,
            Self::Shadowsocks(ss) => ss.send(data).await,
            Self::Tuic(tuic) => tuic.send(data).await,
            Self::Dns(session) => session.send(data).await,
        }
    }

    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Direct(socket) => socket.recv(buf).await,
            Self::Turn(relay) => relay.recv(buf).await,
            Self::Masked(masked) => masked.recv(buf).await.map(|(n, _)| n),
            Self::Wireguard(session) | Self::Masque(session) => {
                let packet = session.recv().await.map_err(to_io)?;
                let n = packet.len().min(buf.len());
                buf[..n].copy_from_slice(&packet[..n]);
                Ok(n)
            }
            Self::Socks(udp, target) => loop {
                let (n, from) = udp.recv_from(buf).await?;
                if from == *target {
                    break Ok(n);
                }
            },
            Self::Vless(vless) => vless.recv(buf).await,
            Self::Vmess(vmess) => vmess.recv(buf).await,
            Self::Trojan(trojan) => trojan.recv(buf).await,
            Self::Shadowsocks(ss) => ss.recv(buf).await,
            Self::Tuic(tuic) => tuic.recv(buf).await,
            Self::Dns(session) => session.recv(buf).await,
        }
    }

    pub async fn recv_pooled(&self) -> io::Result<(crate::vless::PooledBuffer, usize)> {
        match self {
            Self::Direct(socket) => loop {
                socket.readable().await?;
                let mut pooled = crate::vless::PooledBuffer::acquire(2 + 65535);
                match socket.try_recv(&mut pooled.buf[2..]) {
                    Ok(n) => return Ok((pooled, n)),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) => return Err(e),
                }
            },
            Self::Wireguard(session) | Self::Masque(session) => {
                let packet = session.recv().await.map_err(to_io)?;
                let mut pooled = crate::vless::PooledBuffer::acquire(2 + packet.len());
                let n = packet.len().min(pooled.buf.len() - 2);
                pooled.buf[2..2 + n].copy_from_slice(&packet[..n]);
                Ok((pooled, n))
            }
            _ => {
                let mut pooled = crate::vless::PooledBuffer::acquire(2 + 65535);
                let n = self.recv(&mut pooled.buf[2..]).await?;
                Ok((pooled, n))
            }
        }
    }
}

/// A WireGuard UDP flow and the task forwarding its replies.
type WgFlow = (Arc<UdpSession>, JoinHandle<()>);

/// Full-cone UDP for XUDP: any destination, replies carry their source.
pub enum ConeUdp {
    Direct {
        socket: UdpSocket,
        dual_stack: bool,
        router: Arc<Router>,
        outbound: String,
        settings: FreedomSettings,
        noised_targets: Arc<Mutex<HashSet<SocketAddr>>>,
        default_final_rule: crate::routing::DefaultFinalRule,
    },
    Wireguard {
        wg: Arc<WgOutbound>,
        sessions: Mutex<HashMap<SocketAddr, WgFlow>>,
        tx: mpsc::Sender<(SocketAddr, Bytes)>,
        rx: Mutex<mpsc::Receiver<(SocketAddr, Bytes)>>,
    },
    Masque {
        masque: Arc<crate::masque_outbound::MasqueOutbound>,
        sessions: Mutex<HashMap<SocketAddr, WgFlow>>,
        tx: mpsc::Sender<(SocketAddr, Bytes)>,
        rx: Mutex<mpsc::Receiver<(SocketAddr, Bytes)>>,
    },
    Socks(SocksUdp),
    Vless(VlessConeUdp),
    Vmess(VmessConeUdp),
    Trojan(TrojanConeUdp),
    Shadowsocks(ShadowsocksConeUdp),
    Tuic(TuicConeUdp),
    Dns(Arc<DnsUdpSession>),
}

impl ConeUdp {
    pub async fn open(router: Arc<Router>, decision: &Decision) -> io::Result<Self> {
        match &decision.action {
            Action::Direct(settings) => {
                let bind_ip = settings
                    .send_through
                    .as_ref()
                    .and_then(|st| st.resolve_ip());
                let sockopt = settings.sockopt.as_deref();
                let socket = match bind_ip {
                    Some(ip) => crate::sockopt::bind_udp(SocketAddr::new(ip, 0), sockopt)?,
                    None => crate::sockopt::bind_udp(([0u16; 8], 0).into(), sockopt)
                        .or_else(|_| crate::sockopt::bind_udp(([0, 0, 0, 0], 0).into(), sockopt))?,
                };
                let dual_stack = socket.local_addr()?.is_ipv6();
                Ok(Self::Direct {
                    socket,
                    dual_stack,
                    router,
                    outbound: decision.tag.clone(),
                    settings: settings.clone(),
                    noised_targets: Arc::new(Mutex::new(HashSet::new())),
                    default_final_rule: decision.default_final_rule,
                })
            }
            Action::Wireguard(wg) => {
                let (tx, rx) = mpsc::channel(256);
                Ok(Self::Wireguard {
                    wg: wg.clone(),
                    sessions: Mutex::new(HashMap::new()),
                    tx,
                    rx: Mutex::new(rx),
                })
            }
            Action::Masque(masque) => {
                let (tx, rx) = mpsc::channel(256);
                Ok(Self::Masque {
                    masque: masque.clone(),
                    sessions: Mutex::new(HashMap::new()),
                    tx,
                    rx: Mutex::new(rx),
                })
            }
            Action::Socks(socks) => Ok(Self::Socks(socks.associate().await?)),
            Action::Vless(vless) => Ok(Self::Vless(vless.open_cone_udp())),
            Action::Vmess(vmess) => Ok(Self::Vmess(vmess.open_cone_udp())),
            Action::Trojan(trojan) => Ok(Self::Trojan(trojan.open_cone_udp())),
            Action::Shadowsocks(ss) => Ok(Self::Shadowsocks(ss.open_cone_udp().await?)),
            Action::Tuic(tuic) => Ok(Self::Tuic(tuic.open_cone_udp().await?)),
            Action::Dns(dns) => Ok(Self::Dns(Arc::new(DnsUdpSession::new(dns.clone(), None)))),
            Action::Loopback(inbound_tag) => {
                let query = Query {
                    inbound: inbound_tag,
                    inbound_protocol: None,
                    inbound_port: 0,
                    user: "",
                    source: "127.0.0.1:0".parse().unwrap(),
                    network: Network::Udp,
                    domain: None,
                    ip: None,
                    port: 0,
                    protocol: None,
                    attributes: None,
                    local_ip: None,
                    vless_route: None,
                    process_info: None,
                };
                let mut next = router.route(&query).await;
                next.default_final_rule = decision.default_final_rule;
                Box::pin(Self::open(router, &next)).await
            }
            _ => Err(blocked(&decision.tag)),
        }
    }

    /// Resolves a destination for this outbound (domains via the system resolver).
    pub async fn target(&self, host: &Host, port: u16) -> io::Result<SocketAddr> {
        match self {
            Self::Direct {
                router,
                outbound,
                settings,
                default_final_rule,
                ..
            } => {
                let (target_host, target_port) = match &settings.redirect {
                    Some(r) => r.apply(host, port),
                    None => (host.clone(), port),
                };
                let mut addrs = resolve_all(&target_host, target_port).await?;
                apply_strategy(&target_host, &mut addrs, settings.strategy)?;
                let addr = addrs[0];
                check_final(router, outbound, Network::Udp, addr, *default_final_rule)?;
                Ok(addr)
            }
            Self::Wireguard { wg, .. } => wg.udp_target(host, port).await,
            Self::Masque { masque, .. } => masque.udp_target(host, port).await,
            Self::Socks(_) => resolve(host, port).await,
            Self::Vless(vless) => vless.udp_target(host, port).await,
            Self::Vmess(vmess) => vmess.udp_target(host, port).await,
            Self::Trojan(trojan) => trojan.udp_target(host, port).await,
            Self::Shadowsocks(ss) => ss.udp_target(host, port).await,
            Self::Tuic(_) => resolve(host, port).await,
            Self::Dns(_) => resolve(host, port).await,
        }
    }

    pub async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<()> {
        match self {
            Self::Direct {
                socket,
                dual_stack,
                settings,
                noised_targets,
                ..
            } => {
                let addr = match addr {
                    SocketAddr::V4(v4) if *dual_stack => {
                        SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port())
                    }
                    other => other,
                };
                if !settings.noises.is_empty() && addr.port() != 53 {
                    let mut targets = noised_targets.lock().await;
                    if targets.insert(addr) {
                        send_udp_noises(socket, &settings.noises, addr).await?;
                    }
                }
                socket.send_to(data, addr).await.map(|_| ())
            }
            Self::Wireguard {
                wg, sessions, tx, ..
            } => {
                let mut sessions = sessions.lock().await;
                if sessions
                    .get(&addr)
                    .is_none_or(|(_, task)| task.is_finished())
                {
                    let session = Arc::new(wg.open_udp(addr).await?);
                    let (reader, tx) = (session.clone(), tx.clone());
                    let task = tokio::spawn(async move {
                        while let Ok(packet) = reader.recv().await {
                            if tx.send((addr, packet)).await.is_err() {
                                break;
                            }
                        }
                    });
                    if let Some((_, old)) = sessions.insert(addr, (session, task)) {
                        old.abort();
                    }
                }
                let session = sessions[&addr].0.clone();
                drop(sessions);
                session.send(data).await.map_err(to_io)
            }
            Self::Masque {
                masque,
                sessions,
                tx,
                ..
            } => {
                let mut sessions = sessions.lock().await;
                if sessions
                    .get(&addr)
                    .is_none_or(|(_, task)| task.is_finished())
                {
                    let session = Arc::new(masque.open_udp(addr).await?);
                    let (reader, tx) = (session.clone(), tx.clone());
                    let task = tokio::spawn(async move {
                        while let Ok(packet) = reader.recv().await {
                            if tx.send((addr, packet)).await.is_err() {
                                break;
                            }
                        }
                    });
                    if let Some((_, old)) = sessions.insert(addr, (session, task)) {
                        old.abort();
                    }
                }
                let session = sessions[&addr].0.clone();
                drop(sessions);
                session.send(data).await.map_err(to_io)
            }
            Self::Socks(udp) => udp.send_to(data, addr).await,
            Self::Vless(vless) => vless.send_to(data, addr).await,
            Self::Vmess(vmess) => vmess.send_to(data, addr).await,
            Self::Trojan(trojan) => trojan.send_to(data, addr).await,
            Self::Shadowsocks(ss) => ss.send_to(data, addr).await,
            Self::Tuic(tuic) => tuic.send_to(data, addr).await,
            Self::Dns(session) => session.send_to(data, addr).await,
        }
    }

    /// Next reply; `buf` receives the payload for the direct socket.
    /// Receives one datagram into a thread-local pooled buffer so idle UDP
    /// sessions hold zero 64 KiB heap buffers while waiting for replies.
    pub async fn recv_from_pooled(
        &self,
    ) -> io::Result<(crate::vless::PooledBuffer, usize, SocketAddr)> {
        match self {
            Self::Direct { socket, .. } => loop {
                socket.readable().await?;
                let mut pooled = crate::vless::PooledBuffer::acquire(65535);
                match socket.try_recv_from(&mut pooled.buf) {
                    Ok((n, from)) => {
                        let from = match from {
                            SocketAddr::V6(v6) => v6
                                .ip()
                                .to_ipv4_mapped()
                                .map_or(from, |v4| SocketAddr::new(IpAddr::V4(v4), v6.port())),
                            other => other,
                        };
                        return Ok((pooled, n, from));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) => return Err(e),
                }
            },
            Self::Wireguard { rx, .. } | Self::Masque { rx, .. } => {
                let (from, packet) = rx
                    .lock()
                    .await
                    .recv()
                    .await
                    .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
                let mut pooled = crate::vless::PooledBuffer::acquire(packet.len());
                let n = packet.len().min(pooled.buf.len());
                pooled.buf[..n].copy_from_slice(&packet[..n]);
                Ok((pooled, n, from))
            }
            _ => {
                let mut pooled = crate::vless::PooledBuffer::acquire(65535);
                let (n, from) = self.recv_from(&mut pooled.buf).await?;
                Ok((pooled, n, from))
            }
        }
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match self {
            Self::Direct { socket, .. } => {
                let (n, from) = socket.recv_from(buf).await?;
                let from = match from {
                    SocketAddr::V6(v6) => v6
                        .ip()
                        .to_ipv4_mapped()
                        .map_or(from, |v4| SocketAddr::new(IpAddr::V4(v4), v6.port())),
                    other => other,
                };
                Ok((n, from))
            }
            Self::Wireguard { rx, .. } | Self::Masque { rx, .. } => {
                let (from, packet) = rx
                    .lock()
                    .await
                    .recv()
                    .await
                    .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
                let n = packet.len().min(buf.len());
                buf[..n].copy_from_slice(&packet[..n]);
                Ok((n, from))
            }
            Self::Socks(udp) => udp.recv_from(buf).await,
            Self::Vless(vless) => vless.recv_from(buf).await,
            Self::Vmess(vmess) => vmess.recv_from(buf).await,
            Self::Trojan(trojan) => trojan.recv_from(buf).await,
            Self::Shadowsocks(ss) => ss.recv_from(buf).await,
            Self::Tuic(tuic) => tuic.recv_from(buf).await,
            Self::Dns(session) => session.recv_from(buf).await,
        }
    }
}

impl Drop for ConeUdp {
    fn drop(&mut self) {
        match self {
            Self::Wireguard { sessions, .. } | Self::Masque { sessions, .. } => {
                for (_, task) in sessions.get_mut().values() {
                    task.abort();
                }
            }
            Self::Vless(vless) => {
                vless.abort_all();
            }
            Self::Vmess(vmess) => {
                vmess.abort_all();
            }
            Self::Trojan(trojan) => {
                trojan.abort_all();
            }
            _ => {}
        }
    }
}

fn blocked(tag: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("blocked by outbound {tag:?}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freedom_domain_strategy_filtering() {
        let v4: SocketAddr = "1.2.3.4:80".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:80".parse().unwrap();
        let domain = Host::Domain("example.com".into());
        let pick = |addrs: &[SocketAddr], strategy| {
            let mut addrs = addrs.to_vec();
            apply_strategy(&domain, &mut addrs, strategy).map(|()| addrs)
        };
        assert_eq!(
            pick(&[v4, v6], FreedomStrategy::AsIs).unwrap(),
            vec![v4, v6]
        );
        assert_eq!(pick(&[v4, v6], FreedomStrategy::UseIPv4).unwrap(), vec![v4]);
        assert_eq!(pick(&[v4, v6], FreedomStrategy::UseIPv6).unwrap(), vec![v6]);
        assert_eq!(
            pick(&[v4, v6], FreedomStrategy::UseIPv6v4).unwrap(),
            vec![v6]
        );
        assert_eq!(pick(&[v4], FreedomStrategy::UseIPv6v4).unwrap(), vec![v4]);
        // Use* falls back to what the resolver gave, Force* fails.
        assert_eq!(pick(&[v4], FreedomStrategy::UseIPv6).unwrap(), vec![v4]);
        assert!(pick(&[v4], FreedomStrategy::ForceIPv6).is_err());
        assert_eq!(pick(&[v4], FreedomStrategy::ForceIPv6v4).unwrap(), vec![v4]);
        // IP targets are dialed as they are.
        let mut ip = vec![v4];
        apply_strategy(&Host::Ip(v4.ip()), &mut ip, FreedomStrategy::ForceIPv6).unwrap();
        assert_eq!(
            FreedomStrategy::parse("useIPv4v6"),
            Some(FreedomStrategy::UseIPv4v6)
        );
        assert_eq!(FreedomStrategy::parse("UseIP4"), None);
    }

    #[test]
    fn freedom_redirect_applying() {
        let redirect = crate::routing::RedirectSetting {
            host: Some(Host::Ip("127.0.0.1".parse().unwrap())),
            port: 8080,
        };
        let (h, p) = redirect.apply(&Host::Domain("example.com".to_string()), 443);
        assert_eq!(h, Host::Ip("127.0.0.1".parse().unwrap()));
        assert_eq!(p, 8080);

        let partial = crate::routing::RedirectSetting {
            host: None,
            port: 9090,
        };
        let (h2, p2) = partial.apply(&Host::Domain("example.com".to_string()), 80);
        assert_eq!(h2, Host::Domain("example.com".to_string()));
        assert_eq!(p2, 9090);
    }

    #[tokio::test]
    async fn dns_outbound_local_resolution() {
        let dns = crate::dns_outbound::DnsOutbound {
            tag: "dns".into(),
            address: None,
            port: None,
            network: None,
            rules: Vec::new(),
            sockopt: None,
        };

        // Standard DNS query for localhost A record: ID=0x1234, Flags=0x0100, QD=1, AN=0, NS=0, AR=0
        // QNAME = 9localhost0, QTYPE = 1 (A), QCLASS = 1 (IN)
        let query = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, b'l',
            b'o', b'c', b'a', b'l', b'h', b'o', b's', b't', 0x00, 0x00, 0x01, 0x00, 0x01,
        ];
        let resp = dns.resolve_query(&query, None).await.unwrap().unwrap();
        assert_eq!(&resp[0..2], &[0x12, 0x34]);
        // QR flag set
        assert_eq!(resp[2] & 0x80, 0x80);
    }

    #[tokio::test]
    async fn prefixed_stream_behavior() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut client, server) = tokio::io::duplex(64);
        let prefix = b"HELLO_".to_vec();
        let mut prefixed = crate::outbound_transport::PrefixedStream::new(server, prefix);

        tokio::spawn(async move {
            let _ = client.write_all(b"WORLD").await;
        });

        let mut buf = vec![0u8; 11];
        prefixed.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"HELLO_WORLD");
    }
}
