use crate::client::{Stop, IP_PACKET_QUEUE};
const STREAM_BUFFER: usize = 64 * 1024;
use crate::io as transport;
use crate::stack::{tcp_socket, Packets};
use bytes::BytesMut;
use gotatun::packet::{Ip, Packet};
use smoltcp::{
    iface::{
        Config as InterfaceConfig, Interface, PollIngressSingleResult, PollResult, SocketHandle,
        SocketSet,
    },
    socket::tcp,
    time::Instant,
    wire::{HardwareAddress, IpCidr, IpEndpoint, Ipv4Packet, Ipv6Packet, UdpPacket},
};
use std::{
    collections::HashMap,
    future::poll_fn,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{atomic::AtomicBool, Arc},
    task::{Context, Poll},
    time::{Duration, Instant as Clock},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf},
    sync::{mpsc, watch, Mutex, Notify},
};
use xray_proxy::wireguard::{AllowedIp, KeyMaterial};

#[derive(Clone, Debug)]
pub struct ServerPeerConfig {
    pub public_key: KeyMaterial,
    pub preshared_key: Option<KeyMaterial>,
    pub endpoint: Option<SocketAddr>,
    pub allowed_ips: Vec<AllowedIp>,
    pub keepalive: u16,
    /// Xray's `peers[].email`, used as the inbound user of the peer's traffic.
    pub email: String,
    /// Xray's `peers[].level`, used for policy and per-user stats.
    pub level: u32,
}

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub secret_key: KeyMaterial,
    pub peers: Vec<ServerPeerConfig>,
    pub addresses: Vec<IpAddr>,
    pub listen_addr: SocketAddr,
    pub mtu: u16,
    pub reserved: [u8; 3],
}

pub struct IncomingTcpStream {
    pub stream: DuplexStream,
    pub src: SocketAddr,
    pub dst: SocketAddr,
}

pub struct IncomingUdpSession {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub first_packet: Vec<u8>,
    pub rx: mpsc::Receiver<Vec<u8>>,
    pub response_tx: mpsc::Sender<(SocketAddr, SocketAddr, Vec<u8>)>,
}

pub struct IcmpEchoReply {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub ident: u16,
    pub seq: u16,
    pub payload: Vec<u8>,
}

pub struct IncomingIcmpEcho {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub ident: u16,
    pub seq: u16,
    pub payload: Vec<u8>,
    reply_tx: mpsc::Sender<IcmpEchoReply>,
}

impl IncomingIcmpEcho {
    pub async fn reply(self, payload: Vec<u8>) {
        let _ = self
            .reply_tx
            .send(IcmpEchoReply {
                src: self.dst,
                dst: self.src,
                ident: self.ident,
                seq: self.seq,
                payload,
            })
            .await;
    }
}

pub struct Server {
    stop: Stop,
    tcp_rx: Arc<Mutex<mpsc::Receiver<IncomingTcpStream>>>,
    udp_rx: Arc<Mutex<mpsc::Receiver<IncomingUdpSession>>>,
    icmp_rx: Arc<Mutex<mpsc::Receiver<IncomingIcmpEcho>>>,
    forget: Forget,
    wake: Arc<Notify>,
}

/// Addresses whose flows the stack drops on its next pass, each with what
/// to run once they are gone.
type Forget = Arc<std::sync::Mutex<Vec<(IpAddr, Box<dyn FnOnce() + Send>)>>>;

impl Server {
    pub async fn start(config: ServerConfig) -> Result<Self, io::Error> {
        let stop = Stop::new();
        let wake = Arc::new(Notify::new());
        let outgoing = Arc::<transport::Outgoing>::default();
        let (ip_tx, from_engine) = mpsc::channel(IP_PACKET_QUEUE);
        let (to_engine, ip_rx) = mpsc::channel(IP_PACKET_QUEUE);

        let carrier = transport::Factory {
            ipv4: config.listen_addr.is_ipv4(),
            ipv6: config.listen_addr.is_ipv6(),
            protector: None,
            protection_failed: Arc::new(AtomicBool::new(false)),
            stop: stop.clone(),
            carrier: watch::channel(None).0,
            masks: None,
            reserved: (config.reserved != [0; 3]).then_some(config.reserved),
            amnezia: None,
            cps_counter: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            listen_addr: Some(config.listen_addr),
            outgoing: outgoing.clone(),
        };

        let peers = config.peers.iter().map(|p| {
            let mut peer = gotatun::device::Peer::new(x25519_dalek::PublicKey::from(
                *p.public_key.expose_bytes(),
            ));
            if let Some(ep) = p.endpoint {
                peer.endpoint = Some(ep);
            }
            peer.allowed_ips = p
                .allowed_ips
                .iter()
                .map(|ip| {
                    format!("{}/{}", ip.network(), ip.prefix_length())
                        .parse()
                        .expect("validated prefix")
                })
                .collect();
            peer.preshared_key = p
                .preshared_key
                .as_ref()
                .map(|k| gotatun::PresharedKey::new(k.expose_bytes()));
            peer.keepalive = (p.keepalive != 0).then_some(p.keepalive);
            peer
        });

        let mut limits = gotatun::device::DeviceLimits::mobile();
        limits.packet_reservations = 256;
        limits.io_queue_packets = 16;
        limits.pending_packets_per_peer = limits.pending_packets / config.peers.len().max(1);

        let mut device = gotatun::device::DeviceBuilder::new()
            .with_limits(limits)
            .with_private_key(x25519_dalek::StaticSecret::from(
                *config.secret_key.expose_bytes(),
            ))
            .with_peers(peers)
            .with_udp(carrier.clone())
            .with_ip_pair(
                transport::IpTx {
                    tx: ip_tx,
                    stop: stop.clone(),
                },
                transport::IpRx {
                    batch: Vec::with_capacity(IP_PACKET_QUEUE),
                    rx: ip_rx,
                    mtu: config.mtu,
                    stop: stop.clone(),
                    wake: wake.clone(),
                    outgoing: outgoing.clone(),
                },
            )
            .build()
            .await
            .map_err(|e| io::Error::other(format!("WireGuard device build failed: {e:?}")))?;

        let (tcp_tx, tcp_rx) = mpsc::channel(64);
        let (udp_tx, udp_rx) = mpsc::channel(64);
        let (udp_resp_tx, udp_resp_rx) = mpsc::channel(128);
        let (icmp_tx, icmp_rx) = mpsc::channel(128);
        let (icmp_resp_tx, icmp_resp_rx) = mpsc::channel(128);

        let stack = ServerStack::new(
            &config,
            to_engine,
            from_engine,
            tcp_tx,
            udp_tx,
            udp_resp_tx,
            udp_resp_rx,
            icmp_tx,
            icmp_resp_tx,
            icmp_resp_rx,
            stop.clone(),
            wake.clone(),
        );

        let dev_stop = stop.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = dev_stop.cancelled() => {}
                _ = device.wait() => {}
            }
            let _ = device.stop().await;
        });

        let forget = stack.forget.clone();
        let stack_stop = stop.clone();
        tokio::spawn(async move {
            stack.run(stack_stop).await;
        });

        Ok(Self {
            stop,
            tcp_rx: Arc::new(Mutex::new(tcp_rx)),
            udp_rx: Arc::new(Mutex::new(udp_rx)),
            icmp_rx: Arc::new(Mutex::new(icmp_rx)),
            forget,
            wake,
        })
    }

    pub async fn accept_tcp(&self) -> Option<IncomingTcpStream> {
        self.tcp_rx.lock().await.recv().await
    }

    pub async fn accept_udp(&self) -> Option<IncomingUdpSession> {
        self.udp_rx.lock().await.recv().await
    }

    pub async fn accept_icmp(&self) -> Option<IncomingIcmpEcho> {
        self.icmp_rx.lock().await.recv().await
    }

    pub fn start_raw(
        addresses: Vec<IpAddr>,
        mtu: u16,
        to_tunnel: mpsc::Sender<Packet<Ip>>,
        from_tunnel: mpsc::Receiver<Packet<Ip>>,
    ) -> Self {
        let stop = Stop::new();
        let wake = Arc::new(Notify::new());
        let (tcp_tx, tcp_rx) = mpsc::channel(64);
        let (udp_tx, udp_rx) = mpsc::channel(64);
        let (udp_resp_tx, udp_resp_rx) = mpsc::channel(128);
        let (icmp_tx, icmp_rx) = mpsc::channel(128);
        let (icmp_resp_tx, icmp_resp_rx) = mpsc::channel(128);

        let config = ServerConfig {
            secret_key: KeyMaterial::parse("EGs4lTSJPmgELx6YiJAmPR2meWi6bY+e9rTdCipSj10=").unwrap(),
            peers: vec![],
            addresses,
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            mtu,
            reserved: [0; 3],
        };

        let stack = ServerStack::new(
            &config,
            to_tunnel,
            from_tunnel,
            tcp_tx,
            udp_tx,
            udp_resp_tx,
            udp_resp_rx,
            icmp_tx,
            icmp_resp_tx,
            icmp_resp_rx,
            stop.clone(),
            wake.clone(),
        );

        let forget = stack.forget.clone();
        let stack_stop = stop.clone();
        tokio::spawn(async move {
            stack.run(stack_stop).await;
        });

        Self {
            stop,
            tcp_rx: Arc::new(Mutex::new(tcp_rx)),
            udp_rx: Arc::new(Mutex::new(udp_rx)),
            icmp_rx: Arc::new(Mutex::new(icmp_rx)),
            forget,
            wake,
        }
    }

    pub fn close(&self) {
        self.stop.close();
    }

    /// Drops every TCP flow and UDP session from `addr`, as Xray closes a
    /// tunnel's connections before its address can go to another one; `done`
    /// runs after that, so the address is reused only once nothing points at it.
    pub fn forget(&self, addr: IpAddr, done: impl FnOnce() + Send + 'static) {
        self.forget.lock().unwrap().push((addr, Box::new(done)));
        self.wake.notify_one();
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.close();
    }
}

enum PacketType {
    Tcp {
        src: SocketAddr,
        dst: SocketAddr,
        syn: bool,
        ack: bool,
    },
    Udp {
        src: SocketAddr,
        dst: SocketAddr,
        payload: Vec<u8>,
    },
    IcmpEcho {
        src: IpAddr,
        dst: IpAddr,
        ident: u16,
        seq: u16,
        payload: Vec<u8>,
    },
}

fn inspect_packet(buf: &[u8]) -> Option<PacketType> {
    if buf.is_empty() {
        return None;
    }
    let version = buf[0] >> 4;
    if version == 4 && buf.len() >= 20 {
        let ihl = ((buf[0] & 0x0f) as usize) * 4;
        if ihl < 20 || buf.len() < ihl {
            return None;
        }
        let proto = buf[9];
        let src_ip = IpAddr::V4(std::net::Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]));
        let dst_ip = IpAddr::V4(std::net::Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]));
        if proto == 6 && buf.len() >= ihl + 20 {
            let src_port = u16::from_be_bytes([buf[ihl], buf[ihl + 1]]);
            let dst_port = u16::from_be_bytes([buf[ihl + 2], buf[ihl + 3]]);
            let flags = buf[ihl + 13];
            return Some(PacketType::Tcp {
                src: SocketAddr::new(src_ip, src_port),
                dst: SocketAddr::new(dst_ip, dst_port),
                syn: flags & 0x02 != 0,
                ack: flags & 0x10 != 0,
            });
        } else if proto == 17 && buf.len() >= ihl + 8 {
            let src_port = u16::from_be_bytes([buf[ihl], buf[ihl + 1]]);
            let dst_port = u16::from_be_bytes([buf[ihl + 2], buf[ihl + 3]]);
            let len = u16::from_be_bytes([buf[ihl + 4], buf[ihl + 5]]) as usize;
            // A UDP length below its own 8-byte header is malformed; the kernel drops it too.
            if len < 8 {
                return None;
            }
            let end = (ihl + len).min(buf.len());
            let payload = buf[ihl + 8..end].to_vec();
            return Some(PacketType::Udp {
                src: SocketAddr::new(src_ip, src_port),
                dst: SocketAddr::new(dst_ip, dst_port),
                payload,
            });
        } else if proto == 1 && buf.len() >= ihl + 8 {
            let icmp_type = buf[ihl];
            let icmp_code = buf[ihl + 1];
            if icmp_type == 8 && icmp_code == 0 {
                let ident = u16::from_be_bytes([buf[ihl + 4], buf[ihl + 5]]);
                let seq = u16::from_be_bytes([buf[ihl + 6], buf[ihl + 7]]);
                let total_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
                let end = total_len.min(buf.len());
                if end >= ihl + 8 {
                    return Some(PacketType::IcmpEcho {
                        src: src_ip,
                        dst: dst_ip,
                        ident,
                        seq,
                        payload: buf[ihl + 8..end].to_vec(),
                    });
                }
            }
        }
    } else if version == 6 && buf.len() >= 40 {
        let next_hdr = buf[6];
        let src_ip = IpAddr::V6(std::net::Ipv6Addr::from(
            <[u8; 16]>::try_from(&buf[8..24]).unwrap(),
        ));
        let dst_ip = IpAddr::V6(std::net::Ipv6Addr::from(
            <[u8; 16]>::try_from(&buf[24..40]).unwrap(),
        ));
        let ihl = 40;
        if next_hdr == 6 && buf.len() >= ihl + 20 {
            let src_port = u16::from_be_bytes([buf[ihl], buf[ihl + 1]]);
            let dst_port = u16::from_be_bytes([buf[ihl + 2], buf[ihl + 3]]);
            let flags = buf[ihl + 13];
            return Some(PacketType::Tcp {
                src: SocketAddr::new(src_ip, src_port),
                dst: SocketAddr::new(dst_ip, dst_port),
                syn: flags & 0x02 != 0,
                ack: flags & 0x10 != 0,
            });
        } else if next_hdr == 17 && buf.len() >= ihl + 8 {
            let src_port = u16::from_be_bytes([buf[ihl], buf[ihl + 1]]);
            let dst_port = u16::from_be_bytes([buf[ihl + 2], buf[ihl + 3]]);
            let len = u16::from_be_bytes([buf[ihl + 4], buf[ihl + 5]]) as usize;
            // A UDP length below its own 8-byte header is malformed; the kernel drops it too.
            if len < 8 {
                return None;
            }
            let end = (ihl + len).min(buf.len());
            let payload = buf[ihl + 8..end].to_vec();
            return Some(PacketType::Udp {
                src: SocketAddr::new(src_ip, src_port),
                dst: SocketAddr::new(dst_ip, dst_port),
                payload,
            });
        } else if next_hdr == 58 && buf.len() >= ihl + 8 {
            let icmp_type = buf[ihl];
            let icmp_code = buf[ihl + 1];
            if icmp_type == 128 && icmp_code == 0 {
                let ident = u16::from_be_bytes([buf[ihl + 4], buf[ihl + 5]]);
                let seq = u16::from_be_bytes([buf[ihl + 6], buf[ihl + 7]]);
                let payload_len = u16::from_be_bytes([buf[4], buf[5]]) as usize;
                let end = (40 + payload_len).min(buf.len());
                if end >= ihl + 8 {
                    return Some(PacketType::IcmpEcho {
                        src: src_ip,
                        dst: dst_ip,
                        ident,
                        seq,
                        payload: buf[ihl + 8..end].to_vec(),
                    });
                }
            }
        }
    }
    None
}

struct ServerTcpFlow {
    handle: SocketHandle,
    bridge: DuplexStream,
    src: SocketAddr,
    dst: SocketAddr,
    write_eof: bool,
    read_eof: bool,
}

struct ServerStack {
    interface: Interface,
    device: Packets,
    sockets: SocketSet<'static>,
    flows: HashMap<u64, ServerTcpFlow>,
    udp_sessions: HashMap<(SocketAddr, SocketAddr), mpsc::Sender<Vec<u8>>>,
    incoming: mpsc::Receiver<Packet<Ip>>,
    tcp_tx: mpsc::Sender<IncomingTcpStream>,
    udp_tx: mpsc::Sender<IncomingUdpSession>,
    udp_resp_tx: mpsc::Sender<(SocketAddr, SocketAddr, Vec<u8>)>,
    udp_resp_rx: mpsc::Receiver<(SocketAddr, SocketAddr, Vec<u8>)>,
    icmp_tx: mpsc::Sender<IncomingIcmpEcho>,
    icmp_resp_tx: mpsc::Sender<IcmpEchoReply>,
    icmp_resp_rx: mpsc::Receiver<IcmpEchoReply>,
    configured_addrs: Vec<IpAddr>,
    stop: Stop,
    wake: Arc<Notify>,
    start: Clock,
    next_id: u64,
    forget: Forget,
}

impl ServerStack {
    #[allow(clippy::too_many_arguments)]
    fn new(
        config: &ServerConfig,
        tx: mpsc::Sender<Packet<Ip>>,
        incoming: mpsc::Receiver<Packet<Ip>>,
        tcp_tx: mpsc::Sender<IncomingTcpStream>,
        udp_tx: mpsc::Sender<IncomingUdpSession>,
        udp_resp_tx: mpsc::Sender<(SocketAddr, SocketAddr, Vec<u8>)>,
        udp_resp_rx: mpsc::Receiver<(SocketAddr, SocketAddr, Vec<u8>)>,
        icmp_tx: mpsc::Sender<IncomingIcmpEcho>,
        icmp_resp_tx: mpsc::Sender<IcmpEchoReply>,
        icmp_resp_rx: mpsc::Receiver<IcmpEchoReply>,
        stop: Stop,
        wake: Arc<Notify>,
    ) -> Self {
        let mut device = Packets {
            tx,
            rx: None,
            mtu: usize::from(config.mtu),
        };
        let mut options = InterfaceConfig::new(HardwareAddress::Ip);
        options.random_seed = rand::random();
        let mut interface = Interface::new(options, &mut device, Instant::ZERO);
        interface.set_round_robin_egress(true);
        interface.set_tcp_egress_burst(32);
        interface.set_any_ip(true);
        interface.update_ip_addrs(|ips| {
            for address in &config.addresses {
                ips.push(IpCidr::new(
                    (*address).into(),
                    if address.is_ipv4() { 32 } else { 128 },
                ))
                .expect("configured address fits");
            }
        });
        for address in &config.addresses {
            match address {
                IpAddr::V4(ip) => {
                    let _ = interface.routes_mut().add_default_ipv4_route(*ip);
                }
                IpAddr::V6(ip) => {
                    let _ = interface.routes_mut().add_default_ipv6_route(*ip);
                }
            }
        }
        Self {
            interface,
            device,
            sockets: SocketSet::new(vec![]),
            flows: HashMap::new(),
            udp_sessions: HashMap::new(),
            incoming,
            tcp_tx,
            udp_tx,
            udp_resp_tx,
            udp_resp_rx,
            icmp_tx,
            icmp_resp_tx,
            icmp_resp_rx,
            configured_addrs: config.addresses.clone(),
            stop,
            wake,
            start: Clock::now(),
            next_id: 1,
            forget: Forget::default(),
        }
    }

    fn now(&self) -> Instant {
        Instant::from_millis(self.start.elapsed().as_millis() as i64)
    }

    async fn run(mut self, stop: Stop) {
        loop {
            let delay = self
                .interface
                .poll_delay(self.now(), &self.sockets)
                .map(|d| Duration::from_millis(d.total_millis().max(1)))
                .unwrap_or(Duration::from_millis(50))
                .min(Duration::from_millis(50));
            let wake = self.wake.clone();
            tokio::select! { biased;
                _ = stop.cancelled() => return,
                result = poll_fn(|cx| self.drive(cx)) => if !result { return; },
                _ = wake.notified() => {},
                _ = tokio::time::sleep(delay) => {},
            }
            tokio::task::yield_now().await;
        }
    }

    fn drive(&mut self, cx: &mut Context<'_>) -> Poll<bool> {
        if self.device.tx.is_closed() || self.stop.is_closed() {
            return Poll::Ready(false);
        }
        let mut progress = false;

        let forgotten = std::mem::take(&mut *self.forget.lock().unwrap());
        for (addr, done) in forgotten {
            let gone: Vec<u64> = self
                .flows
                .iter()
                .filter(|(_, flow)| flow.src.ip() == addr)
                .map(|(id, _)| *id)
                .collect();
            for id in gone {
                if let Some(flow) = self.flows.remove(&id) {
                    self.sockets.get_mut::<tcp::Socket>(flow.handle).abort();
                    self.sockets.remove(flow.handle);
                }
            }
            self.udp_sessions.retain(|(src, _), _| src.ip() != addr);
            done();
            progress = true;
        }

        // 1. Drain UDP responses
        while let Poll::Ready(Some((from, to, payload))) = self.udp_resp_rx.poll_recv(cx) {
            // A late answer for a session already dropped must not reach whoever holds
            // its address now.
            if !self.udp_sessions.contains_key(&(to, from)) {
                continue;
            }
            self.send_udp_packet(from, to, &payload);
            progress = true;
        }
        while let Poll::Ready(Some(reply)) = self.icmp_resp_rx.poll_recv(cx) {
            self.send_icmp_echo_reply(&reply);
            progress = true;
        }

        // 2. Process incoming packets from gotatun
        for _ in 0..IP_PACKET_QUEUE {
            if self.device.rx.is_none() {
                match self.incoming.poll_recv(cx) {
                    Poll::Ready(Some(packet)) => {
                        let bytes_pkt = packet.into_bytes();
                        let parsed = inspect_packet(&bytes_pkt);
                        match parsed {
                            Some(PacketType::IcmpEcho {
                                src,
                                dst,
                                ident,
                                seq,
                                payload,
                            }) => {
                                if self.configured_addrs.contains(&dst) {
                                    self.send_icmp_echo_reply(&IcmpEchoReply {
                                        src: dst,
                                        dst: src,
                                        ident,
                                        seq,
                                        payload,
                                    });
                                } else {
                                    let _ = self.icmp_tx.try_send(IncomingIcmpEcho {
                                        src,
                                        dst,
                                        ident,
                                        seq,
                                        payload,
                                        reply_tx: self.icmp_resp_tx.clone(),
                                    });
                                }
                                progress = true;
                                continue;
                            }
                            Some(PacketType::Udp { src, dst, payload }) => {
                                let mut clean = false;
                                if let Some(tx) = self.udp_sessions.get(&(src, dst)) {
                                    // A full session drops the datagram; only a
                                    // finished one is replaced.
                                    if let Err(mpsc::error::TrySendError::Closed(_)) =
                                        tx.try_send(payload.clone())
                                    {
                                        clean = true;
                                    }
                                } else {
                                    clean = true;
                                }
                                if clean {
                                    // Finished sessions leave closed senders behind.
                                    if self.udp_sessions.len() % 256 == 255 {
                                        self.udp_sessions.retain(|_, tx| !tx.is_closed());
                                    }
                                    let (tx, rx) = mpsc::channel(128);
                                    self.udp_sessions.insert((src, dst), tx);
                                    let _ = self.udp_tx.try_send(IncomingUdpSession {
                                        src,
                                        dst,
                                        first_packet: payload,
                                        rx,
                                        response_tx: self.udp_resp_tx.clone(),
                                    });
                                }
                                progress = true;
                                continue;
                            }
                            Some(PacketType::Tcp {
                                src,
                                dst,
                                syn: true,
                                ack: false,
                            }) => {
                                if !self.flows.values().any(|f| f.src == src && f.dst == dst) {
                                    let (bridge_app, bridge_stack) =
                                        tokio::io::duplex(STREAM_BUFFER);
                                    let mut socket = tcp_socket(
                                        tcp::SocketBuffer::new(vec![0; 1024 * 1024]),
                                        tcp::SocketBuffer::new(vec![0; 1024 * 1024]),
                                        None,
                                    );
                                    let _ = socket.set_receive_window_limit(1024 * 1024);
                                    if socket
                                        .listen(IpEndpoint::new(dst.ip().into(), dst.port()))
                                        .is_ok()
                                    {
                                        let handle = self.sockets.add(socket);
                                        let id = self.next_id;
                                        self.next_id += 1;
                                        self.flows.insert(
                                            id,
                                            ServerTcpFlow {
                                                handle,
                                                bridge: bridge_stack,
                                                src,
                                                dst,
                                                write_eof: false,
                                                read_eof: false,
                                            },
                                        );
                                        if self
                                            .tcp_tx
                                            .try_send(IncomingTcpStream {
                                                stream: bridge_app,
                                                src,
                                                dst,
                                            })
                                            .is_err()
                                        {
                                            // Accept queue full: drop the flow instead of
                                            // leaving an established socket nobody serves.
                                            self.flows.remove(&id);
                                            self.sockets.remove(handle);
                                        }
                                    }
                                }
                                if let Ok(pkt) = bytes_pkt.try_into_ip() {
                                    self.device.rx = Some(pkt);
                                }
                                progress = true;
                            }
                            _ => {
                                if let Ok(pkt) = bytes_pkt.try_into_ip() {
                                    self.device.rx = Some(pkt);
                                }
                                progress = true;
                            }
                        }
                    }
                    Poll::Ready(None) => return Poll::Ready(false),
                    Poll::Pending => break,
                }
            }

            let now = self.now();
            progress |=
                self.interface
                    .poll_ingress_single(now, &mut self.device, &mut self.sockets)
                    != PollIngressSingleResult::None;
            if self.device.rx.is_some() || self.incoming.is_empty() {
                break;
            }
        }

        // 3. Drive TCP flows
        let mut removed = Vec::new();
        for (&id, flow) in &mut self.flows {
            let socket = self.sockets.get_mut::<tcp::Socket>(flow.handle);
            if socket.state() == tcp::State::Closed {
                removed.push(id);
                continue;
            }
            if socket.state() != tcp::State::Established && socket.state() != tcp::State::CloseWait
            {
                continue;
            }

            if !flow.write_eof && socket.can_send() {
                let read = socket.send(|bytes| {
                    let mut buf = ReadBuf::new(bytes);
                    let result = Pin::new(&mut flow.bridge).poll_read(cx, &mut buf);
                    let n = buf.filled().len();
                    (n, result.map_ok(|()| n))
                });
                match read {
                    Ok(Poll::Ready(Ok(0))) => {
                        flow.write_eof = true;
                        socket.close();
                        progress = true;
                    }
                    Ok(Poll::Ready(Ok(_))) => {
                        progress = true;
                    }
                    Ok(Poll::Ready(Err(_))) | Err(_) => {
                        socket.abort();
                        removed.push(id);
                        continue;
                    }
                    Ok(Poll::Pending) => {}
                }
            }

            let mut failed = false;
            if socket.can_recv() && socket.recv_queue() != 0 {
                let _ = socket.recv(|bytes| {
                    if bytes.is_empty() {
                        return (0, ());
                    }
                    match Pin::new(&mut flow.bridge).poll_write(cx, bytes) {
                        Poll::Ready(Ok(n)) if n != 0 => {
                            progress = true;
                            (n, ())
                        }
                        Poll::Ready(_) => {
                            failed = true;
                            (0, ())
                        }
                        Poll::Pending => (0, ()),
                    }
                });
            }
            if failed {
                socket.abort();
                removed.push(id);
                continue;
            }

            if !flow.read_eof
                && !socket.may_recv()
                && Pin::new(&mut flow.bridge).poll_shutdown(cx).is_ready()
            {
                flow.read_eof = true;
                progress = true;
            }
        }

        let now = self.now();
        let poll_res = self
            .interface
            .poll(now, &mut self.device, &mut self.sockets);
        if poll_res != PollResult::None {
            progress = true;
        }

        for id in removed {
            if let Some(flow) = self.flows.remove(&id) {
                self.sockets.remove(flow.handle);
                progress = true;
            }
        }

        if progress {
            Poll::Ready(true)
        } else {
            Poll::Pending
        }
    }

    fn send_udp_packet(&mut self, from: SocketAddr, to: SocketAddr, payload: &[u8]) {
        let mut buf = vec![0u8; 40 + 8 + payload.len()];
        match (from.ip(), to.ip()) {
            (IpAddr::V4(src_v4), IpAddr::V4(dst_v4)) => {
                let total_len = 20 + 8 + payload.len();
                if total_len > 65535 {
                    return;
                }
                let mut ip_packet = Ipv4Packet::new_unchecked(&mut buf[..total_len]);
                ip_packet.set_version(4);
                ip_packet.set_header_len(20);
                ip_packet.set_total_len(total_len as u16);
                ip_packet.set_next_header(smoltcp::wire::IpProtocol::Udp);
                ip_packet.set_hop_limit(64);
                ip_packet.set_src_addr(src_v4);
                ip_packet.set_dst_addr(dst_v4);
                ip_packet.fill_checksum();

                let mut udp_packet = UdpPacket::new_unchecked(&mut buf[20..total_len]);
                udp_packet.set_src_port(from.port());
                udp_packet.set_dst_port(to.port());
                udp_packet.set_len((8 + payload.len()) as u16);
                udp_packet.payload_mut().copy_from_slice(payload);
                udp_packet.fill_checksum(&src_v4.into(), &dst_v4.into());

                let bytes = BytesMut::from(&buf[..total_len]);
                if let Ok(packet) = Packet::from_bytes(bytes).try_into_ip() {
                    let _ = self.device.tx.try_send(packet);
                }
            }
            (IpAddr::V6(src_v6), IpAddr::V6(dst_v6)) => {
                let total_len = 40 + 8 + payload.len();
                if total_len > 65535 {
                    return;
                }
                let mut ip_packet = Ipv6Packet::new_unchecked(&mut buf[..total_len]);
                ip_packet.set_version(6);
                ip_packet.set_payload_len((8 + payload.len()) as u16);
                ip_packet.set_next_header(smoltcp::wire::IpProtocol::Udp);
                ip_packet.set_hop_limit(64);
                ip_packet.set_src_addr(src_v6);
                ip_packet.set_dst_addr(dst_v6);

                let mut udp_packet = UdpPacket::new_unchecked(&mut buf[40..total_len]);
                udp_packet.set_src_port(from.port());
                udp_packet.set_dst_port(to.port());
                udp_packet.set_len((8 + payload.len()) as u16);
                udp_packet.payload_mut().copy_from_slice(payload);
                udp_packet.fill_checksum(&src_v6.into(), &dst_v6.into());

                let bytes = BytesMut::from(&buf[..total_len]);
                if let Ok(packet) = Packet::from_bytes(bytes).try_into_ip() {
                    let _ = self.device.tx.try_send(packet);
                }
            }
            _ => {}
        }
    }

    fn send_icmp_echo_reply(&mut self, reply: &IcmpEchoReply) {
        if let Some(buf) = build_icmp_echo_reply(reply) {
            if let Ok(packet) = Packet::from_bytes(BytesMut::from(&buf[..])).try_into_ip() {
                let _ = self.device.tx.try_send(packet);
            }
        }
    }
}

fn internet_checksum(mut sum: u32, data: &[u8]) -> u16 {
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([c[0], c[1]])));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum = sum.wrapping_add(u32::from(last) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_icmp_echo_reply(reply: &IcmpEchoReply) -> Option<Vec<u8>> {
    match (reply.src, reply.dst) {
        (IpAddr::V4(src_v4), IpAddr::V4(dst_v4)) => {
            let icmp_len = 8usize.checked_add(reply.payload.len())?;
            let total_len = 20usize.checked_add(icmp_len)?;
            if total_len > u16::MAX as usize {
                return None;
            }
            let mut buf = vec![0u8; total_len];
            let mut ip = Ipv4Packet::new_unchecked(&mut buf[..total_len]);
            ip.set_version(4);
            ip.set_header_len(20);
            ip.set_total_len(total_len as u16);
            ip.set_next_header(smoltcp::wire::IpProtocol::Icmp);
            ip.set_hop_limit(64);
            ip.set_src_addr(src_v4);
            ip.set_dst_addr(dst_v4);
            ip.fill_checksum();

            buf[20] = 0; // Echo Reply
            buf[21] = 0; // Code 0
            buf[24..26].copy_from_slice(&reply.ident.to_be_bytes());
            buf[26..28].copy_from_slice(&reply.seq.to_be_bytes());
            buf[28..].copy_from_slice(&reply.payload);
            let csum = internet_checksum(0, &buf[20..]);
            buf[22..24].copy_from_slice(&csum.to_be_bytes());
            Some(buf)
        }
        (IpAddr::V6(src_v6), IpAddr::V6(dst_v6)) => {
            let icmp_len = 8usize.checked_add(reply.payload.len())?;
            let total_len = 40usize.checked_add(icmp_len)?;
            if icmp_len > u16::MAX as usize {
                return None;
            }
            let mut buf = vec![0u8; total_len];
            let mut ip = Ipv6Packet::new_unchecked(&mut buf[..total_len]);
            ip.set_version(6);
            ip.set_payload_len(icmp_len as u16);
            ip.set_next_header(smoltcp::wire::IpProtocol::Icmpv6);
            ip.set_hop_limit(64);
            ip.set_src_addr(src_v6);
            ip.set_dst_addr(dst_v6);

            buf[40] = 129; // ICMPv6 Echo Reply
            buf[41] = 0;
            buf[44..46].copy_from_slice(&reply.ident.to_be_bytes());
            buf[46..48].copy_from_slice(&reply.seq.to_be_bytes());
            buf[48..].copy_from_slice(&reply.payload);

            let mut pseudo = 0u32;
            for b in src_v6.octets().chunks_exact(2) {
                pseudo += u32::from(u16::from_be_bytes([b[0], b[1]]));
            }
            for b in dst_v6.octets().chunks_exact(2) {
                pseudo += u32::from(u16::from_be_bytes([b[0], b[1]]));
            }
            pseudo += icmp_len as u32;
            pseudo += 58u32;
            let csum = internet_checksum(pseudo, &buf[40..]);
            buf[42..44].copy_from_slice(&csum.to_be_bytes());
            Some(buf)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::wire::{IpProtocol, Ipv4Packet, TcpPacket, TcpSeqNumber};

    #[tokio::test]
    async fn test_server_tcp_syn_ack() {
        let (tx, mut rx) = mpsc::channel(16);
        let (incoming_tx, incoming_rx) = mpsc::channel(16);
        let (tcp_tx, mut tcp_rx) = mpsc::channel(16);
        let (udp_tx, _udp_rx) = mpsc::channel(16);
        let (udp_resp_tx, udp_resp_rx) = mpsc::channel(16);
        let (icmp_tx, _icmp_rx) = mpsc::channel(16);
        let (icmp_resp_tx, icmp_resp_rx) = mpsc::channel(16);
        let stop = Stop::new();
        let wake = Arc::new(Notify::new());

        let cfg = ServerConfig {
            secret_key: KeyMaterial::parse("EGs4lTSJPmgELx6YiJAmPR2meWi6bY+e9rTdCipSj10=").unwrap(),
            peers: vec![],
            addresses: vec!["10.0.0.1".parse().unwrap()],
            listen_addr: "127.0.0.1:51820".parse().unwrap(),
            mtu: 1420,
            reserved: [0; 3],
        };

        let mut stack = ServerStack::new(
            &cfg,
            tx,
            incoming_rx,
            tcp_tx,
            udp_tx,
            udp_resp_tx,
            udp_resp_rx,
            icmp_tx,
            icmp_resp_tx,
            icmp_resp_rx,
            stop,
            wake,
        );

        let mut buf = [0u8; 40];
        let mut ip = Ipv4Packet::new_unchecked(&mut buf[..40]);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len(40);
        ip.set_next_header(IpProtocol::Tcp);
        ip.set_hop_limit(64);
        ip.set_src_addr("10.0.0.2".parse().unwrap());
        ip.set_dst_addr("127.0.0.1".parse().unwrap());
        ip.fill_checksum();

        let mut tcp = TcpPacket::new_unchecked(&mut buf[20..40]);
        tcp.set_src_port(12345);
        tcp.set_dst_port(80);
        tcp.set_seq_number(TcpSeqNumber(100));
        tcp.set_ack_number(TcpSeqNumber(0));
        tcp.set_header_len(20);
        tcp.set_syn(true);
        tcp.set_window_len(65535);
        tcp.fill_checksum(&"10.0.0.2".parse().unwrap(), &"127.0.0.1".parse().unwrap());

        let pkt = Packet::from_bytes(BytesMut::from(&buf[..]))
            .try_into_ip()
            .unwrap();
        incoming_tx.send(pkt).await.unwrap();

        let progressed = poll_fn(|cx| stack.drive(cx)).await;
        assert!(progressed);

        let inc = tcp_rx.try_recv();
        assert!(inc.is_ok());

        let out = rx.try_recv();
        assert!(out.is_ok());
        let out_pkt = out.unwrap();
        let out_bytes = out_pkt.into_bytes();
        let out_ip = Ipv4Packet::new_checked(&out_bytes[..]).unwrap();
        let out_tcp = TcpPacket::new_checked(out_ip.payload()).unwrap();
        assert!(out_tcp.syn());
        assert!(out_tcp.ack());
        assert_eq!(out_tcp.src_port(), 80);
        assert_eq!(out_tcp.dst_port(), 12345);
        assert!(out_ip.verify_checksum());
        assert!(out_tcp.verify_checksum(&out_ip.src_addr().into(), &out_ip.dst_addr().into()));
    }

    #[tokio::test]
    async fn icmp_echo_replies_locally_only_for_server_ip_and_forwards_remote() {
        let (tx, mut rx) = mpsc::channel(16);
        let (incoming_tx, incoming_rx) = mpsc::channel(16);
        let (tcp_tx, _tcp_rx) = mpsc::channel(16);
        let (udp_tx, _udp_rx) = mpsc::channel(16);
        let (udp_resp_tx, udp_resp_rx) = mpsc::channel(16);
        let (icmp_tx, mut icmp_rx) = mpsc::channel(16);
        let (icmp_resp_tx, icmp_resp_rx) = mpsc::channel(16);
        let cfg = ServerConfig {
            secret_key: KeyMaterial::parse("EGs4lTSJPmgELx6YiJAmPR2meWi6bY+e9rTdCipSj10=").unwrap(),
            peers: vec![],
            addresses: vec!["10.0.0.1".parse().unwrap(), "fd00::1".parse().unwrap()],
            listen_addr: "127.0.0.1:51820".parse().unwrap(),
            mtu: 1420,
            reserved: [0; 3],
        };
        let mut stack = ServerStack::new(
            &cfg,
            tx,
            incoming_rx,
            tcp_tx,
            udp_tx,
            udp_resp_tx,
            udp_resp_rx,
            icmp_tx,
            icmp_resp_tx,
            icmp_resp_rx,
            Stop::new(),
            Arc::new(Notify::new()),
        );

        let make_echo_v4 = |dst: &str, ident: u16, seq: u16| {
            let mut buf = [0u8; 32];
            let mut ip = Ipv4Packet::new_unchecked(&mut buf[..]);
            ip.set_version(4);
            ip.set_header_len(20);
            ip.set_total_len(32);
            ip.set_next_header(IpProtocol::Icmp);
            ip.set_hop_limit(64);
            ip.set_src_addr("10.0.0.2".parse().unwrap());
            ip.set_dst_addr(dst.parse().unwrap());
            ip.fill_checksum();
            buf[20] = 8;
            buf[24..26].copy_from_slice(&ident.to_be_bytes());
            buf[26..28].copy_from_slice(&seq.to_be_bytes());
            buf[28..32].copy_from_slice(b"ping");
            let csum = internet_checksum(0, &buf[20..]);
            buf[22..24].copy_from_slice(&csum.to_be_bytes());
            Packet::from_bytes(BytesMut::from(&buf[..]))
                .try_into_ip()
                .unwrap()
        };

        // 1. Pinging the server's own IP gets an immediate local reply.
        incoming_tx
            .send(make_echo_v4("10.0.0.1", 7, 1))
            .await
            .unwrap();
        let _ = poll_fn(|cx| stack.drive(cx)).await;
        let out = rx.try_recv().expect("local echo reply");
        let b = out.into_bytes();
        let ip = Ipv4Packet::new_checked(&b[..]).unwrap();
        assert!(ip.verify_checksum());
        assert_eq!(ip.payload()[0], 0); // Echo Reply
        assert_eq!(internet_checksum(0, ip.payload()), 0);
        assert!(icmp_rx.try_recv().is_err());

        // 2. Pinging a remote IP produces NO fake reply until handler replies.
        incoming_tx
            .send(make_echo_v4("198.51.100.42", 9, 2))
            .await
            .unwrap();
        let _ = poll_fn(|cx| stack.drive(cx)).await;
        assert!(rx.try_recv().is_err());
        let inc = icmp_rx.try_recv().expect("forwarded remote icmp echo");
        assert_eq!(inc.dst, "198.51.100.42".parse::<IpAddr>().unwrap());
        assert_eq!((inc.ident, inc.seq), (9, 2));
        inc.reply(b"ping".to_vec()).await;
        let _ = poll_fn(|cx| stack.drive(cx)).await;
        let out2 = rx.try_recv().expect("forwarded echo reply");
        let b2 = out2.into_bytes();
        let ip2 = Ipv4Packet::new_checked(&b2[..]).unwrap();
        assert!(ip2.verify_checksum());
        assert_eq!(
            ip2.src_addr(),
            "198.51.100.42".parse::<std::net::Ipv4Addr>().unwrap()
        );
        assert_eq!(ip2.payload()[0], 0);
        assert_eq!(internet_checksum(0, ip2.payload()), 0);
    }

    #[test]
    fn icmpv6_echo_request_and_reply_round_trip() {
        let mut req = vec![0u8; 52];
        let mut ip = Ipv6Packet::new_unchecked(&mut req[..]);
        ip.set_version(6);
        ip.set_payload_len(12);
        ip.set_next_header(IpProtocol::Icmpv6);
        ip.set_hop_limit(64);
        ip.set_src_addr("2001:db8::1".parse().unwrap());
        ip.set_dst_addr("2001:db8::2".parse().unwrap());
        req[40] = 128;
        req[44..46].copy_from_slice(&42u16.to_be_bytes());
        req[46..48].copy_from_slice(&3u16.to_be_bytes());
        req[48..52].copy_from_slice(b"test");

        let parsed = inspect_packet(&req).expect("parsed icmpv6 echo");
        let PacketType::IcmpEcho {
            src,
            dst,
            ident,
            seq,
            payload,
        } = parsed
        else {
            panic!("expected IcmpEcho");
        };
        assert_eq!((ident, seq), (42, 3));
        assert_eq!(payload, b"test");

        let reply_bytes = build_icmp_echo_reply(&IcmpEchoReply {
            src: dst,
            dst: src,
            ident,
            seq,
            payload,
        })
        .expect("icmpv6 reply");
        assert_eq!(reply_bytes[40], 129);
        let reply_ip = Ipv6Packet::new_checked(&reply_bytes[..]).unwrap();
        let src_v6 = reply_ip.src_addr();
        let dst_v6 = reply_ip.dst_addr();
        let mut pseudo = 0u32;
        for c in src_v6.octets().chunks_exact(2) {
            pseudo += u32::from(u16::from_be_bytes([c[0], c[1]]));
        }
        for c in dst_v6.octets().chunks_exact(2) {
            pseudo += u32::from(u16::from_be_bytes([c[0], c[1]]));
        }
        pseudo += 12 + 58;
        assert_eq!(internet_checksum(pseudo, reply_ip.payload()), 0);
    }
}
