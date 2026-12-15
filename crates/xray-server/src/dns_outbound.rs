//! DNS outbound for intercepting, filtering, and forwarding DNS queries.

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use xray_config::{Network, RoutingRule};

use crate::outbound::Stream;
use crate::vless::{resolve, Host};

const LOCAL_RESOLVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const STUB_TAG: &str = "__dns_rule__";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsRuleAction {
    Direct,
    Drop,
    Return,
    Hijack,
}

#[derive(Clone)]
pub struct DnsRule {
    pub action: DnsRuleAction,
    pub q_types: Vec<(u16, u16)>,
    pub domain: Option<RoutingRule>,
    pub rcode: u16,
}

impl DnsRule {
    fn matches(&self, qtype: u16, normalized_domain: &str) -> bool {
        if !self.q_types.is_empty()
            && !self
                .q_types
                .iter()
                .any(|&(lo, hi)| qtype >= lo && qtype <= hi)
        {
            return false;
        }
        match &self.domain {
            Some(matcher) => matcher.matches_domain(Some(normalized_domain)),
            None => true,
        }
    }
}

/// DNS over TCP: a two-byte length prefix in each direction (RFC 1035 §4.2.2).
async fn dns_tcp_query(
    upstream: SocketAddr,
    query: &[u8],
    sockopt: Option<&crate::config::SockoptSettings>,
) -> io::Result<Vec<u8>> {
    let len = u16::try_from(query.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "DNS query too large"))?;
    let exchange = async {
        let socket = if upstream.is_ipv4() {
            tokio::net::TcpSocket::new_v4()?
        } else {
            tokio::net::TcpSocket::new_v6()?
        };
        let mut stream = crate::sockopt::connect(socket, upstream, sockopt).await?;
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(query).await?;
        let len = stream.read_u16().await?;
        let mut response = vec![0u8; usize::from(len)];
        stream.read_exact(&mut response).await?;
        io::Result::Ok(response)
    };
    tokio::time::timeout(std::time::Duration::from_secs(3), exchange)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS upstream query timed out"))?
}

#[derive(Clone)]
pub struct DnsOutbound {
    pub tag: String,
    pub address: Option<Host>,
    pub port: Option<u16>,
    pub network: Option<Network>,
    pub rules: Vec<DnsRule>,
    pub sockopt: Option<Arc<crate::config::SockoptSettings>>,
}

impl fmt::Debug for DnsOutbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsOutbound")
            .field("tag", &self.tag)
            .field("address", &self.address)
            .field("port", &self.port)
            .field("network", &self.network)
            .field("rules_count", &self.rules.len())
            .finish()
    }
}

fn parse_qtype_token(part: &str) -> Result<(u16, u16), String> {
    let part = part.trim();
    if let Some((start, end)) = part.split_once('-') {
        let lo = start
            .trim()
            .parse::<u16>()
            .map_err(|e| format!("invalid qType {start:?}: {e}"))?;
        let hi = end
            .trim()
            .parse::<u16>()
            .map_err(|e| format!("invalid qType {end:?}: {e}"))?;
        if lo > hi {
            return Err(format!("qType range start {lo} exceeds end {hi}"));
        }
        Ok((lo, hi))
    } else {
        let q = part
            .parse::<u16>()
            .map_err(|e| format!("invalid qType {part:?}: {e}"))?;
        Ok((q, q))
    }
}

fn parse_qtypes(val: &Value, context: &str) -> Result<Vec<(u16, u16)>, String> {
    let mut ranges = Vec::new();
    match val {
        Value::Null => {}
        Value::Number(n) => {
            let q = n
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .ok_or_else(|| format!("{context}: invalid qType number {n}"))?;
            ranges.push((q, q));
        }
        Value::String(s) => {
            for part in s.split(',') {
                let part = part.trim();
                if !part.is_empty() {
                    ranges.push(parse_qtype_token(part).map_err(|e| format!("{context}: {e}"))?);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                match item {
                    Value::Number(n) => {
                        let q = n
                            .as_u64()
                            .and_then(|v| u16::try_from(v).ok())
                            .ok_or_else(|| format!("{context}: invalid qType number {n}"))?;
                        ranges.push((q, q));
                    }
                    Value::String(s) => {
                        for part in s.split(',') {
                            let part = part.trim();
                            if !part.is_empty() {
                                ranges.push(
                                    parse_qtype_token(part)
                                        .map_err(|e| format!("{context}: {e}"))?,
                                );
                            }
                        }
                    }
                    other => return Err(format!("{context}: unexpected qType entry {other:?}")),
                }
            }
        }
        other => return Err(format!("{context}: unexpected qType value {other:?}")),
    }
    Ok(ranges)
}

fn parse_domains(
    val: &Value,
    asset_dirs: &[PathBuf],
    context: &str,
) -> Result<Option<RoutingRule>, String> {
    let domains: Vec<String> = match val {
        Value::Null => return Ok(None),
        Value::String(s) => {
            if s.is_empty() {
                return Ok(None);
            }
            vec![s.clone()]
        }
        Value::Array(items) => {
            let mut list = Vec::with_capacity(items.len());
            for item in items {
                let s = item
                    .as_str()
                    .ok_or_else(|| format!("{context}: domain entry must be a string"))?;
                if !s.is_empty() {
                    list.push(s.to_owned());
                }
            }
            if list.is_empty() {
                return Ok(None);
            }
            list
        }
        other => return Err(format!("{context}: unexpected domain value {other:?}")),
    };

    let synth = json!({
        "outbounds": [{"tag": STUB_TAG, "protocol": "freedom"}],
        "routing": {
            "rules": [{
                "type": "field",
                "outboundTag": STUB_TAG,
                "domain": domains
            }]
        }
    });
    let parsed = xray_config::parse_xray_json_with_geodata_dirs(&synth.to_string(), asset_dirs)
        .map_err(|e| {
            let messages: Vec<String> = e.diagnostics.iter().map(|d| format!("{d:?}")).collect();
            format!("{context}: invalid domain rule: {}", messages.join("; "))
        })?;
    Ok(parsed.config.routing.rules.into_iter().next())
}

fn build_legacy_policy(tag: &str, settings: &Value) -> Result<Vec<DnsRule>, String> {
    let mode = match settings.get("nonIPQuery") {
        None | Some(Value::Null) => "reject",
        Some(Value::String(s)) => {
            if s.is_empty() {
                "reject"
            } else {
                s.as_str()
            }
        }
        Some(other) => {
            return Err(format!(
                "dns outbound {tag:?}: nonIPQuery must be a string, got {other:?}"
            ))
        }
    };

    match mode {
        "reject" | "drop" | "skip" => {}
        other => return Err(format!("dns outbound {tag:?}: unknown nonIPQuery: {other}")),
    }

    let mut rules = Vec::with_capacity(3);

    if let Some(block_val) = settings.get("blockTypes").filter(|v| !v.is_null()) {
        let items = block_val
            .as_array()
            .ok_or_else(|| format!("dns outbound {tag:?}: blockTypes must be an array"))?;
        if !items.is_empty() {
            let mut q_types = Vec::with_capacity(items.len());
            for item in items {
                let raw = item.as_i64().ok_or_else(|| {
                    format!("dns outbound {tag:?}: blockTypes entry must be an integer")
                })?;
                let q = u16::try_from(raw).map_err(|_| {
                    format!("dns outbound {tag:?}: legacy blockTypes qType out of range: {raw}")
                })?;
                q_types.push((q, q));
            }
            let (action, rcode) = if mode == "reject" {
                (DnsRuleAction::Return, 5)
            } else {
                (DnsRuleAction::Drop, 0)
            };
            rules.push(DnsRule {
                action,
                q_types,
                domain: None,
                rcode,
            });
        }
    }

    rules.push(DnsRule {
        action: DnsRuleAction::Hijack,
        q_types: vec![(1, 1), (28, 28)],
        domain: None,
        rcode: 0,
    });

    let (fallback_action, fallback_rcode) = match mode {
        "reject" => (DnsRuleAction::Return, 5),
        "drop" => (DnsRuleAction::Drop, 0),
        "skip" => (DnsRuleAction::Direct, 0),
        _ => unreachable!(),
    };
    rules.push(DnsRule {
        action: fallback_action,
        q_types: Vec::new(),
        domain: None,
        rcode: fallback_rcode,
    });

    Ok(rules)
}

fn build_empty_response(id: [u8; 2], question_section: &[u8], rcode: u16) -> Vec<u8> {
    let mut resp = Vec::with_capacity(12 + question_section.len());
    resp.extend_from_slice(&id);
    // QR=1, Authoritative=1, RD=1, RA=1 matching Xray-core's rejectNonIPQuery
    let flags: u16 = 0x8580 | (rcode & 0x000F);
    resp.extend_from_slice(&flags.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    resp.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    resp.extend_from_slice(question_section);
    resp
}

impl DnsOutbound {
    pub fn parse(tag: &str, outbound: &Value, asset_dirs: &[PathBuf]) -> Result<Self, String> {
        let settings = outbound.get("settings").unwrap_or(outbound);

        let address_str = settings
            .get("address")
            .and_then(Value::as_str)
            .filter(|a| !a.is_empty())
            .or_else(|| {
                settings
                    .get("rewriteAddress")
                    .and_then(Value::as_str)
                    .filter(|a| !a.is_empty())
            });
        let address = address_str.map(|a| {
            match a
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
            {
                Ok(ip) => Host::Ip(ip),
                Err(_) => Host::Domain(a.to_owned()),
            }
        });

        let port = settings
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .filter(|&p| p != 0)
            .or_else(|| {
                settings
                    .get("rewritePort")
                    .and_then(Value::as_u64)
                    .and_then(|p| u16::try_from(p).ok())
                    .filter(|&p| p != 0)
            });

        let network_str = settings
            .get("network")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                settings
                    .get("rewriteNetwork")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            });
        let network = network_str.and_then(|s| match s.to_ascii_lowercase().as_str() {
            "tcp" => Some(Network::Tcp),
            "udp" => Some(Network::Udp),
            _ => None,
        });

        let has_legacy = settings.get("nonIPQuery").is_some_and(|v| !v.is_null())
            || settings.get("blockTypes").is_some_and(|v| !v.is_null());
        let rules_val = settings.get("rules").filter(|v| !v.is_null());

        let rules = if has_legacy {
            if rules_val.is_some() {
                return Err(format!(
                    "dns outbound {tag:?}: legacy nonIPQuery and blockTypes cannot be mixed with rules"
                ));
            }
            crate::log::warn!(
                "dns outbound {tag:?}: \"nonIPQuery\" and \"blockTypes\" are deprecated, use \"rules\""
            );
            build_legacy_policy(tag, settings)?
        } else if let Some(val) = rules_val {
            let items = val
                .as_array()
                .ok_or_else(|| format!("dns outbound {tag:?}: rules must be an array"))?;
            let mut parsed_rules = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let ctx = format!("dns outbound {tag:?}: rules[{idx}]");
                let obj = item
                    .as_object()
                    .ok_or_else(|| format!("{ctx}: rule must be an object"))?;
                let action_str = obj
                    .get("action")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let action = match action_str.to_ascii_lowercase().as_str() {
                    "direct" => DnsRuleAction::Direct,
                    "drop" => DnsRuleAction::Drop,
                    "return" => DnsRuleAction::Return,
                    "hijack" => DnsRuleAction::Hijack,
                    _ => return Err(format!("{ctx}: unknown action: {action_str:?}")),
                };
                let q_types = match obj.get("qType") {
                    Some(v) => parse_qtypes(v, &ctx)?,
                    None => Vec::new(),
                };
                let domain = match obj.get("domain") {
                    Some(v) => parse_domains(v, asset_dirs, &ctx)?,
                    None => None,
                };
                let rcode = match obj.get("rCode") {
                    None | Some(Value::Null) => 0u16,
                    Some(Value::Number(n)) => {
                        let v = n
                            .as_u64()
                            .ok_or_else(|| format!("{ctx}: rCode must be an integer"))?;
                        u16::try_from(v).map_err(|_| format!("{ctx}: rCode out of range: {v}"))?
                    }
                    Some(other) => {
                        return Err(format!("{ctx}: rCode must be an integer, got {other:?}"))
                    }
                };
                parsed_rules.push(DnsRule {
                    action,
                    q_types,
                    domain,
                    rcode,
                });
            }
            parsed_rules
        } else {
            Vec::new()
        };

        let sockopt = crate::config::parse_sockopt(
            outbound
                .pointer("/streamSettings/sockopt")
                .unwrap_or(&Value::Null),
            &format!("outbound {tag:?}"),
        )?
        .map(Arc::new);

        Ok(Self {
            tag: tag.to_owned(),
            address,
            port,
            network,
            rules,
            sockopt,
        })
    }

    pub fn apply_rules(&self, qtype: u16, qname: &str) -> (DnsRuleAction, u16) {
        let normalized = qname.trim_end_matches('.').to_ascii_lowercase();
        for rule in &self.rules {
            if rule.matches(qtype, &normalized) {
                return (rule.action, rule.rcode);
            }
        }
        if qtype == 1 || qtype == 28 {
            (DnsRuleAction::Hijack, 0)
        } else {
            (DnsRuleAction::Return, 0)
        }
    }

    /// Resolves, rejects, drops, or forwards a single DNS query according to `self.rules`.
    /// Returns `Ok(None)` when the matching rule's action is `Drop`.
    pub async fn resolve_query(
        &self,
        query: &[u8],
        target: Option<(&Host, u16, Network)>,
    ) -> io::Result<Option<Vec<u8>>> {
        if query.len() < 12 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DNS packet too short",
            ));
        }

        let id = [query[0], query[1]];
        let (qname, qtype, qend) = parse_dns_question(query)?;
        let (action, rcode) = self.apply_rules(qtype, &qname);

        match action {
            DnsRuleAction::Drop => Ok(None),
            DnsRuleAction::Return => Ok(Some(build_empty_response(id, &query[12..qend], rcode))),
            DnsRuleAction::Hijack => {
                if qtype != 1 && qtype != 28 {
                    crate::log::warn!(
                        "dns outbound {:?}: can only hijack A/AAAA records (got qType {qtype} for {qname:?})",
                        self.tag
                    );
                    return Ok(Some(build_empty_response(id, &query[12..qend], rcode)));
                }
                self.handle_ip_query(id, &qname, qtype, &query[12..qend])
                    .await
                    .map(Some)
            }
            DnsRuleAction::Direct => {
                let dest_host = self
                    .address
                    .as_ref()
                    .or_else(|| target.map(|(h, _, _)| h))
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "dns outbound direct rule has no target address",
                        )
                    })?;
                let dest_port = self
                    .port
                    .or_else(|| target.map(|(_, p, _)| p).filter(|&p| p != 0))
                    .unwrap_or(53);
                let dest_net = self
                    .network
                    .or_else(|| target.map(|(_, _, n)| n))
                    .unwrap_or(Network::Udp);

                let upstream_addr =
                    tokio::time::timeout(LOCAL_RESOLVE_TIMEOUT, resolve(dest_host, dest_port))
                        .await
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::TimedOut, "DNS upstream lookup timed out")
                        })??;

                if dest_net == Network::Tcp {
                    return dns_tcp_query(upstream_addr, query, self.sockopt.as_deref())
                        .await
                        .map(Some);
                }

                let bind_addr: SocketAddr = if upstream_addr.is_ipv4() {
                    ([0, 0, 0, 0], 0).into()
                } else {
                    ([0u16; 8], 0).into()
                };
                let socket = crate::sockopt::bind_udp(bind_addr, self.sockopt.as_deref())?;
                socket.connect(upstream_addr).await?;
                socket.send(query).await?;
                let mut buf = vec![0u8; 4096];
                let n =
                    tokio::time::timeout(std::time::Duration::from_secs(3), socket.recv(&mut buf))
                        .await
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::TimedOut, "DNS upstream query timed out")
                        })??;
                buf.truncate(n);
                Ok(Some(buf))
            }
        }
    }

    async fn handle_ip_query(
        &self,
        id: [u8; 2],
        qname: &str,
        qtype: u16,
        question_section: &[u8],
    ) -> io::Result<Vec<u8>> {
        let lookup = tokio::time::timeout(
            LOCAL_RESOLVE_TIMEOUT,
            crate::dns::resolve_dns_query(qname, 0),
        )
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));

        // NotFound means the name has no address at all; Xray answers that as an
        // empty NOERROR and a failed lookup as SERVFAIL.
        let ips: Vec<IpAddr> = match lookup {
            Ok(addrs) => addrs
                .into_iter()
                .map(|a| a.ip())
                .filter(|ip| match qtype {
                    1 => ip.is_ipv4(),
                    28 => ip.is_ipv6(),
                    _ => false,
                })
                .collect(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => {
                crate::log::debug!("dns outbound lookup of {qname}: {e}");
                return Ok(build_empty_response(id, question_section, 2)); // SERVFAIL
            }
        };

        let mut resp = Vec::with_capacity(12 + question_section.len() + ips.len() * 28);
        resp.extend_from_slice(&id);
        let flags: u16 = 0x8580; // QR=1, AA=1, RD=1, RA=1, NOERROR
        resp.extend_from_slice(&flags.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
        resp.extend_from_slice(&(ips.len() as u16).to_be_bytes()); // ANCOUNT
        resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
        resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
        resp.extend_from_slice(question_section);

        for ip in ips {
            resp.extend_from_slice(&[0xC0, 0x0C]); // Pointer to QNAME at byte 12
            resp.extend_from_slice(&qtype.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes()); // Class IN
            let ttl: u32 = if crate::fakedns::is_ip_in_pool(&ip) {
                1
            } else {
                60
            };
            resp.extend_from_slice(&ttl.to_be_bytes());
            match ip {
                IpAddr::V4(v4) => {
                    resp.extend_from_slice(&4u16.to_be_bytes());
                    resp.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    resp.extend_from_slice(&16u16.to_be_bytes());
                    resp.extend_from_slice(&v6.octets());
                }
            }
        }

        Ok(resp)
    }

    pub async fn connect(&self, host: &Host, port: u16) -> io::Result<Box<dyn Stream>> {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let outbound = Arc::new(self.clone());
        let orig_host = host.clone();

        tokio::spawn(async move {
            loop {
                let mut len_buf = [0u8; 2];
                if server.read_exact(&mut len_buf).await.is_err() {
                    break;
                }
                let len = u16::from_be_bytes(len_buf) as usize;
                let mut query = vec![0u8; len];
                if server.read_exact(&mut query).await.is_err() {
                    break;
                }
                match outbound
                    .resolve_query(&query, Some((&orig_host, port, Network::Tcp)))
                    .await
                {
                    Ok(Some(resp)) => {
                        let Ok(resp_len) = u16::try_from(resp.len()) else {
                            continue;
                        };
                        if server.write_all(&resp_len.to_be_bytes()).await.is_err() {
                            break;
                        }
                        if server.write_all(&resp).await.is_err() {
                            break;
                        }
                        let _ = server.flush().await;
                    }
                    Ok(None) => {}
                    // Malformed queries close the stream; lookup failures only skip the query.
                    Err(e) if e.kind() == io::ErrorKind::InvalidData => break,
                    Err(_) => {}
                }
            }
        });

        Ok(Box::new(client))
    }
}

pub struct DnsUdpSession {
    outbound: Arc<DnsOutbound>,
    default_target: Option<(Host, u16)>,
    tx: tokio::sync::mpsc::Sender<(SocketAddr, Vec<u8>)>,
    rx: Mutex<tokio::sync::mpsc::Receiver<(SocketAddr, Vec<u8>)>>,
}

impl DnsUdpSession {
    pub fn new(outbound: Arc<DnsOutbound>, default_target: Option<(Host, u16)>) -> Self {
        let (tx, rx) = tokio::sync::mpsc::channel(32);
        Self {
            outbound,
            default_target,
            tx,
            rx: Mutex::new(rx),
        }
    }

    pub async fn send(&self, data: &[u8]) -> io::Result<()> {
        let target = self
            .default_target
            .as_ref()
            .map(|(h, p)| (h, *p, Network::Udp));
        let reply_addr = match &self.default_target {
            Some((Host::Ip(ip), port)) => SocketAddr::new(*ip, *port),
            _ => "127.0.0.1:53".parse().unwrap(),
        };
        match self.outbound.resolve_query(data, target).await {
            Ok(Some(resp)) => {
                let _ = self.tx.send((reply_addr, resp)).await;
                Ok(())
            }
            Ok(None) => Ok(()),
            // No reply for a failed lookup; the client retries.
            Err(e) if e.kind() != io::ErrorKind::InvalidData => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<()> {
        let target_host = Host::Ip(addr.ip());
        match self
            .outbound
            .resolve_query(data, Some((&target_host, addr.port(), Network::Udp)))
            .await
        {
            Ok(Some(resp)) => {
                let _ = self.tx.send((addr, resp)).await;
                Ok(())
            }
            Ok(None) => Ok(()),
            Err(e) if e.kind() != io::ErrorKind::InvalidData => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let (n, _) = self.recv_from(buf).await?;
        Ok(n)
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut rx = self.rx.lock().await;
        let (addr, resp) = rx
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "DNS channel closed"))?;
        let n = resp.len().min(buf.len());
        buf[..n].copy_from_slice(&resp[..n]);
        Ok((n, addr))
    }
}

fn parse_dns_question(packet: &[u8]) -> io::Result<(String, u16, usize)> {
    let mut offset = 12;
    let mut labels = Vec::new();

    loop {
        if offset >= packet.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated DNS name",
            ));
        }
        let len = packet[offset] as usize;
        offset += 1;
        if len == 0 {
            break;
        }
        if len > 63 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DNS label too long",
            ));
        }
        if offset + len > packet.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated DNS label",
            ));
        }
        let label = std::str::from_utf8(&packet[offset..offset + len]).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in DNS label")
        })?;
        labels.push(label.to_owned());
        offset += len;
    }

    // Wire form is labels plus length bytes plus the root byte: at most 255 octets.
    if offset - 12 > 255 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS name too long",
        ));
    }

    if offset + 4 > packet.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated DNS question",
        ));
    }

    let qtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    offset += 4; // Skip QTYPE and QCLASS

    Ok((labels.join("."), qtype, offset))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_query(id: u16, qname: &str, qtype: u16) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&id.to_be_bytes());
        pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        pkt.extend_from_slice(&[0; 6]); // AN/NS/AR=0
        for label in qname
            .trim_end_matches('.')
            .split('.')
            .filter(|s| !s.is_empty())
        {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
        pkt
    }

    #[test]
    fn parses_user_rules_and_matches_qtypes() {
        let cfg = json!({
            "tag": "dns-out",
            "protocol": "dns",
            "settings": {
                "userLevel": 1,
                "rules": [
                    { "qType": "1,28", "action": "hijack" },
                    { "qType": 65, "action": "return" },
                    { "action": "direct" }
                ]
            }
        });
        let outbound = DnsOutbound::parse("dns-out", &cfg, &[]).unwrap();
        assert_eq!(outbound.rules.len(), 3);
        assert_eq!(
            outbound.apply_rules(1, "example.com"),
            (DnsRuleAction::Hijack, 0)
        );
        assert_eq!(
            outbound.apply_rules(28, "example.com"),
            (DnsRuleAction::Hijack, 0)
        );
        assert_eq!(
            outbound.apply_rules(65, "example.com"),
            (DnsRuleAction::Return, 0)
        );
        assert_eq!(
            outbound.apply_rules(16, "example.com"),
            (DnsRuleAction::Direct, 0)
        );
        assert_eq!(
            outbound.apply_rules(15, "example.com"),
            (DnsRuleAction::Direct, 0)
        );
        assert_eq!(
            outbound.apply_rules(33, "example.com"),
            (DnsRuleAction::Direct, 0)
        );
    }

    #[test]
    fn qtype_and_domain_variants_and_errors() {
        let cfg = json!({
            "tag": "dns-out",
            "protocol": "dns",
            "settings": {
                "rules": [
                    {
                        "action": "direct",
                        "qType": "1,3,23-24",
                        "domain": ["domain:example.com", "full:google.com"]
                    },
                    {
                        "action": "drop",
                        "qType": [28, "65-66"],
                        "domain": "keyword:ads"
                    },
                    {
                        "action": "return",
                        "rCode": 5
                    }
                ]
            }
        });
        let outbound = DnsOutbound::parse("dns-out", &cfg, &[]).unwrap();
        assert_eq!(
            outbound.apply_rules(23, "Sub.Example.COM."),
            (DnsRuleAction::Direct, 0)
        );
        assert_eq!(
            outbound.apply_rules(1, "google.com."),
            (DnsRuleAction::Direct, 0)
        );
        assert_eq!(
            outbound.apply_rules(65, "my-ads.net"),
            (DnsRuleAction::Drop, 0)
        );
        assert_eq!(
            outbound.apply_rules(66, "tracker.ads.io"),
            (DnsRuleAction::Drop, 0)
        );
        assert_eq!(
            outbound.apply_rules(16, "other.org"),
            (DnsRuleAction::Return, 5)
        );

        assert!(parse_qtypes(&json!("30-20"), "t").is_err());
        assert!(parse_qtypes(&json!(70000), "t").is_err());
        assert!(parse_qtypes(&json!("abc"), "t").is_err());

        let bad_rcode = json!({"settings": {"rules": [{"action": "return", "rCode": 70000}]}});
        assert!(DnsOutbound::parse("dns-out", &bad_rcode, &[]).is_err());
    }

    #[test]
    fn legacy_policy_and_conflict_rejection() {
        let mixed = json!({
            "settings": {
                "rules": [{"action": "direct", "qType": 65}],
                "blockTypes": [65]
            }
        });
        assert!(DnsOutbound::parse("dns-out", &mixed, &[]).is_err());

        let legacy = json!({
            "settings": {
                "nonIPQuery": "skip",
                "blockTypes": [65, 28]
            }
        });
        let outbound = DnsOutbound::parse("dns-out", &legacy, &[]).unwrap();
        assert_eq!(outbound.apply_rules(65, "a.com"), (DnsRuleAction::Drop, 0));
        assert_eq!(outbound.apply_rules(28, "a.com"), (DnsRuleAction::Drop, 0));
        assert_eq!(outbound.apply_rules(1, "a.com"), (DnsRuleAction::Hijack, 0));
        assert_eq!(
            outbound.apply_rules(16, "a.com"),
            (DnsRuleAction::Direct, 0)
        );
    }

    #[tokio::test]
    async fn runtime_udp_rules_routing_and_direct_target() {
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_bg = hits.clone();
        let mock_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = upstream.recv_from(&mut buf).await {
                hits_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut resp = buf[..n].to_vec();
                // Echo TXID + flags QR=1, RA=1 with 1 synthetic TXT answer marker
                resp[2] = 0x81;
                resp[3] = 0x80;
                resp[6] = 0;
                resp[7] = 1;
                resp.extend_from_slice(&[
                    0xC0, 0x0C, 0x00, 16, 0x00, 0x01, 0, 0, 0, 30, 0, 3, 2, b'o', b'k',
                ]);
                let _ = upstream.send_to(&resp, from).await;
            }
        });

        let cfg = json!({
            "tag": "dns-out",
            "protocol": "dns",
            "settings": {
                "userLevel": 1,
                "rules": [
                    { "qType": "1,28", "action": "hijack" },
                    { "qType": 65, "action": "return" },
                    { "action": "direct" }
                ]
            }
        });
        let outbound = Arc::new(DnsOutbound::parse("dns-out", &cfg, &[]).unwrap());
        let session = DnsUdpSession::new(
            outbound,
            Some((Host::Ip(upstream_addr.ip()), upstream_addr.port())),
        );

        // 1. A query -> hijacked locally (upstream NOT hit)
        let q_a = build_query(0x1111, "localhost", 1);
        session.send(&q_a).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = session.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[0..2], &[0x11, 0x11]);
        assert_ne!(buf[2] & 0x80, 0);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);

        // 2. HTTPS (qType=65) -> empty NOERROR response (upstream NOT hit)
        let q_https = build_query(0x2222, "example.com", 65);
        session.send(&q_https).await.unwrap();
        let (n2, _) = session.recv_from(&mut buf).await.unwrap();
        assert!(n2 >= q_https.len());
        assert_eq!(&buf[0..2], &[0x22, 0x22]);
        assert_eq!(buf[2] & 0x80, 0x80);
        assert_eq!(buf[3] & 0x0F, 0); // NOERROR
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 0); // ANCOUNT=0
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);

        // 3. TXT (qType=16) -> direct to mock upstream using original target
        let q_txt = build_query(0x3333, "example.com", 16);
        session.send(&q_txt).await.unwrap();
        let (n3, from) = session.recv_from(&mut buf).await.unwrap();
        assert_eq!(from, upstream_addr);
        assert_eq!(&buf[0..2], &[0x33, 0x33]);
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 1); // ANCOUNT=1
        assert_eq!(&buf[n3 - 3..n3], &[2, b'o', b'k']);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);

        let _ = n;
        mock_task.abort();
    }

    #[tokio::test]
    async fn tcp_drop_return_rcode_and_direct_forwarding() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        let tcp_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let mut len_buf = [0u8; 2];
                if s.read_exact(&mut len_buf).await.is_err() {
                    continue;
                }
                let qlen = u16::from_be_bytes(len_buf) as usize;
                let mut q = vec![0u8; qlen];
                if s.read_exact(&mut q).await.is_err() {
                    continue;
                }
                q[2] = 0x81;
                q[3] = 0x80;
                q[6] = 0;
                q[7] = 1;
                let rlen = (q.len() as u16).to_be_bytes();
                let _ = s.write_all(&rlen).await;
                let _ = s.write_all(&q).await;
            }
        });

        let cfg = json!({
            "tag": "dns-out",
            "protocol": "dns",
            "settings": {
                "rules": [
                    { "qType": 65, "action": "drop" },
                    { "qType": 16, "action": "return", "rCode": 5 },
                    { "qType": 257, "action": "hijack", "rCode": 4 },
                    { "action": "direct" }
                ]
            }
        });
        let outbound = DnsOutbound::parse("dns-out", &cfg, &[]).unwrap();
        let mut stream = outbound
            .connect(&Host::Ip(upstream_addr.ip()), upstream_addr.port())
            .await
            .unwrap();

        // Send dropped query (qType=65) followed by REFUSED query (qType=16):
        // drop produces no frame, next query still returns cleanly.
        for q in [
            build_query(0x4444, "example.com", 65),
            build_query(0x5555, "example.com", 16),
            build_query(0x6666, "example.com", 257),
            build_query(0x7777, "example.com", 15),
        ] {
            let l = (q.len() as u16).to_be_bytes();
            stream.write_all(&l).await.unwrap();
            stream.write_all(&q).await.unwrap();
        }
        stream.flush().await.unwrap();

        async fn assert_frame(
            s: &mut dyn Stream,
            expected_id: u16,
            expected_rcode: u8,
            expected_ancount: u16,
        ) {
            let mut lb = [0u8; 2];
            s.read_exact(&mut lb).await.unwrap();
            let mut r = vec![0u8; u16::from_be_bytes(lb) as usize];
            s.read_exact(&mut r).await.unwrap();
            assert_eq!(u16::from_be_bytes([r[0], r[1]]), expected_id);
            assert_eq!(r[3] & 0x0F, expected_rcode);
            assert_eq!(u16::from_be_bytes([r[6], r[7]]), expected_ancount);
        }

        // 0x4444 was dropped! Next frame must be 0x5555 (REFUSED=5), then 0x6666 (hijack non-IP -> empty rCode=4), then 0x7777 (direct TCP upstream).
        assert_frame(&mut *stream, 0x5555, 5, 0).await;
        assert_frame(&mut *stream, 0x6666, 4, 0).await;
        assert_frame(&mut *stream, 0x7777, 0, 1).await;

        tcp_task.abort();
    }
}
