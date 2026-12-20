#![forbid(unsafe_code)]

//! AmneziaWG (AWG 1.0 / 1.5 / 2.0) and standard WireGuard junk-packet obfuscation.
//!
//! When padding (`S1..S4`) and magic header ranges (`H1..H4`) stay at their
//! WireGuard defaults (`0` and `1..4`) while `Jc > 0` or `I1..I5` are set,
//! WireGuard control/data packets are transmitted unmodified while decoy
//! packets are emitted before handshake initiation (works with plain WireGuard
//! servers to confuse stateful DPI heuristics).

use rand::Rng;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const WG_INIT_LEN: usize = 148;
const WG_RESP_LEN: usize = 92;
const WG_COOKIE_LEN: usize = 64;
const WG_DATA_MIN_LEN: usize = 32;
const MAX_JUNK_LEN: usize = 1280;
const MAX_CPS_PACKET_LEN: usize = 1400;

/// Inclusive range `[min, max]` for an AmneziaWG 4-byte little-endian message type header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeaderRange {
    pub min: u32,
    pub max: u32,
}

impl HeaderRange {
    pub const fn exact(v: u32) -> Self {
        Self { min: v, max: v }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("empty header value".to_string());
        }
        if let Some((a, b)) = s.split_once('-') {
            let min = a
                .trim()
                .parse::<u32>()
                .map_err(|_| format!("invalid header range start in {raw:?}"))?;
            let max = b
                .trim()
                .parse::<u32>()
                .map_err(|_| format!("invalid header range end in {raw:?}"))?;
            if min > max {
                return Err(format!("header range min > max in {raw:?}"));
            }
            Ok(Self { min, max })
        } else {
            let val = s
                .parse::<u32>()
                .map_err(|_| format!("invalid header value {raw:?}"))?;
            Ok(Self { min: val, max: val })
        }
    }

    #[inline]
    pub const fn contains(&self, v: u32) -> bool {
        v >= self.min && v <= self.max
    }

    #[inline]
    pub const fn overlaps(&self, other: &Self) -> bool {
        self.min <= other.max && other.min <= self.max
    }

    #[inline]
    pub fn sample(&self, rng: &mut impl Rng) -> u32 {
        if self.min == self.max {
            self.min
        } else {
            rng.gen_range(self.min..=self.max)
        }
    }
}

/// Parsed CPS (Custom Protocol Signature) template token for AWG 1.5 `I1..I5`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CpsToken {
    Bytes(Vec<u8>),
    Counter,
    Timestamp,
    RandomBytes(u16),
    RandomAscii(u16),
    RandomDigits(u16),
}

pub fn parse_cps_template(raw: &str) -> Result<Vec<CpsToken>, String> {
    let bytes = raw.as_bytes();
    let mut i = 0;
    let mut tokens = Vec::new();
    let mut max_total: usize = 0;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] != b'<' {
            return Err(format!(
                "unexpected character outside CPS tag at offset {i} in {raw:?}"
            ));
        }
        let close = raw[i + 1..]
            .find('>')
            .map(|off| i + 1 + off)
            .ok_or_else(|| format!("unclosed '<' in CPS template {raw:?}"))?;
        let inner = raw[i + 1..close].trim();
        i = close + 1;

        let mut parts = inner.split_whitespace();
        let tag = parts
            .next()
            .ok_or_else(|| "empty CPS tag '<>'".to_string())?
            .to_ascii_lowercase();
        let arg = parts.next();
        if parts.next().is_some() {
            return Err(format!("too many arguments in CPS tag <{inner}>"));
        }

        match tag.as_str() {
            "b" => {
                let hex_raw = arg.ok_or_else(|| "<b ...> requires a hex argument".to_string())?;
                let hex_str = hex_raw
                    .strip_prefix("0x")
                    .or_else(|| hex_raw.strip_prefix("0X"))
                    .unwrap_or(hex_raw);
                if hex_str.is_empty() || hex_str.len() % 2 != 0 {
                    return Err(format!("invalid hex literal in CPS tag <{inner}>"));
                }
                let mut out = Vec::with_capacity(hex_str.len() / 2);
                for chunk in hex_str.as_bytes().chunks_exact(2) {
                    let s = std::str::from_utf8(chunk)
                        .map_err(|_| format!("invalid hex literal in <{inner}>"))?;
                    let b = u8::from_str_radix(s, 16)
                        .map_err(|_| format!("invalid hex byte {s:?} in <{inner}>"))?;
                    out.push(b);
                }
                max_total = max_total.saturating_add(out.len());
                tokens.push(CpsToken::Bytes(out));
            }
            "c" => {
                if arg.is_some() {
                    return Err(format!("<c> takes no arguments in <{inner}>"));
                }
                max_total = max_total.saturating_add(4);
                tokens.push(CpsToken::Counter);
            }
            "t" => {
                if arg.is_some() {
                    return Err(format!("<t> takes no arguments in <{inner}>"));
                }
                max_total = max_total.saturating_add(4);
                tokens.push(CpsToken::Timestamp);
            }
            "r" | "rc" | "rd" => {
                let len_str = arg.ok_or_else(|| format!("<{tag} N> requires a length"))?;
                let n = len_str
                    .parse::<u16>()
                    .map_err(|_| format!("invalid length {len_str:?} in <{inner}>"))?;
                if n == 0 || usize::from(n) > MAX_CPS_PACKET_LEN {
                    return Err(format!(
                        "CPS length out of bounds (1..={MAX_CPS_PACKET_LEN}): {n}"
                    ));
                }
                max_total = max_total.saturating_add(usize::from(n));
                match tag.as_str() {
                    "r" => tokens.push(CpsToken::RandomBytes(n)),
                    "rc" => tokens.push(CpsToken::RandomAscii(n)),
                    "rd" => tokens.push(CpsToken::RandomDigits(n)),
                    _ => unreachable!(),
                }
            }
            other => return Err(format!("unknown CPS tag <{other}>")),
        }
        if max_total > MAX_CPS_PACKET_LEN {
            return Err(format!(
                "CPS packet size {max_total} exceeds maximum {MAX_CPS_PACKET_LEN}"
            ));
        }
    }

    if tokens.is_empty() {
        return Err("empty CPS template".to_string());
    }
    Ok(tokens)
}

/// WireGuard / AmneziaWG obfuscation and decoy-packet configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AmneziaConfig {
    pub jc: u16,
    pub jmin: u16,
    pub jmax: u16,
    pub s1: u16,
    pub s2: u16,
    pub s3: u16,
    pub s4: u16,
    pub h1: HeaderRange,
    pub h2: HeaderRange,
    pub h3: HeaderRange,
    pub h4: HeaderRange,
    pub t1_min: u16,
    pub t1_max: u16,
    pub t2_min: u16,
    pub t2_max: u16,
    pub t3_min: u16,
    pub t3_max: u16,
    pub t4_min: u16,
    pub t4_max: u16,
    pub cps_packets: [Option<Vec<CpsToken>>; 5],
}

impl Default for AmneziaConfig {
    fn default() -> Self {
        Self {
            jc: 0,
            jmin: 0,
            jmax: 0,
            s1: 0,
            s2: 0,
            s3: 0,
            s4: 0,
            h1: HeaderRange::exact(1),
            h2: HeaderRange::exact(2),
            h3: HeaderRange::exact(3),
            h4: HeaderRange::exact(4),
            t1_min: 0,
            t1_max: 0,
            t2_min: 0,
            t2_max: 0,
            t3_min: 0,
            t3_max: 0,
            t4_min: 0,
            t4_max: 0,
            cps_packets: [None, None, None, None, None],
        }
    }
}

impl AmneziaConfig {
    /// Returns true if any random trailing padding (`T1..T4`) is configured.
    pub fn has_trailers(&self) -> bool {
        self.t1_max > 0 || self.t2_max > 0 || self.t3_max > 0 || self.t4_max > 0
    }

    /// Returns true if any junk/CPS/padding/header/trailer obfuscation is configured.
    pub fn is_active(&self) -> bool {
        self.jc > 0
            || self.modifies_wire_headers()
            || self.has_trailers()
            || self.cps_packets.iter().any(Option::is_some)
    }

    /// Returns true when wire message headers or sizes differ from standard WireGuard.
    ///
    /// When false (`S1..S4 == 0` and `H1..H4 == 1..4`), ordinary WireGuard packets are
    /// sent unmodified so plain WireGuard servers work while handshake junk is still emitted.
    pub fn modifies_wire_headers(&self) -> bool {
        self.s1 > 0
            || self.s2 > 0
            || self.s3 > 0
            || self.s4 > 0
            || self.h1 != HeaderRange::exact(1)
            || self.h2 != HeaderRange::exact(2)
            || self.h3 != HeaderRange::exact(3)
            || self.h4 != HeaderRange::exact(4)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.jc > 128 {
            return Err(format!("AmneziaWG jc must be <= 128, got {}", self.jc));
        }
        if usize::from(self.jmax) > MAX_JUNK_LEN {
            return Err(format!(
                "AmneziaWG jmax must be <= {MAX_JUNK_LEN}, got {}",
                self.jmax
            ));
        }
        if self.jc > 0 && (self.jmax == 0 || self.jmin > self.jmax) {
            return Err(format!(
                "AmneziaWG invalid junk size range: jmin={}, jmax={}",
                self.jmin, self.jmax
            ));
        }
        if self.s1 > 1132 || self.s2 > 1188 || self.s3 > 1216 || self.s4 > 64 {
            return Err(format!(
                "AmneziaWG padding out of range (s1={}, s2={}, s3={}, s4={})",
                self.s1, self.s2, self.s3, self.s4
            ));
        }

        for (name, min, max, cap) in [
            ("t1", self.t1_min, self.t1_max, 1024u16),
            ("t2", self.t2_min, self.t2_max, 1024u16),
            ("t3", self.t3_min, self.t3_max, 1024u16),
            ("t4", self.t4_min, self.t4_max, 256u16),
        ] {
            if min > max {
                return Err(format!(
                    "AmneziaWG trailer {name} min ({min}) > max ({max})"
                ));
            }
            if max > cap {
                return Err(format!(
                    "AmneziaWG trailer {name} max ({max}) exceeds limit ({cap})"
                ));
            }
        }

        let headers = [self.h1, self.h2, self.h3, self.h4];
        for h in headers {
            if h.min > h.max {
                return Err(format!("AmneziaWG header min > max: {:?}", h));
            }
        }
        if self.modifies_wire_headers() {
            for a in 0..headers.len() {
                for b in (a + 1)..headers.len() {
                    if headers[a].overlaps(&headers[b]) {
                        return Err(format!(
                            "AmneziaWG header ranges H{} ({:?}) and H{} ({:?}) must not overlap",
                            a + 1,
                            headers[a],
                            b + 1,
                            headers[b]
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    pub fn render_cps_packets(&self, counter: &AtomicU32) -> Vec<Vec<u8>> {
        const ALPHANUM: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        let mut rng = rand::thread_rng();
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);
        let mut out = Vec::new();
        for tokens in self.cps_packets.iter().flatten() {
            let mut pkt = Vec::new();
            for tok in tokens {
                match tok {
                    CpsToken::Bytes(bytes) => pkt.extend_from_slice(bytes),
                    CpsToken::Counter => {
                        let c = counter.fetch_add(1, Ordering::Relaxed);
                        pkt.extend_from_slice(&c.to_be_bytes());
                    }
                    CpsToken::Timestamp => {
                        pkt.extend_from_slice(&now_secs.to_be_bytes());
                    }
                    CpsToken::RandomBytes(n) => {
                        let start = pkt.len();
                        pkt.resize(start + usize::from(*n), 0);
                        rng.fill(&mut pkt[start..]);
                    }
                    CpsToken::RandomAscii(n) => {
                        for _ in 0..*n {
                            pkt.push(ALPHANUM[rng.gen_range(0..ALPHANUM.len())]);
                        }
                    }
                    CpsToken::RandomDigits(n) => {
                        for _ in 0..*n {
                            pkt.push(b'0' + rng.gen_range(0..10));
                        }
                    }
                }
            }
            if !pkt.is_empty() {
                out.push(pkt);
            }
        }
        out
    }

    pub fn generate_junk_packets(&self) -> Vec<Vec<u8>> {
        if self.jc == 0 || self.jmax == 0 || self.jmin > self.jmax {
            return Vec::new();
        }
        let mut rng = rand::thread_rng();
        let mut out = Vec::with_capacity(usize::from(self.jc));
        for _ in 0..self.jc {
            let len = if self.jmin == self.jmax {
                usize::from(self.jmin)
            } else {
                usize::from(rng.gen_range(self.jmin..=self.jmax))
            };
            let mut buf = vec![0u8; len];
            rng.fill(buf.as_mut_slice());
            out.push(buf);
        }
        out
    }

    /// Obfuscates an outgoing WireGuard datagram if header/size/trailer obfuscation is enabled.
    ///
    /// Returns `None` when neither [`Self::modifies_wire_headers`] nor [`Self::has_trailers`] is
    /// true (plain WG junk-only mode), or when the packet type has no configured obfuscation.
    pub fn obfuscate_tx(&self, wg_pkt: &[u8]) -> Option<Vec<u8>> {
        let mod_hdr = self.modifies_wire_headers();
        if (!mod_hdr && !self.has_trailers()) || wg_pkt.len() < 4 {
            return None;
        }
        let (pad, header_range, t_min, t_max) = match wg_pkt[0] {
            1 => (usize::from(self.s1), self.h1, self.t1_min, self.t1_max),
            2 => (usize::from(self.s2), self.h2, self.t2_min, self.t2_max),
            3 => (usize::from(self.s3), self.h3, self.t3_min, self.t3_max),
            4 => (usize::from(self.s4), self.h4, self.t4_min, self.t4_max),
            _ => return None,
        };
        let mut rng = rand::thread_rng();
        let trailer_len = if t_max == 0 {
            0usize
        } else if t_min == t_max {
            usize::from(t_min)
        } else {
            usize::from(rng.gen_range(t_min..=t_max))
        };
        if !mod_hdr && trailer_len == 0 {
            return None;
        }
        let pad = if mod_hdr { pad } else { 0 };
        let mut out = vec![0u8; pad + wg_pkt.len() + trailer_len];
        if pad > 0 {
            rng.fill(&mut out[..pad]);
        }
        if mod_hdr {
            let header = header_range.sample(&mut rng).to_le_bytes();
            out[pad..pad + 4].copy_from_slice(&header);
            out[pad + 4..pad + wg_pkt.len()].copy_from_slice(&wg_pkt[4..]);
        } else {
            out[..wg_pkt.len()].copy_from_slice(wg_pkt);
        }
        if trailer_len > 0 {
            rng.fill(&mut out[pad + wg_pkt.len()..]);
        }
        Some(out)
    }

    /// Deobfuscates an incoming WireGuard datagram in place.
    ///
    /// When [`Self::modifies_wire_headers`] is false (including one-way trailer mode against
    /// standard WireGuard / Cloudflare WARP), incoming packets pass through unmodified.
    /// Returns `Some(new_len)` for recognized packets, or `None` if the datagram does
    /// not match any configured `(len, H_k)` rule (so decoy/junk packets are discarded).
    pub fn deobfuscate_rx(&self, buf: &mut [u8], len: usize) -> Option<usize> {
        if !self.modifies_wire_headers() {
            return Some(len);
        }
        if len > buf.len() {
            return None;
        }

        let read_hdr = |offset: usize| -> Option<u32> {
            let end = offset.checked_add(4)?;
            let slice = buf.get(offset..end)?;
            Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
        };

        let in_trailer_range = |actual: usize, base: usize, pad: u16, t_min: u16, t_max: u16| {
            let min = usize::from(pad) + base + usize::from(t_min);
            let max = usize::from(pad) + base + usize::from(t_max);
            actual >= min && actual <= max
        };

        let (wg_type, pad, out_len) =
            if in_trailer_range(len, WG_INIT_LEN, self.s1, self.t1_min, self.t1_max)
                && read_hdr(usize::from(self.s1)).is_some_and(|h| self.h1.contains(h))
            {
                (1u8, usize::from(self.s1), WG_INIT_LEN)
            } else if in_trailer_range(len, WG_RESP_LEN, self.s2, self.t2_min, self.t2_max)
                && read_hdr(usize::from(self.s2)).is_some_and(|h| self.h2.contains(h))
            {
                (2u8, usize::from(self.s2), WG_RESP_LEN)
            } else if in_trailer_range(len, WG_COOKIE_LEN, self.s3, self.t3_min, self.t3_max)
                && read_hdr(usize::from(self.s3)).is_some_and(|h| self.h3.contains(h))
            {
                (3u8, usize::from(self.s3), WG_COOKIE_LEN)
            } else if len >= usize::from(self.s4) + WG_DATA_MIN_LEN
                && read_hdr(usize::from(self.s4)).is_some_and(|h| self.h4.contains(h))
            {
                (4u8, usize::from(self.s4), len - usize::from(self.s4))
            } else {
                return None;
            };

        if pad > 0 {
            buf.copy_within(pad..pad + out_len, 0);
        }
        buf[0] = wg_type;
        buf[1..4].fill(0);
        Some(out_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_awg2() -> AmneziaConfig {
        AmneziaConfig {
            jc: 4,
            jmin: 40,
            jmax: 70,
            s1: 15,
            s2: 20,
            s3: 8,
            s4: 12,
            h1: HeaderRange::parse("1000-1999").unwrap(),
            h2: HeaderRange::parse("2000-2999").unwrap(),
            h3: HeaderRange::parse("3000-3999").unwrap(),
            h4: HeaderRange::parse("4000-4999").unwrap(),
            cps_packets: [
                Some(parse_cps_template("<b 0xc0a80101><c><t><r 6><rc 4><rd 3>").unwrap()),
                None,
                None,
                None,
                None,
            ],
            ..AmneziaConfig::default()
        }
    }

    #[test]
    fn round_trips_all_wireguard_packet_types_for_awg2() {
        let cfg = sample_awg2();
        cfg.validate().unwrap();
        assert!(cfg.modifies_wire_headers());
        assert!(cfg.is_active());

        let cases = [
            (1u8, WG_INIT_LEN, usize::from(cfg.s1), cfg.h1),
            (2u8, WG_RESP_LEN, usize::from(cfg.s2), cfg.h2),
            (3u8, WG_COOKIE_LEN, usize::from(cfg.s3), cfg.h3),
            (4u8, 128, usize::from(cfg.s4), cfg.h4),
        ];
        for (wg_type, plain_len, pad, range) in cases {
            let mut plain = vec![0xAAu8; plain_len];
            plain[0] = wg_type;
            plain[1..4].fill(0);
            let wire = cfg.obfuscate_tx(&plain).unwrap();
            assert_eq!(wire.len(), pad + plain_len);
            let hdr = u32::from_le_bytes([wire[pad], wire[pad + 1], wire[pad + 2], wire[pad + 3]]);
            assert!(range.contains(hdr));
            assert_eq!(&wire[pad + 4..], &plain[4..]);

            let mut rx_buf = vec![0u8; 2048];
            rx_buf[..wire.len()].copy_from_slice(&wire);
            let decoded_len = cfg.deobfuscate_rx(&mut rx_buf, wire.len()).unwrap();
            assert_eq!(decoded_len, plain_len);
            assert_eq!(&rx_buf[..decoded_len], &plain[..]);
        }

        // Unrecognized junk packet is dropped on RX.
        let mut junk = vec![0xFFu8; 64];
        assert_eq!(cfg.deobfuscate_rx(&mut junk, 55), None);
    }

    #[test]
    fn junk_only_mode_preserves_wire_headers_for_plain_wg_servers() {
        let cfg = AmneziaConfig {
            jc: 5,
            jmin: 40,
            jmax: 70,
            ..AmneziaConfig::default()
        };
        cfg.validate().unwrap();
        assert!(cfg.is_active());
        assert!(!cfg.modifies_wire_headers());
        assert!(cfg.obfuscate_tx(&[1, 0, 0, 0, 9]).is_none());

        let junk = cfg.generate_junk_packets();
        assert_eq!(junk.len(), 5);
        for pkt in junk {
            assert!((40..=70).contains(&pkt.len()));
        }

        let mut rx = vec![1, 0, 0, 0, 42];
        assert_eq!(cfg.deobfuscate_rx(&mut rx, 5), Some(5));
        assert_eq!(&rx, &[1, 0, 0, 0, 42]);
    }

    #[test]
    fn cps_rendering_produces_expected_length_and_counter_increment() {
        let cfg = sample_awg2();
        let ctr = AtomicU32::new(7);
        let pkts1 = cfg.render_cps_packets(&ctr);
        let pkts2 = cfg.render_cps_packets(&ctr);
        assert_eq!(pkts1.len(), 1);
        // 4 bytes hex + 4 counter + 4 timestamp + 6 r + 4 rc + 3 rd = 25 bytes
        assert_eq!(pkts1[0].len(), 25);
        assert_eq!(&pkts1[0][..4], &[0xc0, 0xa8, 0x01, 0x01]);
        assert_eq!(&pkts1[0][4..8], &7u32.to_be_bytes());
        assert_eq!(&pkts2[0][4..8], &8u32.to_be_bytes());
    }

    #[test]
    fn rejects_overlapping_awg_headers() {
        let mut cfg = sample_awg2();
        cfg.h2 = HeaderRange::parse("1500-2500").unwrap();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn one_way_warp_handshake_trailer_preserves_plain_wg_rx() {
        let cfg = AmneziaConfig {
            t1_min: 16,
            t1_max: 64,
            ..AmneziaConfig::default()
        };
        cfg.validate().unwrap();
        assert!(cfg.has_trailers());
        assert!(cfg.is_active());
        assert!(!cfg.modifies_wire_headers());

        let mut init = vec![0x55u8; WG_INIT_LEN];
        init[0] = 1;
        init[1..4].fill(0);
        let wire = cfg.obfuscate_tx(&init).unwrap();
        assert!((WG_INIT_LEN + 16..=WG_INIT_LEN + 64).contains(&wire.len()));
        assert_eq!(&wire[..WG_INIT_LEN], &init[..]);

        // Transport data packet is untouched in handshake-trailer-only mode.
        let mut data = vec![0x11u8; 64];
        data[0] = 4;
        data[1..4].fill(0);
        assert!(cfg.obfuscate_tx(&data).is_none());

        // Plain WireGuard handshake response passes through untouched.
        let mut resp = vec![0x77u8; WG_RESP_LEN];
        resp[0] = 2;
        resp[1..4].fill(0);
        assert_eq!(
            cfg.deobfuscate_rx(&mut resp, WG_RESP_LEN),
            Some(WG_RESP_LEN)
        );
    }

    #[test]
    fn awg2_with_trailers_round_trips_handshake_packets() {
        let mut cfg = sample_awg2();
        cfg.t1_min = 10;
        cfg.t1_max = 30;
        cfg.t2_min = 8;
        cfg.t2_max = 8;
        cfg.validate().unwrap();

        let mut init = vec![0x33u8; WG_INIT_LEN];
        init[0] = 1;
        init[1..4].fill(0);
        let wire = cfg.obfuscate_tx(&init).unwrap();
        assert!(
            (usize::from(cfg.s1) + WG_INIT_LEN + 10..=usize::from(cfg.s1) + WG_INIT_LEN + 30)
                .contains(&wire.len())
        );

        let mut rx = vec![0u8; 2048];
        rx[..wire.len()].copy_from_slice(&wire);
        assert_eq!(cfg.deobfuscate_rx(&mut rx, wire.len()), Some(WG_INIT_LEN));
        assert_eq!(&rx[..WG_INIT_LEN], &init[..]);
    }
}
