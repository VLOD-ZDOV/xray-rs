//! QUIC Initial packet SNI sniffing (RFC 9000 v1, RFC 9369 v2, draft-29).

use std::net::IpAddr;

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroize;

const QUIC_V1: u32 = 1;
const QUIC_V2: u32 = 0x6b33_43cf;
const QUIC_DRAFT_29: u32 = 0xff00_001d;

// RFC 9369 sections 3.1-3.3.
const QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];
const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
// draft-ietf-quic-tls-29 section 5.2, still sniffed by Xray-core.
const QUIC_DRAFT_29_INITIAL_SALT: [u8; 20] = [
    0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0,
    0x43, 0x90, 0xa8, 0x99,
];

const QUIC_CLIENT_INITIAL_SECRET_LEN: usize = 32;
const QUIC_INITIAL_KEY_LEN: usize = 16;
const QUIC_INITIAL_IV_LEN: usize = 12;
const QUIC_INITIAL_HP_LEN: usize = 16;
const QUIC_TAG_LEN: usize = 16;
const QUIC_HP_SAMPLE_LEN: usize = 16;
const QUIC_MAX_CRYPTO_STREAM_SIZE: usize = 16 * 1024;
const QUIC_MAX_CRYPTO_RANGES: usize = 64;

/// Extracts the TLS SNI from one or more coalesced QUIC Initial packets in `datagram`.
pub fn sniff_quic_initial_sni(datagram: &[u8]) -> Option<String> {
    // Fast rejection for non-QUIC or short payloads before allocating or hashing.
    if datagram.len() < 12 || (datagram[0] & 0xc0) != 0xc0 {
        return None;
    }
    let mut assembler = QuicCryptoAssembler::default();
    assembler.feed_packets(datagram)
}

enum ClientHelloState {
    Complete(Option<String>),
    Partial,
}

#[derive(Default)]
struct QuicCryptoAssembler {
    stream: Vec<u8>,
    received: Vec<(usize, usize)>,
}

impl QuicCryptoAssembler {
    fn feed_packets(&mut self, mut rest: &[u8]) -> Option<String> {
        while !rest.is_empty() {
            let header = parse_quic_long_header(rest)?;
            if header.initial {
                let keys = quic_initial_keys(header.version, header.dcid)?;
                let unprotected = unprotect_quic_initial_header(rest, &header, &keys.hp)?;
                let plaintext = decrypt_quic_initial_packet(rest, &unprotected, &keys)?;
                self.add_frames(&plaintext)?;
                if let ClientHelloState::Complete(domain) = self.client_hello() {
                    return domain;
                }
            }
            rest = &rest[header.payload_end..];
            let padding = rest.iter().take_while(|&&byte| byte == 0).count();
            rest = &rest[padding..];
        }
        None
    }

    fn add_frames(&mut self, plaintext: &[u8]) -> Option<()> {
        let mut offset = 0usize;
        while offset < plaintext.len() {
            let frame_type = plaintext[offset];
            offset += 1;
            match frame_type {
                // PADDING and PING.
                0x00 | 0x01 => {}
                0x02 | 0x03 => {
                    offset = skip_quic_ack_frame(plaintext, offset, frame_type == 0x03)?;
                }
                0x06 => {
                    let (crypto_offset, used) = read_quic_varint(plaintext, offset)?;
                    offset = offset.checked_add(used)?;
                    let (crypto_len, used) = read_quic_varint(plaintext, offset)?;
                    offset = offset.checked_add(used)?;
                    let crypto_offset = usize::try_from(crypto_offset).ok()?;
                    let crypto_len = usize::try_from(crypto_len).ok()?;
                    let data_end = offset.checked_add(crypto_len)?;
                    let data = plaintext.get(offset..data_end)?;
                    self.insert(crypto_offset, data)?;
                    offset = data_end;
                }
                // CONNECTION_CLOSE.
                0x1c => {
                    for _ in 0..2 {
                        let (_, used) = read_quic_varint(plaintext, offset)?;
                        offset = offset.checked_add(used)?;
                    }
                    let (reason_len, used) = read_quic_varint(plaintext, offset)?;
                    offset = offset.checked_add(used)?;
                    offset = offset.checked_add(usize::try_from(reason_len).ok()?)?;
                    plaintext.get(..offset)?;
                }
                _ => return None,
            }
        }
        Some(())
    }

    fn insert(&mut self, start: usize, data: &[u8]) -> Option<()> {
        let end = start.checked_add(data.len())?;
        if end > QUIC_MAX_CRYPTO_STREAM_SIZE {
            return None;
        }
        if data.is_empty() {
            return Some(());
        }
        if self.stream.len() < end {
            self.stream.resize(end, 0);
        }
        self.stream[start..end].copy_from_slice(data);

        let first = self
            .received
            .partition_point(|&(_, range_end)| range_end < start);
        let last = self
            .received
            .partition_point(|&(range_start, _)| range_start <= end);
        let merged = self.received[first..last]
            .iter()
            .fold((start, end), |(low, high), &(range_start, range_end)| {
                (low.min(range_start), high.max(range_end))
            });
        self.received.splice(first..last, [merged]);
        (self.received.len() <= QUIC_MAX_CRYPTO_RANGES).then_some(())
    }

    fn client_hello(&self) -> ClientHelloState {
        let prefix = match self.received.first() {
            Some(&(0, end)) => &self.stream[..end],
            _ => return ClientHelloState::Partial,
        };
        if prefix.len() < 4 {
            return ClientHelloState::Partial;
        }
        if prefix[0] != 1 {
            return ClientHelloState::Complete(None);
        }
        let Some(total) = read_u24(prefix, 1).map(|len| 4 + len as usize) else {
            return ClientHelloState::Partial;
        };
        if total > QUIC_MAX_CRYPTO_STREAM_SIZE {
            return ClientHelloState::Complete(None);
        }
        if prefix.len() < total {
            return ClientHelloState::Partial;
        }
        ClientHelloState::Complete(sniff_tls_client_hello_handshake_sni(&prefix[..total]))
    }
}

struct QuicLongHeader<'a> {
    version: u32,
    initial: bool,
    dcid: &'a [u8],
    packet_number_offset: usize,
    payload_end: usize,
    length: usize,
}

struct QuicInitialKeys {
    key: [u8; QUIC_INITIAL_KEY_LEN],
    iv: [u8; QUIC_INITIAL_IV_LEN],
    hp: [u8; QUIC_INITIAL_HP_LEN],
}

impl Drop for QuicInitialKeys {
    fn drop(&mut self) {
        self.key.zeroize();
        self.iv.zeroize();
        self.hp.zeroize();
    }
}

struct QuicUnprotectedHeader {
    header: Vec<u8>,
    packet_number: u64,
    ciphertext_offset: usize,
    payload_end: usize,
}

fn parse_quic_long_header(packet: &[u8]) -> Option<QuicLongHeader<'_>> {
    let first = *packet.first()?;
    if first & 0xc0 != 0xc0 {
        return None;
    }
    let version = read_u32(packet, 1)?;
    let (initial_type, retry_type) = match version {
        QUIC_V1 | QUIC_DRAFT_29 => (0x00, 0x30),
        QUIC_V2 => (0x10, 0x00),
        _ => return None,
    };
    let packet_type = first & 0x30;
    if packet_type == retry_type {
        return None;
    }
    let initial = packet_type == initial_type;

    let mut offset = 5usize;
    let dcid_len = usize::from(*packet.get(offset)?);
    offset += 1;
    let dcid_end = offset.checked_add(dcid_len)?;
    let dcid = packet.get(offset..dcid_end)?;
    offset = dcid_end;

    let scid_len = usize::from(*packet.get(offset)?);
    offset += 1;
    let scid_end = offset.checked_add(scid_len)?;
    packet.get(offset..scid_end)?;
    offset = scid_end;

    if initial {
        let (token_len, token_len_size) = read_quic_varint(packet, offset)?;
        offset = offset.checked_add(token_len_size)?;
        offset = offset.checked_add(usize::try_from(token_len).ok()?)?;
        packet.get(..offset)?;
    }

    let (length, length_size) = read_quic_varint(packet, offset)?;
    offset = offset.checked_add(length_size)?;
    let length = usize::try_from(length).ok()?;
    if initial && length <= QUIC_TAG_LEN {
        return None;
    }
    let payload_end = offset.checked_add(length)?;
    packet.get(..payload_end)?;

    Some(QuicLongHeader {
        version,
        initial,
        dcid,
        packet_number_offset: offset,
        payload_end,
        length,
    })
}

fn quic_initial_keys(version: u32, dcid: &[u8]) -> Option<QuicInitialKeys> {
    let salt = match version {
        QUIC_V1 => QUIC_V1_INITIAL_SALT,
        QUIC_V2 => QUIC_V2_INITIAL_SALT,
        QUIC_DRAFT_29 => QUIC_DRAFT_29_INITIAL_SALT,
        _ => return None,
    };
    let labels: [&[u8]; 3] = if version == QUIC_V2 {
        [b"quicv2 key", b"quicv2 iv", b"quicv2 hp"]
    } else {
        [b"quic key", b"quic iv", b"quic hp"]
    };
    let hk = Hkdf::<Sha256>::new(Some(&salt), dcid);
    let mut client_initial_secret = [0; QUIC_CLIENT_INITIAL_SECRET_LEN];
    hk.expand(
        &tls13_hkdf_label(QUIC_CLIENT_INITIAL_SECRET_LEN as u16, b"client in"),
        &mut client_initial_secret,
    )
    .ok()?;

    let keys = (|| {
        let hk = Hkdf::<Sha256>::from_prk(&client_initial_secret).ok()?;
        let mut key = [0; QUIC_INITIAL_KEY_LEN];
        hk.expand(
            &tls13_hkdf_label(QUIC_INITIAL_KEY_LEN as u16, labels[0]),
            &mut key,
        )
        .ok()?;
        let mut iv = [0; QUIC_INITIAL_IV_LEN];
        hk.expand(
            &tls13_hkdf_label(QUIC_INITIAL_IV_LEN as u16, labels[1]),
            &mut iv,
        )
        .ok()?;
        let mut hp = [0; QUIC_INITIAL_HP_LEN];
        hk.expand(
            &tls13_hkdf_label(QUIC_INITIAL_HP_LEN as u16, labels[2]),
            &mut hp,
        )
        .ok()?;

        Some(QuicInitialKeys { key, iv, hp })
    })();
    client_initial_secret.zeroize();
    keys
}

fn unprotect_quic_initial_header(
    packet: &[u8],
    header: &QuicLongHeader<'_>,
    hp_key: &[u8; QUIC_INITIAL_HP_LEN],
) -> Option<QuicUnprotectedHeader> {
    let sample_offset = header.packet_number_offset.checked_add(4)?;
    let sample = packet
        .get(..header.payload_end)?
        .get(sample_offset..sample_offset + QUIC_HP_SAMPLE_LEN)?;
    let mask = aes128_encrypt_block(hp_key, sample)?;
    let first = packet[0] ^ (mask[0] & 0x0f);
    let packet_number_len = usize::from((first & 0x03) + 1);
    if header.length <= packet_number_len + QUIC_TAG_LEN {
        return None;
    }
    let packet_number_end = header.packet_number_offset.checked_add(packet_number_len)?;
    if packet_number_end > header.payload_end {
        return None;
    }

    let mut unprotected = packet[..header.packet_number_offset].to_vec();
    unprotected[0] = first;
    let mut packet_number = 0u64;
    for index in 0..packet_number_len {
        let byte = packet[header.packet_number_offset + index] ^ mask[index + 1];
        unprotected.push(byte);
        packet_number = (packet_number << 8) | u64::from(byte);
    }

    Some(QuicUnprotectedHeader {
        header: unprotected,
        packet_number,
        ciphertext_offset: packet_number_end,
        payload_end: header.payload_end,
    })
}

fn decrypt_quic_initial_packet(
    packet: &[u8],
    header: &QuicUnprotectedHeader,
    keys: &QuicInitialKeys,
) -> Option<Vec<u8>> {
    let ciphertext = packet.get(header.ciphertext_offset..header.payload_end)?;
    let mut nonce = keys.iv;
    for (index, byte) in header.packet_number.to_be_bytes().iter().enumerate() {
        nonce[4 + index] ^= byte;
    }
    let cipher = Aes128Gcm::new_from_slice(&keys.key).ok()?;
    cipher
        .decrypt(
            &Nonce::from(nonce),
            Payload {
                msg: ciphertext,
                aad: &header.header,
            },
        )
        .ok()
}

fn skip_quic_ack_frame(plaintext: &[u8], mut offset: usize, has_ecn: bool) -> Option<usize> {
    let (_, used) = read_quic_varint(plaintext, offset)?;
    offset = offset.checked_add(used)?;
    let (_, used) = read_quic_varint(plaintext, offset)?;
    offset = offset.checked_add(used)?;
    let (range_count, used) = read_quic_varint(plaintext, offset)?;
    offset = offset.checked_add(used)?;
    let (_, used) = read_quic_varint(plaintext, offset)?;
    offset = offset.checked_add(used)?;

    for _ in 0..range_count {
        let (_, used) = read_quic_varint(plaintext, offset)?;
        offset = offset.checked_add(used)?;
        let (_, used) = read_quic_varint(plaintext, offset)?;
        offset = offset.checked_add(used)?;
    }

    if has_ecn {
        for _ in 0..3 {
            let (_, used) = read_quic_varint(plaintext, offset)?;
            offset = offset.checked_add(used)?;
        }
    }

    Some(offset)
}

fn aes128_encrypt_block(key: &[u8; QUIC_INITIAL_HP_LEN], block: &[u8]) -> Option<[u8; 16]> {
    let cipher = Aes128::new_from_slice(key).ok()?;
    let mut block = aes::cipher::Block::<Aes128>::try_from(block).ok()?;
    cipher.encrypt_block(&mut block);
    Some(block.into())
}

fn sniff_tls_client_hello_handshake_sni(handshake: &[u8]) -> Option<String> {
    if handshake.len() < 4 || handshake[0] != 1 {
        return None;
    }
    let handshake_len = read_u24(handshake, 1)? as usize;
    let body_start = 4usize;
    let body_end = body_start.checked_add(handshake_len)?;
    if body_end > handshake.len() {
        return None;
    }
    sniff_tls_client_hello_body_sni(&handshake[body_start..body_end])
}

fn sniff_tls_client_hello_body_sni(body: &[u8]) -> Option<String> {
    let mut offset = 0usize;
    offset = offset.checked_add(2 + 32)?;
    let session_id_len = *body.get(offset)? as usize;
    offset = offset.checked_add(1 + session_id_len)?;
    let cipher_suites_len = read_u16(body, offset)? as usize;
    offset = offset.checked_add(2 + cipher_suites_len)?;
    let compression_methods_len = *body.get(offset)? as usize;
    offset = offset.checked_add(1 + compression_methods_len)?;
    let extensions_len = read_u16(body, offset)? as usize;
    offset += 2;
    let extensions_end = offset.checked_add(extensions_len)?;
    if extensions_end > body.len() {
        return None;
    }

    while offset + 4 <= extensions_end {
        let extension_type = read_u16(body, offset)?;
        let extension_len = read_u16(body, offset + 2)? as usize;
        offset += 4;
        let extension_end = offset.checked_add(extension_len)?;
        if extension_end > extensions_end {
            return None;
        }
        if extension_type == 0 {
            return parse_tls_sni_extension(&body[offset..extension_end]);
        }
        offset = extension_end;
    }

    None
}

fn parse_tls_sni_extension(extension: &[u8]) -> Option<String> {
    let list_len = read_u16(extension, 0)? as usize;
    if list_len + 2 > extension.len() {
        return None;
    }
    let mut offset = 2;
    let list_end = 2 + list_len;
    while offset + 3 <= list_end {
        let name_type = *extension.get(offset)?;
        let name_len = read_u16(extension, offset + 1)? as usize;
        offset += 3;
        let name_end = offset.checked_add(name_len)?;
        if name_end > list_end {
            return None;
        }
        if name_type == 0 {
            let host = std::str::from_utf8(&extension[offset..name_end]).ok()?;
            return normalize_host(host);
        }
        offset = name_end;
    }
    None
}

fn normalize_host(host: &str) -> Option<String> {
    let host = host.trim().trim_end_matches('.');
    if host.is_empty() || host.contains(char::is_whitespace) || host.starts_with('[') {
        return None;
    }
    let host_without_port = strip_port(host);
    if host_without_port.is_empty() || host_without_port.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(host_without_port.to_ascii_lowercase())
}

fn strip_port(host: &str) -> &str {
    let Some((domain, port)) = host.rsplit_once(':') else {
        return host;
    };
    if domain.contains(':') || port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return host;
    }
    domain
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes([
        *bytes.get(offset)?,
        *bytes.get(offset + 1)?,
    ]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_be_bytes([
        *bytes.get(offset)?,
        *bytes.get(offset + 1)?,
        *bytes.get(offset + 2)?,
        *bytes.get(offset + 3)?,
    ]))
}

fn read_u24(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(
        (u32::from(*bytes.get(offset)?) << 16)
            | (u32::from(*bytes.get(offset + 1)?) << 8)
            | u32::from(*bytes.get(offset + 2)?),
    )
}

fn read_quic_varint(bytes: &[u8], offset: usize) -> Option<(u64, usize)> {
    let first = *bytes.get(offset)?;
    let len = 1usize << usize::from(first >> 6);
    let raw = bytes.get(offset..offset + len)?;
    let mut value = u64::from(first & 0x3f);
    for byte in &raw[1..] {
        value = (value << 8) | u64::from(*byte);
    }
    Some((value, len))
}

fn tls13_hkdf_label(length: u16, label: &[u8]) -> Vec<u8> {
    let full_label_len = b"tls13 ".len() + label.len();
    let mut output = Vec::with_capacity(2 + 1 + full_label_len + 1);
    output.extend_from_slice(&length.to_be_bytes());
    output.push(full_label_len as u8);
    output.extend_from_slice(b"tls13 ");
    output.extend_from_slice(label);
    output.push(0);
    output
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn encode_quic_varint(value: u64, out: &mut Vec<u8>) {
        if value < 64 {
            out.push(value as u8);
        } else if value < 16384 {
            out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
        } else {
            out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
        }
    }

    fn tls_client_hello_handshake_with_sni(host: &str) -> Vec<u8> {
        let mut sni_ext = Vec::new();
        let host_bytes = host.as_bytes();
        let entry_len = 3 + host_bytes.len();
        sni_ext.extend_from_slice(&(entry_len as u16).to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host_bytes);

        let mut exts = Vec::new();
        exts.extend_from_slice(&0u16.to_be_bytes());
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0xaa; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let len = body.len() as u32;
        let mut hs = vec![1, (len >> 16) as u8, (len >> 8) as u8, len as u8];
        hs.extend_from_slice(&body);
        hs
    }

    pub(crate) fn build_quic_initial_packet(version: u32, host: &str) -> Vec<u8> {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let scid = [0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
        let hs = tls_client_hello_handshake_with_sni(host);
        let mut plaintext = vec![0x06];
        encode_quic_varint(0, &mut plaintext);
        encode_quic_varint(hs.len() as u64, &mut plaintext);
        plaintext.extend_from_slice(&hs);
        if plaintext.len() < 24 {
            plaintext.resize(24, 0);
        }

        let keys = quic_initial_keys(version, &dcid).unwrap();
        let first_byte = if version == QUIC_V2 { 0xd0 } else { 0xc0 };
        let mut header = vec![first_byte];
        header.extend_from_slice(&version.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend_from_slice(&dcid);
        header.push(scid.len() as u8);
        header.extend_from_slice(&scid);
        encode_quic_varint(0, &mut header);
        encode_quic_varint((1 + plaintext.len() + QUIC_TAG_LEN) as u64, &mut header);
        let pn_offset = header.len();
        let pn = 0u8;
        header.push(pn);

        let mut nonce = keys.iv;
        nonce[11] ^= pn;
        let cipher = Aes128Gcm::new_from_slice(&keys.key).unwrap();
        let ciphertext = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &plaintext,
                    aad: &header,
                },
            )
            .unwrap();

        let mut packet = header;
        packet.extend_from_slice(&ciphertext);
        let sample = &packet[pn_offset + 4..pn_offset + 4 + QUIC_HP_SAMPLE_LEN];
        let mask = aes128_encrypt_block(&keys.hp, sample).unwrap();
        packet[0] ^= mask[0] & 0x0f;
        packet[pn_offset] ^= mask[1];
        packet
    }

    #[test]
    fn sniffs_quic_v1_and_v2_initial_sni() {
        let v1 = build_quic_initial_packet(QUIC_V1, "Quic.Example.COM.");
        assert_eq!(
            sniff_quic_initial_sni(&v1).as_deref(),
            Some("quic.example.com")
        );

        let v2 = build_quic_initial_packet(QUIC_V2, "v2.example.org");
        assert_eq!(
            sniff_quic_initial_sni(&v2).as_deref(),
            Some("v2.example.org")
        );
    }

    #[test]
    fn rejects_non_quic_and_truncated_or_corrupt_packets() {
        assert_eq!(
            sniff_quic_initial_sni(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"),
            None
        );
        assert_eq!(sniff_quic_initial_sni(b"\x16\x03\x01\x00\x05hello"), None);

        let mut pkt = build_quic_initial_packet(QUIC_V1, "quic.example");
        assert_eq!(sniff_quic_initial_sni(&pkt[..pkt.len() - 1]), None);
        let last = pkt.len() - 1;
        pkt[last] ^= 0xff;
        assert_eq!(sniff_quic_initial_sni(&pkt), None);
    }
}
