//! Xray-core compatible CLI utility subcommands (`mldsa65`, `mlkem768`,
//! `vlessenc`, `wg`, `x25519`, `uuid`, `tls`, `base64`).

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use ml_dsa::Keypair;
use rand::RngCore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, NamedGroup, SignatureScheme};
use sha2::{Digest, Sha256};
use x509_parser::extensions::ParsedExtension;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::{program_name, usage_error};

/// Writes to stdout, ignoring a closed pipe (`xray-server ... | head`).
macro_rules! outln {
    ($($arg:tt)*) => {{
        let _ = writeln!(std::io::stdout(), $($arg)*);
    }};
}

pub fn dispatch(cmd: &str, args: &[String]) -> Option<ExitCode> {
    match cmd {
        "mldsa65" => Some(run_mldsa65(args)),
        "mlkem768" => Some(run_mlkem768(args)),
        "vlessenc" => Some(run_vlessenc(args)),
        "wg" => Some(run_wg(args)),
        "x25519" => Some(run_x25519(args)),
        "uuid" => Some(run_uuid(args)),
        "tls" => Some(run_tls(args)),
        "base64" => Some(run_base64(args)),
        _ => None,
    }
}

pub fn print_help(topic: Option<&str>) -> ExitCode {
    let name = program_name();
    match topic {
        Some("mldsa65") => {
            outln!("usage: {name} mldsa65 [-i \"seed (base64.RawURLEncoding)\"]");
            outln!();
            outln!("Generate key pair for ML-DSA-65 post-quantum signature (REALITY).");
        }
        Some("mlkem768") => {
            outln!("usage: {name} mlkem768 [-i \"seed (base64.RawURLEncoding)\"]");
            outln!();
            outln!(
                "Generate key pair for ML-KEM-768 post-quantum key exchange (VLESS Encryption)."
            );
        }
        Some("vlessenc") => {
            outln!("usage: {name} vlessenc");
            outln!();
            outln!("Generate decryption/encryption json pair (VLESS Encryption).");
        }
        Some("wg") => {
            outln!("usage: {name} wg [-i \"private key (base64.StdEncoding)\"]");
            outln!();
            outln!("Generate key pair for X25519 key exchange (WireGuard).");
        }
        Some("x25519") => {
            outln!("usage: {name} x25519 [-i \"private key (base64.RawURLEncoding)\"] [--std-encoding]");
            outln!();
            outln!("Generate key pair for X25519 key exchange (REALITY, VLESS Encryption).");
        }
        Some("uuid") => {
            outln!("usage: {name} uuid [-i \"example\"]");
            outln!();
            outln!("Generate UUIDv4 or UUIDv5 (VLESS).");
        }
        Some("tls") => {
            outln!("usage: {name} tls <cert|ech|hash|ping> [options]");
            outln!();
            outln!("Commands:");
            outln!("  cert   Generate TLS certificates");
            outln!("  ech    Generate TLS-ECH certificates");
            outln!("  hash   Calculate TLS certificate hash");
            outln!("  ping   Ping the domain with TLS handshake");
        }
        Some("base64") => {
            outln!("usage: {name} base64 <encode|decode> [options]");
            outln!();
            outln!("Commands:");
            outln!("  encode  Encode as Base64");
            outln!("  decode  Decode Base64");
        }
        Some("api") => crate::api_cli::print_help(None),
        _ => crate::print_usage(),
    }
    ExitCode::SUCCESS
}

fn parse_bool_flag(name: &str, value: Option<&str>) -> Result<bool, String> {
    match value {
        None | Some("1" | "t" | "T" | "true" | "TRUE" | "True") => Ok(true),
        Some("0" | "f" | "F" | "false" | "FALSE" | "False") => Ok(false),
        Some(other) => Err(format!("invalid boolean value {other:?} for -{name}")),
    }
}

/// Parses a single-value flag `-name val` or `-name=val` (accepting `--name` too).
fn take_flag_value<'a>(
    arg: &'a str,
    iter: &mut std::slice::Iter<'a, String>,
    expected: &[&str],
) -> Result<Option<&'a str>, String> {
    let trimmed = arg.trim_start_matches('-');
    if let Some((k, v)) = trimmed.split_once('=') {
        if expected.contains(&k) {
            return Ok(Some(v));
        }
        return Ok(None);
    }
    if expected.contains(&trimmed) {
        let Some(next) = iter.next() else {
            return Err(format!("flag needs an argument: {arg}"));
        };
        return Ok(Some(next.as_str()));
    }
    Ok(None)
}

pub fn run_uuid(args: &[String]) -> ExitCode {
    let mut input = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if !arg.starts_with('-') {
            continue;
        }
        match take_flag_value(arg, &mut iter, &["i"]) {
            Ok(Some(v)) => input = Some(v.to_owned()),
            Ok(None) => {
                return usage_error(
                    format!("flag provided but not defined: {arg}"),
                    &format!("{} uuid [-i \"example\"]", program_name()),
                );
            }
            Err(err) => {
                return usage_error(err, &format!("{} uuid [-i \"example\"]", program_name()));
            }
        }
    }
    let value = match input.as_deref() {
        None | Some("") => uuid::Uuid::new_v4().to_string(),
        Some(text) if text.len() <= 30 => {
            uuid::Uuid::new_v5(&uuid::Uuid::nil(), text.as_bytes()).to_string()
        }
        Some(_) => {
            outln!("Input must be within 30 bytes.");
            return ExitCode::SUCCESS;
        }
    };
    outln!("{value}");
    ExitCode::SUCCESS
}

pub fn run_x25519(args: &[String]) -> ExitCode {
    run_curve25519_cli(false, args)
}

pub fn run_wg(args: &[String]) -> ExitCode {
    run_curve25519_cli(true, args)
}

fn run_curve25519_cli(force_std_encoding: bool, args: &[String]) -> ExitCode {
    let usage = if force_std_encoding {
        format!(
            "{} wg [-i \"private key (base64.StdEncoding)\"]",
            program_name()
        )
    } else {
        format!(
            "{} x25519 [-i \"private key (base64.RawURLEncoding)\"] [--std-encoding]",
            program_name()
        )
    };
    let mut custom_i = None;
    let mut std_encoding = force_std_encoding;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if !arg.starts_with('-') {
            continue;
        }
        match take_flag_value(arg, &mut iter, &["i"]) {
            Ok(Some(v)) => {
                custom_i = (!v.is_empty()).then(|| v.to_owned());
                continue;
            }
            Ok(None) => {}
            Err(err) => return usage_error(err, &usage),
        }
        let name = arg.trim_start_matches('-');
        if !force_std_encoding {
            if let Some(rest) = name.strip_prefix("std-encoding") {
                if rest.is_empty() {
                    std_encoding = true;
                    continue;
                } else if let Some(val) = rest.strip_prefix('=') {
                    match parse_bool_flag("std-encoding", Some(val)) {
                        Ok(b) => {
                            std_encoding = b;
                            continue;
                        }
                        Err(err) => return usage_error(err, &usage),
                    }
                }
            }
        }
        return usage_error(format!("flag provided but not defined: {arg}"), &usage);
    }

    match generate_or_derive_x25519(custom_i.as_deref(), std_encoding) {
        Ok((private, public, hash)) => {
            outln!("PrivateKey: {private}");
            outln!("Password (PublicKey): {public}");
            outln!("Hash32: {hash}");
        }
        Err(message) => {
            outln!("{message}");
        }
    }
    ExitCode::SUCCESS
}

pub fn generate_or_derive_x25519(
    custom_i: Option<&str>,
    std_encoding: bool,
) -> Result<(String, String, String), String> {
    let encoding = if std_encoding {
        &STANDARD
    } else {
        &URL_SAFE_NO_PAD
    };
    let mut private = [0u8; 32];
    match custom_i {
        Some(custom) => {
            let Ok(decoded) = encoding.decode(custom.as_bytes()) else {
                return Err("Invalid length of X25519 private key.".into());
            };
            if decoded.len() != 32 {
                return Err("Invalid length of X25519 private key.".into());
            }
            private.copy_from_slice(&decoded);
        }
        None => {
            rand::rngs::OsRng.fill_bytes(&mut private);
        }
    }
    private[0] &= 248;
    private[31] &= 127;
    private[31] |= 64;
    let secret = x25519_dalek::StaticSecret::from(private);
    let public = x25519_dalek::PublicKey::from(&secret);
    let hash = blake3::hash(public.as_bytes());
    Ok((
        encoding.encode(private),
        encoding.encode(public.as_bytes()),
        encoding.encode(hash.as_bytes()),
    ))
}

pub fn run_mldsa65(args: &[String]) -> ExitCode {
    let usage = format!(
        "{} mldsa65 [-i \"seed (base64.RawURLEncoding)\"]",
        program_name()
    );
    let mut custom_i = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if !arg.starts_with('-') {
            continue;
        }
        match take_flag_value(arg, &mut iter, &["i"]) {
            Ok(Some(v)) => custom_i = (!v.is_empty()).then(|| v.to_owned()),
            Ok(None) => {
                return usage_error(format!("flag provided but not defined: {arg}"), &usage);
            }
            Err(err) => return usage_error(err, &usage),
        }
    }
    match generate_or_derive_mldsa65(custom_i.as_deref()) {
        Ok((seed, verify)) => {
            outln!("Seed: {seed}");
            outln!("Verify: {verify}");
        }
        Err(msg) => {
            outln!("{msg}");
        }
    }
    ExitCode::SUCCESS
}

pub fn generate_or_derive_mldsa65(custom_i: Option<&str>) -> Result<(String, String), String> {
    let mut seed = [0u8; 32];
    match custom_i {
        Some(custom) if !custom.is_empty() => {
            let Ok(decoded) = URL_SAFE_NO_PAD.decode(custom.as_bytes()) else {
                return Err("Invalid length of ML-DSA-65 seed.".into());
            };
            if decoded.len() != 32 {
                return Err("Invalid length of ML-DSA-65 seed.".into());
            }
            seed.copy_from_slice(&decoded);
        }
        _ => {
            rand::rngs::OsRng.fill_bytes(&mut seed);
        }
    }
    let signing_key = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed.into());
    let verify_bytes = signing_key.verifying_key().encode();
    Ok((
        URL_SAFE_NO_PAD.encode(seed),
        URL_SAFE_NO_PAD.encode(verify_bytes.as_slice()),
    ))
}

pub fn run_mlkem768(args: &[String]) -> ExitCode {
    let usage = format!(
        "{} mlkem768 [-i \"seed (base64.RawURLEncoding)\"]",
        program_name()
    );
    let mut custom_i = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if !arg.starts_with('-') {
            continue;
        }
        match take_flag_value(arg, &mut iter, &["i"]) {
            Ok(Some(v)) => custom_i = (!v.is_empty()).then(|| v.to_owned()),
            Ok(None) => {
                return usage_error(format!("flag provided but not defined: {arg}"), &usage);
            }
            Err(err) => return usage_error(err, &usage),
        }
    }
    match generate_or_derive_mlkem768(custom_i.as_deref()) {
        Ok((seed, client, hash32)) => {
            outln!("Seed: {seed}");
            outln!("Client: {client}");
            outln!("Hash32: {hash32}");
        }
        Err(msg) => {
            outln!("{msg}");
        }
    }
    ExitCode::SUCCESS
}

pub fn generate_or_derive_mlkem768(
    custom_i: Option<&str>,
) -> Result<(String, String, String), String> {
    let input_seed = match custom_i {
        Some(custom) if !custom.is_empty() => {
            let Ok(decoded) = URL_SAFE_NO_PAD.decode(custom.as_bytes()) else {
                return Err("Invalid length of ML-KEM-768 seed.".into());
            };
            let Ok(arr): Result<[u8; 64], _> = decoded.try_into() else {
                return Err("Invalid length of ML-KEM-768 seed.".into());
            };
            Some(arr)
        }
        _ => None,
    };
    let (seed, client, hash32) = xray_vless_encryption::generate_mlkem768_keypair(input_seed);
    Ok((
        URL_SAFE_NO_PAD.encode(seed),
        URL_SAFE_NO_PAD.encode(client),
        URL_SAFE_NO_PAD.encode(hash32),
    ))
}

pub fn run_vlessenc(args: &[String]) -> ExitCode {
    if let Some(arg) = args.iter().find(|a| a.starts_with('-')) {
        return usage_error(
            format!("flag provided but not defined: {arg}"),
            &format!("{} vlessenc", program_name()),
        );
    }
    outln!("{}", format_vlessenc_output());
    ExitCode::SUCCESS
}

pub fn format_vlessenc_output() -> String {
    let (server_key, client_key, _) =
        generate_or_derive_x25519(None, false).expect("OsRng X25519 keygen");
    let (seed_pq, client_pq, _) = xray_vless_encryption::generate_mlkem768_keypair(None);
    let server_key_pq = URL_SAFE_NO_PAD.encode(seed_pq);
    let client_key_pq = URL_SAFE_NO_PAD.encode(client_pq);
    format!(
        "Choose one Authentication to use, do not mix them. Ephemeral key exchange is Post-Quantum safe anyway.\n\n\
        Authentication: X25519, not Post-Quantum\n\
        \"decryption\": \"mlkem768x25519plus.native.600s.{server_key}\"\n\
        \"encryption\": \"mlkem768x25519plus.native.0rtt.{client_key}\"\n\n\
        Authentication: ML-KEM-768, Post-Quantum\n\
        \"decryption\": \"mlkem768x25519plus.native.600s.{server_key_pq}\"\n\
        \"encryption\": \"mlkem768x25519plus.native.0rtt.{client_key_pq}\""
    )
}

pub fn run_base64(args: &[String]) -> ExitCode {
    let Some(sub) = args.first().map(String::as_str) else {
        return print_help(Some("base64"));
    };
    match sub {
        "encode" => run_base64_encode(&args[1..]),
        "decode" => run_base64_decode(&args[1..]),
        "-h" | "-help" | "--help" | "help" => print_help(Some("base64")),
        other => {
            eprintln!("{} base64 {other}: unknown command", program_name());
            eprintln!("run `{} help base64` for usage", program_name());
            ExitCode::from(2u8)
        }
    }
}

fn read_input_source(source: &str) -> Result<Vec<u8>, String> {
    if source == "-" || source == "stdin:" {
        let mut buf = Vec::new();
        std::io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed to read input: {e}"))?;
        Ok(buf)
    } else {
        std::fs::read(source).map_err(|e| format!("failed to read input: {e}"))
    }
}

pub fn encode_xray_base64(data: &[u8], gzip: bool) -> Result<String, String> {
    if !gzip {
        return Ok(format!("base64:{}", STANDARD.encode(data)));
    }
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder
        .write_all(data)
        .map_err(|e| format!("failed to compress gzip: {e}"))?;
    let compressed = encoder
        .finish()
        .map_err(|e| format!("failed to compress gzip: {e}"))?;
    Ok(format!("base64+gzip:{}", STANDARD.encode(compressed)))
}

pub fn decode_xray_base64(raw: &str, force_gzip: bool) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    let (payload, is_gzip) = if let Some(rest) = trimmed.strip_prefix("base64+gzip:") {
        (rest, true)
    } else if let Some(rest) = trimmed.strip_prefix("base64:") {
        (rest, force_gzip)
    } else {
        (trimmed, force_gzip)
    };
    let decoded = STANDARD
        .decode(payload.as_bytes())
        .map_err(|e| format!("failed to decode base64: {e}"))?;
    if !is_gzip {
        return Ok(decoded);
    }
    let mut decoder = GzDecoder::new(&decoded[..]);
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .map_err(|e| format!("failed to decompress gzip: {e}"))?;
    Ok(out)
}

fn run_base64_encode(args: &[String]) -> ExitCode {
    let usage = format!(
        "{} base64 encode [-gzip] <input-file | - | stdin:>",
        program_name()
    );
    let mut gzip = false;
    let mut positional = Vec::new();
    for arg in args {
        if arg.starts_with('-') && arg != "-" {
            let name = arg.trim_start_matches('-');
            if let Some(rest) = name.strip_prefix("gzip") {
                if rest.is_empty() {
                    gzip = true;
                    continue;
                } else if let Some(v) = rest.strip_prefix('=') {
                    match parse_bool_flag("gzip", Some(v)) {
                        Ok(b) => {
                            gzip = b;
                            continue;
                        }
                        Err(e) => return usage_error(e, &usage),
                    }
                }
            }
            return usage_error(format!("flag provided but not defined: {arg}"), &usage);
        }
        positional.push(arg.as_str());
    }
    if positional.len() != 1 {
        eprintln!("usage: {usage}");
        return ExitCode::from(2u8);
    }
    let data = match read_input_source(positional[0]) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    match encode_xray_base64(&data, gzip) {
        Ok(encoded) => {
            outln!("{encoded}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn run_base64_decode(args: &[String]) -> ExitCode {
    let usage = format!(
        "{} base64 decode [-gzip] <value | - | stdin:> [output-file]",
        program_name()
    );
    let mut gzip = false;
    let mut positional = Vec::new();
    for arg in args {
        if arg.starts_with('-') && arg != "-" {
            let name = arg.trim_start_matches('-');
            if let Some(rest) = name.strip_prefix("gzip") {
                if rest.is_empty() {
                    gzip = true;
                    continue;
                } else if let Some(v) = rest.strip_prefix('=') {
                    match parse_bool_flag("gzip", Some(v)) {
                        Ok(b) => {
                            gzip = b;
                            continue;
                        }
                        Err(e) => return usage_error(e, &usage),
                    }
                }
            }
            return usage_error(format!("flag provided but not defined: {arg}"), &usage);
        }
        positional.push(arg.as_str());
    }
    if positional.is_empty() || positional.len() > 2 {
        eprintln!("usage: {usage}");
        return ExitCode::from(2u8);
    }
    let raw = if positional[0] == "-" || positional[0] == "stdin:" {
        let mut s = String::new();
        if let Err(e) = std::io::stdin().read_to_string(&mut s) {
            eprintln!("failed to read input: {e}");
            return ExitCode::FAILURE;
        }
        s
    } else {
        positional[0].to_owned()
    };
    let decoded = match decode_xray_base64(&raw, gzip) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("failed to decode input: {e}");
            return ExitCode::FAILURE;
        }
    };
    let res = if positional.len() == 2 && positional[1] != "-" {
        std::fs::write(positional[1], &decoded)
    } else {
        std::io::stdout().write_all(&decoded)
    };
    if let Err(e) = res {
        eprintln!("failed to write decoded output: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

pub fn run_tls(args: &[String]) -> ExitCode {
    let Some(sub) = args.first().map(String::as_str) else {
        return print_help(Some("tls"));
    };
    match sub {
        "cert" => run_tls_cert(&args[1..]),
        "ech" => run_tls_ech(&args[1..]),
        "hash" => run_tls_hash(&args[1..]),
        "ping" => run_tls_ping(&args[1..]),
        "-h" | "-help" | "--help" | "help" => print_help(Some("tls")),
        other => {
            eprintln!("{} tls {other}: unknown command", program_name());
            eprintln!("run `{} help tls` for usage", program_name());
            ExitCode::from(2u8)
        }
    }
}

/// Parses a Go `time.ParseDuration` string (e.g., `240h`, `1h30m`, `500ms`).
pub fn parse_go_duration(input: &str) -> Result<Duration, String> {
    if input.is_empty() {
        return Err("invalid duration \"\"".into());
    }
    let s = input.trim();
    if s.starts_with('-') {
        return Err(format!("duration must not be negative: {input}"));
    }
    let s = s.strip_prefix('+').unwrap_or(s);
    if s == "0" {
        return Ok(Duration::ZERO);
    }
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut total_ns: f64 = 0.0;
    while i < bytes.len() {
        let num_start = i;
        let mut saw_digit = false;
        let mut saw_dot = false;
        while i < bytes.len() {
            match bytes[i] {
                b'0'..=b'9' => {
                    saw_digit = true;
                    i += 1;
                }
                b'.' if !saw_dot => {
                    saw_dot = true;
                    i += 1;
                }
                _ => break,
            }
        }
        if !saw_digit {
            return Err(format!("invalid duration {input:?}"));
        }
        let val: f64 = s[num_start..i]
            .parse()
            .map_err(|_| format!("invalid duration {input:?}"))?;
        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() && bytes[i] != b'.' {
            i += 1;
        }
        let unit = &s[unit_start..i];
        let mult_ns = match unit {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            "m" => 60.0 * 1_000_000_000.0,
            "h" => 3600.0 * 1_000_000_000.0,
            _ => return Err(format!("unknown unit {unit:?} in duration {input:?}")),
        };
        total_ns += val * mult_ns;
    }
    if !total_ns.is_finite() || total_ns < 0.0 || total_ns > (u64::MAX as f64) {
        return Err(format!("duration overflow: {input:?}"));
    }
    Ok(Duration::from_nanos(total_ns as u64))
}

pub fn generate_tls_cert(
    domains: &[String],
    common_name: &str,
    org: &str,
    is_ca: bool,
    expire: Duration,
) -> Result<(String, String), String> {
    let mut params = rcgen::CertificateParams::new(domains.to_vec())
        .map_err(|e| format!("failed to build cert params: {e}"))?;
    let now = SystemTime::now();
    params.not_before = now.into();
    params.not_after = (now + expire).into();
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, common_name);
    dn.push(rcgen::DnType::OrganizationName, org);
    params.distinguished_name = dn;
    if is_ca {
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::KeyEncipherment,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
    }
    let key_pair =
        rcgen::KeyPair::generate().map_err(|e| format!("failed to generate key pair: {e}"))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("failed to sign certificate: {e}"))?;
    Ok((cert.pem(), key_pair.serialize_pem()))
}

fn run_tls_cert(args: &[String]) -> ExitCode {
    let usage = format!(
        "{} tls cert [--ca] [--domain=example.com] [--expire=240h]",
        program_name()
    );
    let mut domains: Vec<String> = Vec::new();
    let mut common_name = "Xray Inc".to_owned();
    let mut org = "Xray Inc".to_owned();
    let mut is_ca = false;
    let mut json_out = true;
    let mut file_out = String::new();
    let mut expire = Duration::from_secs(24 * 3600 * 90);

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if !arg.starts_with('-') {
            continue;
        }
        match take_flag_value(arg, &mut iter, &["domain"]) {
            Ok(Some(v)) => {
                if v.is_empty() {
                    eprintln!("empty value");
                    return ExitCode::FAILURE;
                }
                domains.push(v.to_owned());
                continue;
            }
            Ok(None) => {}
            Err(e) => return usage_error(e, &usage),
        }
        match take_flag_value(arg, &mut iter, &["name"]) {
            Ok(Some(v)) => {
                common_name = v.to_owned();
                continue;
            }
            Ok(None) => {}
            Err(e) => return usage_error(e, &usage),
        }
        match take_flag_value(arg, &mut iter, &["org"]) {
            Ok(Some(v)) => {
                org = v.to_owned();
                continue;
            }
            Ok(None) => {}
            Err(e) => return usage_error(e, &usage),
        }
        match take_flag_value(arg, &mut iter, &["file"]) {
            Ok(Some(v)) => {
                file_out = v.to_owned();
                continue;
            }
            Ok(None) => {}
            Err(e) => return usage_error(e, &usage),
        }
        match take_flag_value(arg, &mut iter, &["expire"]) {
            Ok(Some(v)) => match parse_go_duration(v) {
                Ok(d) => {
                    expire = d;
                    continue;
                }
                Err(e) => return usage_error(e, &usage),
            },
            Ok(None) => {}
            Err(e) => return usage_error(e, &usage),
        }
        let name = arg.trim_start_matches('-');
        if let Some(rest) = name.strip_prefix("ca") {
            if rest.is_empty() {
                is_ca = true;
                continue;
            } else if let Some(v) = rest.strip_prefix('=') {
                match parse_bool_flag("ca", Some(v)) {
                    Ok(b) => {
                        is_ca = b;
                        continue;
                    }
                    Err(e) => return usage_error(e, &usage),
                }
            }
        }
        if let Some(rest) = name.strip_prefix("json") {
            if rest.is_empty() {
                json_out = true;
                continue;
            } else if let Some(v) = rest.strip_prefix('=') {
                match parse_bool_flag("json", Some(v)) {
                    Ok(b) => {
                        json_out = b;
                        continue;
                    }
                    Err(e) => return usage_error(e, &usage),
                }
            }
        }
        return usage_error(format!("flag provided but not defined: {arg}"), &usage);
    }

    let (cert_pem, key_pem) = match generate_tls_cert(&domains, &common_name, &org, is_ca, expire) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("failed to generate TLS certificate: {e}");
            return ExitCode::FAILURE;
        }
    };
    if json_out {
        let cert_lines: Vec<String> = cert_pem.trim().lines().map(str::to_owned).collect();
        let key_lines: Vec<String> = key_pem.trim().lines().map(str::to_owned).collect();
        let j = serde_json::json!({
            "certificate": cert_lines,
            "key": key_lines,
        });
        if let Ok(text) = serde_json::to_string_pretty(&j) {
            outln!("{text}");
        }
    }
    if !file_out.is_empty() {
        if let Err(e) = std::fs::write(format!("{file_out}.crt"), cert_pem.as_bytes())
            .and_then(|_| std::fs::write(format!("{file_out}.key"), key_pem.as_bytes()))
        {
            eprintln!("failed to save file: {e}");
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

/// Encodes DER/binary bytes into a standard 64-column PEM block.
fn encode_pem_block(label: &str, data: &[u8]) -> String {
    let b64 = STANDARD.encode(data);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn marshal_ech_config(config_id: u8, domain: &str, kem_id: u16, public_key: &[u8]) -> Vec<u8> {
    // 9 HPKE symmetric cipher suites matching Xray-core's `generateECHKeySet`:
    // KDF in [SHA256(1), SHA384(2), SHA512(3)], AEAD in [AES128GCM(1), AES256GCM(2), ChaCha20Poly1305(3)].
    let mut suites = Vec::with_capacity(9 * 4);
    for kdf in [1u16, 2, 3] {
        for aead in [1u16, 2, 3] {
            suites.extend_from_slice(&kdf.to_be_bytes());
            suites.extend_from_slice(&aead.to_be_bytes());
        }
    }
    let pub_name = domain.as_bytes();
    let mut body = Vec::new();
    body.push(config_id);
    body.extend_from_slice(&kem_id.to_be_bytes());
    body.extend_from_slice(&(public_key.len() as u16).to_be_bytes());
    body.extend_from_slice(public_key);
    body.extend_from_slice(&(suites.len() as u16).to_be_bytes());
    body.extend_from_slice(&suites);
    body.push(0); // MaxNameLength = 0
    body.push(pub_name.len() as u8);
    body.extend_from_slice(pub_name);
    body.extend_from_slice(&0u16.to_be_bytes()); // Extensions length = 0

    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&0xfe0du16.to_be_bytes()); // ExtensionEncryptedClientHello
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

pub struct EchKeyEntry {
    pub config: Vec<u8>,
}

/// Parses Xray-core / Go `ECHServerKeys` wire format (`u16 sk_len || sk || u16 cfg_len || cfg`, repeated)
/// and returns each entry.
pub fn parse_ech_server_keys(data: &[u8]) -> Result<Vec<EchKeyEntry>, String> {
    let mut pos = 0usize;
    let mut entries = Vec::new();
    while pos < data.len() {
        if pos + 2 > data.len() {
            return Err("goech: invalid length".into());
        }
        let sk_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        if pos + sk_len + 2 > data.len() {
            return Err("goech: invalid length".into());
        }
        let _sk = &data[pos..pos + sk_len];
        pos += sk_len;
        let cfg_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        if pos + cfg_len > data.len() {
            return Err("goech: invalid length".into());
        }
        let cfg = data[pos..pos + cfg_len].to_vec();
        pos += cfg_len;
        entries.push(EchKeyEntry { config: cfg });
    }
    Ok(entries)
}

pub fn generate_or_restore_ech(
    server_name: &str,
    input_keys_b64: Option<&str>,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    match input_keys_b64 {
        Some(b64) if !b64.is_empty() => {
            let key_buffer = STANDARD
                .decode(b64.as_bytes())
                .map_err(|e| format!("Failed to decode ECHServerKeys: {e}"))?;
            let entries = parse_ech_server_keys(&key_buffer)
                .map_err(|e| format!("Failed to decode ECHServerKeys: {e}"))?;
            let mut config_buffer = Vec::new();
            for entry in entries {
                config_buffer.extend_from_slice(&(entry.config.len() as u16).to_be_bytes());
                config_buffer.extend_from_slice(&entry.config);
            }
            Ok((config_buffer, key_buffer))
        }
        _ => {
            if server_name.len() > 255 {
                return Err("serverName exceeds 255 bytes".into());
            }
            let mut priv_bytes = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut priv_bytes);
            // Match Go `crypto/ecdh.X25519().NewPrivateKey(priv)` which keeps the raw
            // key slice intact while deriving the public key via clamped scalar mult.
            let secret = x25519_dalek::StaticSecret::from(priv_bytes);
            let public = x25519_dalek::PublicKey::from(&secret);
            let cfg = marshal_ech_config(0, server_name, 0x0020, public.as_bytes());
            let mut config_buffer = Vec::with_capacity(2 + cfg.len());
            config_buffer.extend_from_slice(&(cfg.len() as u16).to_be_bytes());
            config_buffer.extend_from_slice(&cfg);

            let mut key_buffer = Vec::with_capacity(4 + priv_bytes.len() + cfg.len());
            key_buffer.extend_from_slice(&(priv_bytes.len() as u16).to_be_bytes());
            key_buffer.extend_from_slice(&priv_bytes);
            key_buffer.extend_from_slice(&(cfg.len() as u16).to_be_bytes());
            key_buffer.extend_from_slice(&cfg);
            Ok((config_buffer, key_buffer))
        }
    }
}

fn run_tls_ech(args: &[String]) -> ExitCode {
    let usage = format!(
        "{} tls ech [--serverName (string)] [--pem] [-i \"ECHServerKeys (base64.StdEncoding)\"]",
        program_name()
    );
    let mut server_name = "cloudflare-ech.com".to_owned();
    let mut input_keys = None;
    let mut pem_output = false;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if !arg.starts_with('-') {
            continue;
        }
        match take_flag_value(arg, &mut iter, &["i"]) {
            Ok(Some(v)) => {
                input_keys = Some(v.to_owned());
                continue;
            }
            Ok(None) => {}
            Err(e) => return usage_error(e, &usage),
        }
        match take_flag_value(arg, &mut iter, &["serverName"]) {
            Ok(Some(v)) => {
                server_name = v.to_owned();
                continue;
            }
            Ok(None) => {}
            Err(e) => return usage_error(e, &usage),
        }
        let name = arg.trim_start_matches('-');
        if let Some(rest) = name.strip_prefix("pem") {
            if rest.is_empty() {
                pem_output = true;
                continue;
            } else if let Some(v) = rest.strip_prefix('=') {
                match parse_bool_flag("pem", Some(v)) {
                    Ok(b) => {
                        pem_output = b;
                        continue;
                    }
                    Err(e) => return usage_error(e, &usage),
                }
            }
        }
        return usage_error(format!("flag provided but not defined: {arg}"), &usage);
    }

    match generate_or_restore_ech(&server_name, input_keys.as_deref()) {
        Ok((config_buf, key_buf)) => {
            if pem_output {
                let _ = std::io::stdout()
                    .write_all(encode_pem_block("ECH CONFIGS", &config_buf).as_bytes());
                let _ =
                    std::io::stdout().write_all(encode_pem_block("ECH KEYS", &key_buf).as_bytes());
            } else {
                outln!("ECH config list: ");
                outln!("{}", STANDARD.encode(&config_buf));
                outln!("ECH server keys: ");
                outln!("{}", STANDARD.encode(&key_buf));
            }
        }
        Err(msg) => {
            outln!("{msg}");
        }
    }
    ExitCode::SUCCESS
}

pub fn cert_hashes_from_bytes(cert_content: &[u8]) -> Result<Vec<(String, String)>, String> {
    let mut ders: Vec<Vec<u8>> = Vec::new();
    if cert_content.windows(5).any(|w| w == b"BEGIN") {
        let mut cursor = cert_content;
        while let Ok(Some((_, der))) = rustls::pki_types::pem::from_buf(&mut cursor) {
            ders.push(der);
        }
    } else {
        let mut rest = cert_content;
        while !rest.is_empty() {
            let (rem, _) = X509Certificate::from_der(rest)
                .map_err(|e| format!("Unable to parse certificates: {e}"))?;
            let consumed = rest.len() - rem.len();
            ders.push(rest[..consumed].to_vec());
            rest = rem;
        }
    }
    if ders.is_empty() {
        return Err("No certificates found".into());
    }
    let mut result = Vec::with_capacity(ders.len());
    for der in &ders {
        let (_, cert) = X509Certificate::from_der(der)
            .map_err(|e| format!("Unable to decode certificate: {e}"))?;
        let cn = cert
            .subject()
            .iter_common_name()
            .next()
            .and_then(|a| a.as_str().ok())
            .unwrap_or("")
            .to_owned();
        let hash = Sha256::digest(der);
        let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        result.push((cn, hex));
    }
    Ok(result)
}

fn run_tls_hash(args: &[String]) -> ExitCode {
    let usage = format!("{} tls hash --cert <cert.pem>", program_name());
    let mut cert_path = "fullchain.pem".to_owned();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if !arg.starts_with('-') {
            continue;
        }
        match take_flag_value(arg, &mut iter, &["cert"]) {
            Ok(Some(v)) => cert_path = v.to_owned(),
            Ok(None) => {
                return usage_error(format!("flag provided but not defined: {arg}"), &usage)
            }
            Err(e) => return usage_error(e, &usage),
        }
    }
    let content = match std::fs::read(&cert_path) {
        Ok(c) => c,
        Err(e) => {
            outln!("{e}");
            return ExitCode::SUCCESS;
        }
    };
    match cert_hashes_from_bytes(&content) {
        Ok(entries) => {
            let labels: Vec<String> = entries
                .iter()
                .enumerate()
                .map(|(i, (cn, _))| {
                    if i == 0 {
                        "Leaf SHA256:".to_owned()
                    } else {
                        format!("CA <{cn}> SHA256:")
                    }
                })
                .collect();
            let width = labels.iter().map(String::len).max().unwrap_or(0) + 2;
            for (label, (_, hex)) in labels.into_iter().zip(entries) {
                outln!("{label:<width$}{hex}");
            }
        }
        Err(e) => {
            outln!("{e}");
        }
    }
    ExitCode::SUCCESS
}

#[derive(Debug)]
struct NoVerifyCertVerifier;

impl ServerCertVerifier for NoVerifyCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn split_host_port_default(input: &str, default_port: u16) -> Result<(String, u16), String> {
    if let Ok(addr) = input.parse::<SocketAddr>() {
        return Ok((addr.ip().to_string(), addr.port()));
    }
    if let Some(rest) = input.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            if tail.is_empty() {
                return Ok((host.to_owned(), default_port));
            }
            if let Some(port_str) = tail.strip_prefix(':') {
                let port: u16 = port_str
                    .parse()
                    .map_err(|_| format!("invalid port in {input:?}"))?;
                return Ok((host.to_owned(), port));
            }
        }
        return Err(format!("invalid host:port {input:?}"));
    }
    if let Some((host, port_str)) = input.rsplit_once(':') {
        if !host.contains(':') {
            let port: u16 = port_str
                .parse()
                .map_err(|_| format!("invalid port in {input:?}"))?;
            return Ok((host.to_owned(), port));
        }
    }
    Ok((input.to_owned(), default_port))
}

fn describe_kx_group(
    group: Option<&'static dyn rustls::crypto::SupportedKxGroup>,
) -> (bool, String) {
    let Some(g) = group else {
        return (false, "RSA Exchange".to_owned());
    };
    let pq = g.name() == NamedGroup::X25519MLKEM768;
    (pq, format!("{:?}", g.name()))
}

fn print_ping_details(
    version: Option<rustls::ProtocolVersion>,
    kx: Option<&'static dyn rustls::crypto::SupportedKxGroup>,
    certs: &[CertificateDer<'_>],
) {
    let ver_str = match version {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLS 1.3",
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLS 1.2",
        _ => "Unknown",
    };
    let (pq, kx_name) = describe_kx_group(kx);
    let total_len: usize = certs.iter().map(|c| c.as_ref().len()).sum();

    let mut rows: Vec<(String, String)> = vec![
        ("TLS Version:".into(), ver_str.into()),
        (
            "TLS Post-Quantum key exchange:".into(),
            format!("{pq} ({kx_name})"),
        ),
        (
            "Certificate chain's total length:".into(),
            format!("{total_len} (certs count: {})", certs.len()),
        ),
    ];

    let mut parsed_certs = Vec::new();
    for der in certs {
        if let Ok((_, c)) = X509Certificate::from_der(der.as_ref()) {
            parsed_certs.push((der.as_ref(), c));
        }
    }
    let mut leaf = None;
    let mut cas = Vec::new();
    for (der, cert) in &parsed_certs {
        let has_dns = cert.extensions().iter().any(|ext| {
            matches!(
                ext.parsed_extension(),
                ParsedExtension::SubjectAlternativeName(san)
                    if san.general_names.iter().any(|n| matches!(n, x509_parser::prelude::GeneralName::DNSName(_)))
            )
        });
        if has_dns && leaf.is_none() {
            leaf = Some((der, cert));
        } else {
            cas.push((der, cert));
        }
    }
    if let Some((leaf_der, leaf_cert)) = leaf {
        let sig_alg = format!("{:?}", leaf_cert.signature_algorithm.algorithm);
        let pk_alg = format!("{:?}", leaf_cert.public_key().algorithm.algorithm);
        let leaf_hex: String = Sha256::digest(leaf_der)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        rows.push(("Cert's signature algorithm:".into(), sig_alg));
        rows.push(("Cert's publicKey algorithm:".into(), pk_alg));
        rows.push(("Cert's leaf SHA256:".into(), leaf_hex));
        for (ca_der, ca_cert) in cas {
            let cn = ca_cert
                .subject()
                .iter_common_name()
                .next()
                .and_then(|a| a.as_str().ok())
                .unwrap_or("");
            let ca_hex: String = Sha256::digest(ca_der)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            rows.push((format!("Cert's CA <{cn}> SHA256:"), ca_hex));
        }
        let mut dns_names = Vec::new();
        for ext in leaf_cert.extensions() {
            if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
                for n in &san.general_names {
                    if let x509_parser::prelude::GeneralName::DNSName(d) = n {
                        dns_names.push(*d);
                    }
                }
            }
        }
        rows.push((
            "Cert's allowed domains:".into(),
            format!("[{}]", dns_names.join(" ")),
        ));
    }

    let width = rows.iter().map(|(k, _)| k.len()).max().unwrap_or(0) + 2;
    for (k, v) in rows {
        outln!("{k:<width$}{v}");
    }
}

async fn ping_once(
    addr: SocketAddr,
    domain: &str,
    with_sni: bool,
) -> Result<
    (
        Option<rustls::ProtocolVersion>,
        Option<&'static dyn rustls::crypto::SupportedKxGroup>,
        Vec<CertificateDer<'static>>,
    ),
    String,
> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| format!("TLS config error: {e}"))?;

    let mut cfg = if with_sni {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifyCertVerifier))
            .with_no_client_auth()
    };
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    cfg.enable_sni = with_sni;

    let server_name = if with_sni {
        ServerName::try_from(domain.to_owned())
            .map_err(|e| format!("invalid SNI {domain:?}: {e}"))?
    } else {
        ServerName::try_from("localhost").expect("valid dummy server name")
    };

    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|e| format!("Failed to dial tcp: {e}"))?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let tls_stream = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| format!("{e}"))?;
    let (_, conn) = tls_stream.get_ref();
    let version = conn.protocol_version();
    let kx = conn.negotiated_key_exchange_group();
    let certs = conn
        .peer_certificates()
        .map(|slice| slice.iter().map(|c| c.clone().into_owned()).collect())
        .unwrap_or_default();
    Ok((version, kx, certs))
}

fn run_tls_ping(args: &[String]) -> ExitCode {
    let usage = format!("{} tls ping [-ip <ip>] <domain>", program_name());
    let mut ip_str = String::new();
    let mut positional = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg.starts_with('-') {
            match take_flag_value(arg, &mut iter, &["ip"]) {
                Ok(Some(v)) => ip_str = v.to_owned(),
                Ok(None) => {
                    return usage_error(format!("flag provided but not defined: {arg}"), &usage);
                }
                Err(e) => return usage_error(e, &usage),
            }
        } else {
            positional.push(arg.as_str());
        }
    }
    if positional.is_empty() {
        eprintln!("domain not specified");
        return ExitCode::FAILURE;
    }
    let domain_with_port = positional[0];
    outln!("TLS ping:  {domain_with_port}");
    let (domain, port) = match split_host_port_default(domain_with_port, 443) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };

    let ip: IpAddr = if !ip_str.is_empty() {
        match ip_str.parse() {
            Ok(ip) => ip,
            Err(_) => {
                eprintln!("invalid IP: {ip_str}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        match (domain.as_str(), port).to_socket_addrs() {
            Ok(mut addrs) => match addrs.next() {
                Some(sa) => sa.ip(),
                None => {
                    eprintln!("Failed to resolve IP: no address found");
                    return ExitCode::FAILURE;
                }
            },
            Err(e) => {
                eprintln!("Failed to resolve IP: {e}");
                return ExitCode::FAILURE;
            }
        }
    };
    let target = SocketAddr::new(ip, port);
    outln!("Using IP:  {target}");

    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("failed to start runtime: {e}");
            return ExitCode::FAILURE;
        }
    };

    runtime.block_on(async move {
        for (label, with_sni) in [("Pinging without SNI", false), ("Pinging with SNI", true)] {
            outln!("-------------------");
            outln!("{label}");
            match ping_once(target, &domain, with_sni).await {
                Ok((version, kx, certs)) => {
                    outln!("Handshake succeeded");
                    print_ping_details(version, kx, &certs);
                }
                Err(err) => {
                    outln!("Handshake failure:  {err}");
                }
            }
        }
    });
    outln!("-------------------");
    outln!("TLS ping finished");
    ExitCode::SUCCESS
}
