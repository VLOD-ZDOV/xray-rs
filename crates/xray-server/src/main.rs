#![forbid(unsafe_code)]
#![warn(clippy::large_futures)]

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod anytls;
mod anytls_outbound;
mod api;
mod api_cli;
mod cli;
mod config;
mod dns;
mod dns_outbound;
mod dokodemo;
mod drain;
mod fakedns;
mod fallback;
mod finalmask;
mod geodata_updater;
mod grpc;
mod http_obfs;
mod http_outbound;
mod httpupgrade;
mod hysteria;
mod hysteria_outbound;
mod inbound_proxy;
pub mod kcp;
mod log;
mod masque_capsule;
mod masque_inbound;
mod masque_outbound;
mod metrics;
mod mux;
mod observatory;
mod ocsp;
mod outbound;
mod outbound_transport;
mod padding;
mod penetrating_tls;
mod policy;
mod process;
mod proxy_proto;
mod quic_sniff;
mod rate_limit;
mod raw_sockopt;
mod reality;
mod routing;
mod shadowsocks;
mod shadowsocks_outbound;
mod sockopt;
mod socks;
mod splice;
mod srs;
mod stats;
mod tcp_mask;
mod tproxy_udp;
mod trojan;
mod trojan_outbound;
mod tuic;
mod tuic_outbound;
mod tun_inbound;
mod turn_mask;
mod vless;
mod vless_outbound;
mod vmess;
mod vmess_outbound;
mod wg;
mod wg_inbound;
mod ws;
mod xdrive;
mod xhttp;
mod xhttp_outbound;
mod xray_keys;

use crate::routing::Router;
use std::collections::HashMap;
use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsAcceptor;

use config::{
    CertConfig, CertUsage, Config, Inbound, InboundProtocol, InboundTransport, TlsSettings,
};

// 3x-ui reads the second word of `-version` output as the core version.
pub(crate) const COMPAT_VERSION: &str = "26.12.22";

/// Writes to stdout, ignoring a closed pipe (`xray-server ... | head`).
macro_rules! outln {
    ($($arg:tt)*) => {{
        use std::io::Write;
        let _ = writeln!(std::io::stdout(), $($arg)*);
    }};
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let first = args.first().map(String::as_str);
    let first_command = first.map(|arg| arg.trim_start_matches('-'));
    if first == Some("test-route") {
        return run_test_route(&args[1..]);
    }
    match first_command {
        Some("v") | Some("version") => {
            print_version();
            return ExitCode::SUCCESS;
        }
        Some("h") | Some("help") => {
            return cli::print_help(args.get(1).map(String::as_str));
        }
        Some("api") if first == Some("api") => {
            return api_cli::run(&args[1..]);
        }
        Some("run") => {}
        Some(other) if first.is_some_and(|arg| !arg.starts_with('-')) => {
            if let Some(code) = cli::dispatch(other, &args[1..]) {
                return code;
            }
            eprintln!("{} {other}: unknown command", program_name());
            eprintln!("run `{} help` for usage", program_name());
            return ExitCode::from(2u8);
        }
        _ => {}
    }

    let run_args = if first == Some("run") {
        &args[1..]
    } else {
        &args[..]
    };
    let mut config_paths: Vec<String> = Vec::new();
    let mut conf_dir: Option<String> = None;
    let mut format = "auto".to_owned();
    let mut test_only = false;
    let mut dump_only = false;
    let mut iter = run_args.iter().map(String::as_str);
    while let Some(arg) = iter.next() {
        // Positional arguments after `run` are ignored, as Xray does.
        if !arg.starts_with('-') {
            continue;
        }
        match arg.trim_start_matches('-') {
            "h" | "help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            "v" | "version" => {
                print_version();
                return ExitCode::SUCCESS;
            }
            "t" | "test" => test_only = true,
            "dump" => dump_only = true,
            "c" | "config" => match iter.next() {
                Some(value) => config_paths.push(value.to_owned()),
                None => {
                    return usage_error(
                        format!("flag needs an argument: {arg}"),
                        &format!("{} run [-c config.json]", program_name()),
                    );
                }
            },
            "confdir" => match iter.next() {
                Some(value) => conf_dir = Some(value.to_owned()),
                None => {
                    return usage_error(
                        format!("flag needs an argument: {arg}"),
                        &format!("{} run [-c config.json]", program_name()),
                    );
                }
            },
            "format" => match iter.next() {
                Some(value) => format = value.to_owned(),
                None => {
                    return usage_error(
                        format!("flag needs an argument: {arg}"),
                        &format!("{} run [-c config.json]", program_name()),
                    );
                }
            },
            other if other.starts_with("config=") || other.starts_with("c=") => {
                if let Some((_, v)) = other.split_once('=') {
                    config_paths.push(v.to_owned());
                }
            }
            other if other.starts_with("confdir=") => {
                if let Some((_, v)) = other.split_once('=') {
                    conf_dir = Some(v.to_owned());
                }
            }
            other if other.starts_with("format=") => {
                if let Some((_, v)) = other.split_once('=') {
                    format = v.to_owned();
                }
            }
            _ => {
                return usage_error(
                    format!("flag provided but not defined: {arg}"),
                    &format!("{} run [-c config.json]", program_name()),
                );
            }
        }
    }

    if !matches!(format.to_ascii_lowercase().as_str(), "auto" | "json") {
        if !dump_only {
            print_version();
        }
        return fail_start(format!(
            "unsupported config format {format:?}: only json is supported"
        ));
    }

    let resolved_paths = match collect_config_paths(&config_paths, conf_dir.as_deref()) {
        Ok(paths) => paths,
        Err(e) => {
            if !dump_only {
                print_version();
            }
            return fail_start(e);
        }
    };

    if dump_only {
        return match config::load_merged(&resolved_paths) {
            Ok((_, merged)) => {
                if let Ok(pretty) = serde_json::to_string_pretty(&merged) {
                    outln!("{pretty}");
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                outln!("{e}");
                ExitCode::from(23)
            }
        };
    }

    // Xray prints its version before touching the config, including on failure.
    print_version();
    let (config, _) = match config::load_merged(&resolved_paths) {
        Ok(result) => result,
        Err(e) => return fail_start(e),
    };
    for (k, v) in &config.env {
        std::env::set_var(k, v);
    }
    if let Err(e) = log::init(&config.log) {
        return fail_start(e);
    }
    // Build TLS acceptors up front so `-test` rejects bad certificates and keys
    // like Xray does. REALITY is validated while parsing and built per inbound.
    let tls: Result<Vec<_>, String> = config
        .inbounds
        .iter()
        .map(|i| {
            let is_xhttp = matches!(i.transport, InboundTransport::Xhttp(_));
            let is_grpc = matches!(i.transport, InboundTransport::Grpc(_));
            i.tls
                .as_ref()
                .map(|s| tls_acceptors(s, is_xhttp, is_grpc))
                .transpose()
        })
        .collect();
    let tls = match tls {
        Ok(tls) => tls,
        Err(e) => return fail_start(e),
    };
    if test_only {
        outln!("Configuration OK.");
        return ExitCode::SUCCESS;
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            crate::log::error!("failed to start runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(config, tls, resolved_paths)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail_runtime(e),
    }
}

pub(crate) fn program_name() -> String {
    std::env::args()
        .next()
        .and_then(|path| {
            std::path::Path::new(&path)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| "xray".to_owned())
}

fn collect_config_paths(
    explicit: &[String],
    conf_dir: Option<&str>,
) -> Result<Vec<String>, String> {
    use std::io::IsTerminal;

    let mut paths = Vec::new();
    let effective_dir = conf_dir
        .map(str::to_owned)
        .filter(|d| !d.is_empty())
        .or_else(|| {
            std::env::var("XRAY_LOCATION_CONFDIR")
                .ok()
                .filter(|d| !d.is_empty())
        });

    if let Some(dir) = effective_dir {
        let dir_path = std::path::Path::new(&dir);
        if dir_path.is_dir() {
            let mut entries: Vec<String> = std::fs::read_dir(dir_path)
                .map_err(|e| format!("failed to read confdir {dir}: {e}"))?
                .filter_map(|res| res.ok())
                .filter_map(|entry| {
                    let name = entry.file_name();
                    let name_str = name.to_string_lossy();
                    let lower = name_str.to_ascii_lowercase();
                    if lower.ends_with(".json") || lower.ends_with(".jsonc") {
                        Some(entry.path().to_string_lossy().into_owned())
                    } else {
                        None
                    }
                })
                .collect();
            entries.sort();
            paths.extend(entries);
        } else if conf_dir.is_some() {
            return Err(format!("confdir {dir:?} is not a directory"));
        }
    }

    paths.extend(explicit.iter().cloned());
    if !paths.is_empty() {
        return Ok(paths);
    }

    for candidate in ["config.json", "config.jsonc"] {
        if std::path::Path::new(candidate).is_file() {
            return Ok(vec![candidate.to_owned()]);
        }
    }
    if let Ok(env_cfg) = std::env::var("XRAY_LOCATION_CONFIG") {
        if !env_cfg.is_empty() && std::path::Path::new(&env_cfg).is_file() {
            return Ok(vec![env_cfg]);
        }
    }
    if !std::io::stdin().is_terminal() {
        return Ok(vec!["stdin:".to_owned()]);
    }
    Ok(vec!["config.json".to_owned()])
}

fn print_version() {
    outln!(
        "Xray {COMPAT_VERSION} (xray-rs {})",
        env!("CARGO_PKG_VERSION")
    );
}

pub(crate) fn print_usage() {
    let name = program_name();
    outln!("Usage: {name} <command> [arguments]");
    outln!();
    outln!("The commands are:");
    outln!("  run         Run Xray with config, the default command");
    outln!("  version     Show current version of Xray");
    outln!("  uuid        Generate UUIDv4 or UUIDv5 (VLESS)");
    outln!("  x25519      Generate key pair for X25519 key exchange (REALITY, VLESS Encryption)");
    outln!("  wg          Generate key pair for X25519 key exchange (WireGuard)");
    outln!("  mldsa65     Generate key pair for ML-DSA-65 post-quantum signature (REALITY)");
    outln!("  mlkem768    Generate key pair for ML-KEM-768 post-quantum key exchange (VLESS Encryption)");
    outln!("  vlessenc    Generate decryption/encryption json pair (VLESS Encryption)");
    outln!("  tls         TLS tools (cert, ech, hash, ping)");
    outln!("  base64      Encode and decode Base64");
    outln!("  api         Call an API in an Xray process");
    outln!("  test-route  Explain routing decision for a query");
    outln!();
    outln!("Run options:");
    outln!("  -c, -config <FILE>  Configuration file (repeatable, or stdin:)");
    outln!("  -confdir <DIR>      Directory with multiple json/jsonc configs");
    outln!("  -format <FORMAT>    Configuration format (auto, json)");
    outln!("  -dump               Dump merged config and exit");
    outln!("  -t, -test           Test the configuration and exit");
    outln!("  -v, -version        Show version and exit");
    outln!("  -h, -help           Show this help");
}

/// Xray's configuration errors exit with code 23 so systemd does not restart
/// the service in a loop, and always print the reason on stdout.
fn fail_start(message: impl std::fmt::Display) -> ExitCode {
    outln!("Failed to start: {message}");
    ExitCode::from(23)
}

/// Errors after the configuration was accepted (bind failures and the like).
fn fail_runtime(message: impl std::fmt::Display) -> ExitCode {
    outln!("Failed to start: {message}");
    ExitCode::from(255u8)
}

/// Flag errors exit with code 2 in Xray (Go's `flag` package).
pub(crate) fn usage_error(message: impl std::fmt::Display, usage: &str) -> ExitCode {
    let name = program_name();
    eprintln!("{message}");
    eprintln!("usage: {usage}");
    eprintln!("run `{name} -h` for details.");
    ExitCode::from(2u8)
}

/// Both ALPN variants of one inbound's TLS acceptor. Go's crypto/tls keeps
/// the handshake when the client offers no common ALPN and selects none;
/// rustls refuses with `no_application_protocol`, so the caller picks the
/// no-ALPN acceptor when the ClientHello has no overlap with the configured
/// list.
#[derive(Clone)]
pub(crate) struct TlsAcceptors {
    pub with_alpn: TlsAcceptor,
    pub without_alpn: TlsAcceptor,
    pub alpn: Vec<Vec<u8>>,
}

#[derive(Clone)]
enum InboundHandler {
    VlessTcp(Arc<vless::Context>),
    VlessWs(Arc<vless::Context>, ws::WsSettings, Vec<String>),
    VlessHttpUpgrade(
        Arc<vless::Context>,
        httpupgrade::HttpUpgradeSettings,
        Vec<String>,
    ),
    VlessGrpc(Arc<grpc::Handler>),
    TrojanTcp(Arc<vless::Context>),
    TrojanWs(Arc<vless::Context>, ws::WsSettings, Vec<String>),
    TrojanHttpUpgrade(
        Arc<vless::Context>,
        httpupgrade::HttpUpgradeSettings,
        Vec<String>,
    ),
    TrojanGrpc(Arc<grpc::Handler>),
    VmessTcp(Arc<vless::Context>),
    VmessWs(Arc<vless::Context>, ws::WsSettings, Vec<String>),
    VmessHttpUpgrade(
        Arc<vless::Context>,
        httpupgrade::HttpUpgradeSettings,
        Vec<String>,
    ),
    Socks(Arc<vless::Context>, bool, u32),
    Http(Arc<vless::Context>, u32),
    Shadowsocks(Arc<vless::Context>),
    AnyTls(Arc<vless::Context>),
    Dokodemo(Arc<vless::Context>, Arc<config::DokodemoSettings>),
    VlessXhttp(Arc<xhttp::Handler>),
}

async fn run(
    config: Config,
    tls: Vec<Option<TlsAcceptors>>,
    config_paths: Vec<String>,
) -> Result<(), String> {
    start_ocsp_stapling();
    crate::log::info!("xray-rs {} started", env!("CARGO_PKG_VERSION"));
    stats::init(config.stats);
    if let Some(fakedns) = config.fakedns {
        fakedns::init(fakedns);
    }
    dns::init(config.dns);
    policy::init(config.policy);
    rate_limit::configure(policy::max_handshakes_per_sec());
    let router = Arc::new(config.router);
    router.init_chained_outbounds(&router);
    router.start_reverse_bridges(router.clone());
    for tag in router.outbound_tags() {
        stats::get().register("outbound", &tag);
    }
    if let Some(tag) = &config.api_tag {
        stats::get().register("inbound", tag);
    }
    if let Some(obs) = config.observatory.clone() {
        obs.start(router.clone());
    }
    if let Some(geo) = config.geodata {
        let dir = config::asset_dirs()
            .into_iter()
            .next()
            .unwrap_or_else(|| PathBuf::from("."));
        geodata_updater::start(geo, dir);
    }
    metrics::init(config.observatory.clone());
    if let Some(addr) = config.metrics_listen {
        metrics::listen(addr).await?;
    }
    let inbound_manager = Arc::new(api::InboundManager::new(router.clone()));
    for (inbound, acceptor) in config.inbounds.into_iter().zip(tls) {
        let tag = inbound.tag.clone();
        let (ctx, tcp_abort, udp_abort) = start_inbound(&inbound, acceptor, router.clone()).await?;
        inbound_manager.insert_initial(tag, ctx, tcp_abort, udp_abort, inbound);
    }
    if let Some(addr) = config.api {
        api::serve(
            addr,
            config.api_services,
            inbound_manager.clone(),
            router.clone(),
            config.observatory.clone(),
        )
        .await?;
    }
    shutdown_signal(config_paths, router, inbound_manager).await;
    Ok(())
}

#[cfg(unix)]
async fn shutdown_signal(
    config_paths: Vec<String>,
    router: Arc<Router>,
    inbound_manager: Arc<api::InboundManager>,
) {
    use tokio::signal::unix::{signal, SignalKind};

    let (mut interrupt, mut terminate) = match (
        signal(SignalKind::interrupt()),
        signal(SignalKind::terminate()),
    ) {
        (Ok(interrupt), Ok(terminate)) => (interrupt, terminate),
        (Err(error), _) | (_, Err(error)) => {
            crate::log::warn!("failed to wait for shutdown signal: {error}");
            return;
        }
    };
    let mut hangup = signal(SignalKind::hangup()).ok();
    loop {
        tokio::select! {
            _ = interrupt.recv() => break,
            _ = terminate.recv() => break,
            _ = async {
                match hangup.as_mut() {
                    Some(h) => { h.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => {
                if config_paths.is_empty() || config_paths.iter().any(|p| p == "stdin:") {
                    crate::log::warn!("SIGHUP ignored: config was not loaded from files");
                    continue;
                }
                match config::load_merged(&config_paths) {
                    Ok((new_cfg, _)) => {
                        policy::init(new_cfg.policy);
                        rate_limit::configure(policy::max_handshakes_per_sec());
                        let rules_n = router.reload_from(new_cfg.router);
                        let inbounds_n = inbound_manager.reload_users(&new_cfg.inbounds);
                        crate::log::info!(
                            "config reloaded via SIGHUP: {rules_n} routing rules, {inbounds_n} inbounds updated"
                        );
                    }
                    Err(e) => {
                        crate::log::warn!(
                            "SIGHUP reload failed (keeping current config): {e}"
                        );
                    }
                }
            }
        }
    }
}

#[cfg(not(unix))]
async fn shutdown_signal(
    _config_paths: Vec<String>,
    _router: Arc<Router>,
    _inbound_manager: Arc<api::InboundManager>,
) {
    let _ = tokio::signal::ctrl_c().await;
}

pub(crate) fn select_inbound_handler(
    inbound: &Inbound,
    ctx: Arc<vless::Context>,
    trusted_xff: &[String],
) -> Result<InboundHandler, String> {
    match (inbound.protocol, inbound.transport.clone()) {
        (InboundProtocol::Vless, InboundTransport::Tcp | InboundTransport::Kcp(_)) => {
            Ok(InboundHandler::VlessTcp(ctx))
        }
        (InboundProtocol::Vless, InboundTransport::Websocket(settings)) => {
            Ok(InboundHandler::VlessWs(ctx, settings, trusted_xff.to_vec()))
        }
        (InboundProtocol::Vless, InboundTransport::HttpUpgrade(settings)) => Ok(
            InboundHandler::VlessHttpUpgrade(ctx, settings, trusted_xff.to_vec()),
        ),
        (InboundProtocol::Vless, InboundTransport::Grpc(settings)) => {
            let mut gh = grpc::Handler::new(settings, grpc::GrpcProtocol::Vless(ctx));
            gh.with_trusted_x_forwarded_for(trusted_xff.to_vec());
            Ok(InboundHandler::VlessGrpc(gh))
        }
        (InboundProtocol::Trojan, InboundTransport::Tcp | InboundTransport::Kcp(_)) => {
            Ok(InboundHandler::TrojanTcp(ctx))
        }
        (InboundProtocol::Trojan, InboundTransport::Websocket(settings)) => Ok(
            InboundHandler::TrojanWs(ctx, settings, trusted_xff.to_vec()),
        ),
        (InboundProtocol::Trojan, InboundTransport::HttpUpgrade(settings)) => Ok(
            InboundHandler::TrojanHttpUpgrade(ctx, settings, trusted_xff.to_vec()),
        ),
        (InboundProtocol::Trojan, InboundTransport::Grpc(settings)) => {
            let mut gh = grpc::Handler::new(settings, grpc::GrpcProtocol::Trojan(ctx));
            gh.with_trusted_x_forwarded_for(trusted_xff.to_vec());
            Ok(InboundHandler::TrojanGrpc(gh))
        }
        (InboundProtocol::Vmess, InboundTransport::Tcp | InboundTransport::Kcp(_)) => {
            Ok(InboundHandler::VmessTcp(ctx))
        }
        (InboundProtocol::Vmess, InboundTransport::Websocket(settings)) => {
            Ok(InboundHandler::VmessWs(ctx, settings, trusted_xff.to_vec()))
        }
        (InboundProtocol::Vmess, InboundTransport::HttpUpgrade(settings)) => Ok(
            InboundHandler::VmessHttpUpgrade(ctx, settings, trusted_xff.to_vec()),
        ),
        (InboundProtocol::Socks, InboundTransport::Tcp | InboundTransport::Kcp(_)) => {
            Ok(InboundHandler::Socks(ctx, inbound.udp, inbound.user_level))
        }
        (InboundProtocol::Http, InboundTransport::Tcp | InboundTransport::Kcp(_)) => {
            Ok(InboundHandler::Http(ctx, inbound.user_level))
        }
        (InboundProtocol::Shadowsocks, InboundTransport::Tcp | InboundTransport::Kcp(_)) => {
            Ok(InboundHandler::Shadowsocks(ctx))
        }
        (InboundProtocol::AnyTls, InboundTransport::Tcp | InboundTransport::Kcp(_)) => {
            Ok(InboundHandler::AnyTls(ctx))
        }
        (InboundProtocol::Dokodemo, InboundTransport::Tcp | InboundTransport::Kcp(_)) => {
            let settings = inbound
                .dokodemo
                .clone()
                .unwrap_or(config::DokodemoSettings {
                    address: None,
                    port: None,
                    follow_redirect: false,
                    port_map: Default::default(),
                    user_level: 0,
                    tcp: true,
                });
            Ok(InboundHandler::Dokodemo(ctx, Arc::new(settings)))
        }
        (InboundProtocol::Vless, InboundTransport::Xhttp(settings)) => {
            let mut xh = xhttp::Handler::new(*settings, ctx);
            xh.with_trusted_x_forwarded_for(trusted_xff.to_vec());
            Ok(InboundHandler::VlessXhttp(xh))
        }
        (other, InboundTransport::Xhttp(_)) => Err(format!(
            "inbound {}: {:?} over XHTTP is not supported",
            inbound.tag, other
        )),
        (other, InboundTransport::Websocket(_)) => Err(format!(
            "inbound {}: {:?} over WebSocket is not supported",
            inbound.tag, other
        )),
        (other, InboundTransport::HttpUpgrade(_)) => Err(format!(
            "inbound {}: {:?} over HTTPUpgrade is not supported",
            inbound.tag, other
        )),
        (other, InboundTransport::Grpc(_)) => Err(format!(
            "inbound {}: {:?} over gRPC is not supported",
            inbound.tag, other
        )),
        (InboundProtocol::Hysteria, _) | (_, InboundTransport::Hysteria) => {
            unreachable!("hysteria is handled above")
        }
        (InboundProtocol::Wireguard, _) => {
            unreachable!("wireguard is handled above")
        }
        (InboundProtocol::Masque, _) => {
            unreachable!("masque is handled above")
        }
        (InboundProtocol::Tun, _) => {
            unreachable!("tun is handled above")
        }
        (InboundProtocol::Tuic, _) => {
            unreachable!("tuic is handled above")
        }
        (_, InboundTransport::Xdrive(_)) => {
            unreachable!("xdrive is handled above")
        }
    }
}

pub(crate) async fn start_inbound(
    inbound: &Inbound,
    acceptor: Option<TlsAcceptors>,
    router: Arc<Router>,
) -> Result<
    (
        Arc<vless::Context>,
        Option<tokio::task::AbortHandle>,
        Option<tokio::task::AbortHandle>,
    ),
    String,
> {
    stats::get().register("inbound", &inbound.tag);
    for u in &inbound.users {
        stats::get().register_user(&u.email, u.level);
    }
    for u in &inbound.shadowsocks_users {
        stats::get().register_user(&u.email, u.level);
    }
    for u in &inbound.hysteria_users {
        stats::get().register_user(&u.email, u.level);
    }
    for u in &inbound.tuic_users {
        stats::get().register_user(&u.email, u.level);
    }
    for u in &inbound.anytls_users {
        stats::get().register_user(&u.email, u.level);
    }
    let ctx = Arc::new(vless::Context {
        tag: inbound.tag.clone(),
        protocol: inbound.protocol.as_xray_name(),
        port: inbound.port,
        users: RwLock::new(inbound.users.clone()),
        ss_users: RwLock::new(inbound.shadowsocks_users.clone()),
        ss_method: RwLock::new(inbound.shadowsocks_top_method.clone()),
        ss_password: RwLock::new(inbound.shadowsocks_top_password.clone()),
        hysteria_users: RwLock::new(inbound.hysteria_users.clone()),
        tuic_users: RwLock::new(inbound.tuic_users.clone()),
        anytls_users: RwLock::new(inbound.anytls_users.clone()),
        socks_auth: RwLock::new(Arc::new(inbound.socks_auth.clone())),
        router: router.clone(),
        sniffing: inbound.sniffing.clone(),
        fallback_index: crate::fallback::FallbackIndex::new(inbound.fallbacks.clone()),
        fallbacks: inbound.fallbacks.clone(),
        vmess_filter: Arc::new(std::sync::Mutex::new(
            xray_proxy::vmess::server::AuthIdFilter::default_vmess(),
        )),
        ss2022_salt_pool: Arc::new(std::sync::Mutex::new(
            xray_proxy::shadowsocks2022::SaltPool::default_ss2022(),
        )),
        vless_encryption: inbound.vless_encryption.clone(),
        vmess_keys: Default::default(),
        user_index: Default::default(),
        ss_users_version: std::sync::atomic::AtomicU64::new(0),
    });

    if inbound.protocol != InboundProtocol::Hysteria
        && matches!(inbound.transport, InboundTransport::Hysteria)
    {
        return Err(format!(
            "inbound {}: {:?} over Hysteria is not supported",
            inbound.tag, inbound.protocol
        ));
    }

    if inbound.protocol == InboundProtocol::Hysteria {
        let abort = hysteria::start(inbound, ctx.clone(), router).await?;
        return Ok((ctx, Some(abort), None));
    }

    if inbound.protocol == InboundProtocol::Wireguard {
        let abort = wg_inbound::start(inbound, ctx.clone(), router).await?;
        return Ok((ctx, Some(abort), None));
    }

    if inbound.protocol == InboundProtocol::Masque {
        let abort = masque_inbound::start(inbound, ctx.clone(), router).await?;
        return Ok((ctx, Some(abort), None));
    }

    if inbound.protocol == InboundProtocol::Tun {
        let settings = inbound.tun.clone().unwrap_or_default();
        let abort = tun_inbound::start(inbound, settings, router).await?;
        return Ok((ctx, Some(abort), None));
    }

    if inbound.protocol == InboundProtocol::Tuic {
        let abort = tuic::start(inbound, ctx.clone(), router).await?;
        return Ok((ctx, Some(abort), None));
    }

    if let InboundTransport::Xdrive(settings) = &inbound.transport {
        let abort = xdrive::start_inbound(inbound, ctx.clone(), settings.clone()).await?;
        return Ok((ctx, Some(abort), None));
    }

    let is_xhttp_h3 = matches!(inbound.transport, InboundTransport::Xhttp(_))
        && inbound.tls.as_ref().map(|t| t.alpn.as_slice()) == Some(&[String::from("h3")]);

    if is_xhttp_h3 {
        let InboundTransport::Xhttp(settings) = &inbound.transport else {
            unreachable!()
        };
        let abort = xhttp::start_h3(inbound, ctx.clone(), (**settings).clone()).await?;
        return Ok((ctx, Some(abort), None));
    }

    if matches!(inbound.transport, InboundTransport::Kcp(_)) {
        let InboundTransport::Kcp(settings) = &inbound.transport else {
            unreachable!()
        };
        let abort = kcp::start(
            inbound,
            ctx.clone(),
            settings.clone(),
            acceptor.clone().map(|acceptors| acceptors.with_alpn),
            router,
        )
        .await?;
        return Ok((ctx, Some(abort), None));
    }

    // Xray opens a TCP listener only when "tcp" is among dokodemo's networks.
    if let Some(settings) = inbound.dokodemo.as_ref().filter(|d| !d.tcp) {
        let udp_abort = if inbound.udp {
            Some(start_dokodemo_udp(inbound, settings.clone(), &ctx).await?)
        } else {
            None
        };
        return Ok((ctx, None, udp_abort));
    }

    let listener = bind(inbound).await?;
    crate::log::info!("listening {} on {}", inbound.tag, listener.display_addr());
    let is_ss_udp = inbound.protocol == InboundProtocol::Shadowsocks && inbound.udp;
    let is_dokodemo_udp = inbound.protocol == InboundProtocol::Dokodemo && inbound.udp;
    let dokodemo_settings = inbound.dokodemo.clone();
    let ss_inbound_tag = inbound.tag.clone();
    let ss_listen = inbound.listen.clone();
    let ss_port = inbound.port;
    let trusted_xff = inbound
        .sockopt
        .as_ref()
        .map(|s| s.trusted_x_forwarded_for.clone())
        .unwrap_or_default();

    let handler = select_inbound_handler(inbound, ctx.clone(), &trusted_xff)?;
    let reality = if let Some(reality_settings) = &inbound.reality {
        let is_grpc = matches!(inbound.transport, InboundTransport::Grpc(_));
        let is_xhttp = matches!(inbound.transport, InboundTransport::Xhttp(_));
        Some(Arc::new(reality::RealityServer::new(
            reality_settings.clone(),
            inbound.port,
            is_grpc,
            is_xhttp,
        )?))
    } else {
        None
    };
    let http_obfs = inbound.http_obfs.clone().map(Arc::new);
    let tproxy = inbound
        .sockopt
        .as_ref()
        .map_or(config::TproxyMode::Off, |s| s.tproxy);
    let tcp_task = tokio::spawn(accept_loop(
        listener,
        tproxy,
        inbound.accept_proxy_protocol,
        acceptor,
        reality,
        handler,
        http_obfs,
        inbound.tcp_masks.clone(),
    ));
    let mut udp_abort = None;
    if is_ss_udp {
        let udp_socket = match bind_udp_addr(&ss_listen, ss_port).await {
            Ok(s) => s,
            Err(e) => {
                tcp_task.abort();
                return Err(e);
            }
        };
        crate::log::info!(
            "listening udp {} on {}",
            ss_inbound_tag,
            udp_socket.local_addr().map_err(|e| e.to_string())?
        );
        let udp_handler =
            shadowsocks::ShadowsocksUdpHandler::new(Arc::new(udp_socket), ctx.clone());
        let udp_task = tokio::spawn(udp_handler.run());
        udp_abort = Some(udp_task.abort_handle());
    }
    if is_dokodemo_udp {
        if let Some(settings) = dokodemo_settings {
            match start_dokodemo_udp(inbound, settings, &ctx).await {
                Ok(abort) => udp_abort = Some(abort),
                Err(e) => {
                    tcp_task.abort();
                    return Err(e);
                }
            }
        }
    }
    Ok((ctx, Some(tcp_task.abort_handle()), udp_abort))
}

async fn start_dokodemo_udp(
    inbound: &Inbound,
    settings: config::DokodemoSettings,
    ctx: &Arc<vless::Context>,
) -> Result<tokio::task::AbortHandle, String> {
    let tproxy = inbound
        .sockopt
        .as_ref()
        .filter(|s| {
            s.tproxy == config::TproxyMode::Tproxy
                || s.tproxy == config::TproxyMode::Redirect
                || settings.follow_redirect
        })
        .map(|s| s.mark);
    let udp_socket = match tproxy {
        Some(mark) => tproxy_udp::bind(&inbound.listen, inbound.port, mark).map_err(|e| {
            format!(
                "failed to listen tproxy udp on {}:{}: {e}",
                inbound.listen, inbound.port
            )
        })?,
        None => bind_udp_addr(&inbound.listen, inbound.port).await?,
    };
    crate::log::info!(
        "listening udp {} on {}",
        inbound.tag,
        udp_socket.local_addr().map_err(|e| e.to_string())?
    );
    let udp_handler = dokodemo::DokodemoUdpHandler::new(
        Arc::new(udp_socket),
        Arc::new(settings),
        ctx.clone(),
        tproxy,
    );
    Ok(tokio::spawn(udp_handler.run()).abort_handle())
}

enum InboundListener {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix {
        listener: tokio::net::UnixListener,
        addr_label: String,
        unlink_on_drop: Option<std::path::PathBuf>,
    },
}

impl Drop for InboundListener {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Self::Unix {
            unlink_on_drop: Some(path),
            ..
        } = self
        {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl InboundListener {
    fn display_addr(&self) -> String {
        match self {
            Self::Tcp(l) => l
                .local_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|_| "tcp".to_owned()),
            #[cfg(unix)]
            Self::Unix { addr_label, .. } => addr_label.clone(),
        }
    }

    async fn accept(&self) -> io::Result<(InboundIo, SocketAddr, Option<SocketAddr>, bool)> {
        match self {
            Self::Tcp(listener) => {
                let (stream, peer) = listener.accept().await?;
                let _ = stream.set_nodelay(true);
                sockopt::set_nodelay(&stream);
                let local = stream.local_addr().ok();
                Ok((InboundIo::Tcp(stream), peer, local, true))
            }
            #[cfg(unix)]
            Self::Unix { listener, .. } => {
                let (stream, _) = listener.accept().await?;
                let peer: SocketAddr = "0.0.0.0:0".parse().unwrap();
                Ok((InboundIo::Unix(stream), peer, None, false))
            }
        }
    }
}

#[cfg(unix)]
fn bind_unix_listener(listen: &str) -> Result<InboundListener, String> {
    if let Some(name) = listen.strip_prefix('@') {
        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            use std::os::unix::net::{SocketAddr as UnixAddr, UnixListener as StdUnixListener};
            let bytes = if let Some(padded) = name.strip_prefix('@') {
                let mut buf = padded.as_bytes().to_vec();
                buf.resize(107, 0);
                buf
            } else {
                name.as_bytes().to_vec()
            };
            let addr = UnixAddr::from_abstract_name(bytes)
                .map_err(|e| format!("invalid unix socket name {listen:?}: {e}"))?;
            let std_listener = StdUnixListener::bind_addr(&addr)
                .map_err(|e| format!("failed to listen on {listen:?}: {e}"))?;
            std_listener
                .set_nonblocking(true)
                .map_err(|e| format!("failed to set unix socket nonblocking: {e}"))?;
            let listener = tokio::net::UnixListener::from_std(std_listener)
                .map_err(|e| format!("failed to create unix listener: {e}"))?;
            return Ok(InboundListener::Unix {
                listener,
                addr_label: listen.to_owned(),
                unlink_on_drop: None,
            });
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = name;
            return Err("abstract unix sockets are only supported on Linux".into());
        }
    }
    let path = std::path::PathBuf::from(listen);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) => {
            use std::os::unix::fs::FileTypeExt;
            if meta.file_type().is_socket() {
                let _ = std::fs::remove_file(&path);
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("failed to inspect {listen:?}: {e}")),
    }
    let listener = tokio::net::UnixListener::bind(&path)
        .map_err(|e| format!("failed to listen on {listen:?}: {e}"))?;
    Ok(InboundListener::Unix {
        listener,
        addr_label: listen.to_owned(),
        unlink_on_drop: Some(path),
    })
}

async fn bind(inbound: &Inbound) -> Result<InboundListener, String> {
    if inbound.listen.starts_with('/') || inbound.listen.starts_with('@') {
        #[cfg(unix)]
        return bind_unix_listener(&inbound.listen);
        #[cfg(not(unix))]
        return Err("unix socket listen is not supported".into());
    }
    let port = inbound.port;
    if let Some(sockopt) = &inbound.sockopt {
        let candidates: Vec<SocketAddr> = if inbound.listen.is_empty() {
            vec![
                SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)),
                SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, port)),
            ]
        } else {
            let addr = format!("{}:{port}", bracket(&inbound.listen));
            vec![addr
                .parse()
                .map_err(|_| format!("invalid listen address {addr}"))?]
        };
        let mut last = None;
        for addr in candidates {
            match sockopt::bind_tcp(addr, sockopt) {
                Ok(listener) => return Ok(InboundListener::Tcp(listener)),
                Err(e) => last = Some(format!("failed to listen on {addr}: {e}")),
            }
        }
        return Err(last.unwrap_or_default());
    }
    let candidates: Vec<SocketAddr> = if inbound.listen.is_empty() {
        vec![
            SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)),
            SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, port)),
        ]
    } else {
        let addr = format!("{}:{port}", bracket(&inbound.listen));
        vec![addr
            .parse()
            .map_err(|_| format!("invalid listen address {addr}"))?]
    };
    let mut last = None;
    for addr in candidates {
        let sock = match socket2::Socket::new(
            socket2::Domain::for_address(addr),
            socket2::Type::STREAM,
            None,
        ) {
            Ok(s) => s,
            Err(e) => {
                last = Some(format!("failed to create socket for {addr}: {e}"));
                continue;
            }
        };
        let _ = sock.set_reuse_address(true);
        if addr.is_ipv6() {
            let _ = sock.set_only_v6(false);
        }
        let _ = sock.set_nonblocking(true);
        if let Err(e) = sock.bind(&addr.into()) {
            last = Some(format!("failed to bind {addr}: {e}"));
            continue;
        }
        if let Err(e) = sock.listen(1024) {
            last = Some(format!("failed to listen on {addr}: {e}"));
            continue;
        }
        let std_listener = std::net::TcpListener::from(sock);
        return TcpListener::from_std(std_listener)
            .map(InboundListener::Tcp)
            .map_err(|e| format!("failed to convert std socket: {e}"));
    }
    Err(last.unwrap_or_else(|| format!("failed to listen on port {port}")))
}

async fn bind_udp_addr(listen: &str, port: u16) -> Result<UdpSocket, String> {
    if !listen.is_empty() {
        let addr_str = format!("{}:{port}", bracket(listen));
        let addr = addr_str
            .parse::<SocketAddr>()
            .map_err(|e| format!("invalid udp listen addr {addr_str}: {e}"))?;
        return crate::sockopt::bind_udp(addr, None)
            .map_err(|e| format!("failed to bind udp on {addr_str}: {e}"));
    }
    match crate::sockopt::bind_udp(([0u16; 8], port).into(), None) {
        Ok(socket) => Ok(socket),
        Err(_) => crate::sockopt::bind_udp(([0, 0, 0, 0], port).into(), None)
            .map_err(|e| format!("failed to bind udp on port {port}: {e}")),
    }
}

fn bracket(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

pub enum InboundIo {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
    Duplex(tokio::io::DuplexStream),
    Masked(xray_transport::BoxedTransportStream),
}

impl AsyncRead for InboundIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_read(cx, buf),
            Self::Duplex(s) => Pin::new(s).poll_read(cx, buf),
            Self::Masked(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for InboundIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write(cx, buf),
            Self::Duplex(s) => Pin::new(s).poll_write(cx, buf),
            Self::Masked(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_flush(cx),
            Self::Duplex(s) => Pin::new(s).poll_flush(cx),
            Self::Masked(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_shutdown(cx),
            Self::Duplex(s) => Pin::new(s).poll_shutdown(cx),
            Self::Masked(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

impl xray_proxy::vless::VisionStreamIo for InboundIo {
    fn release_record_alignment(&mut self) {}

    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        output: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        AsyncRead::poll_read(self, cx, output)
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        input: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, input)
    }

    fn poll_flush_direct(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        AsyncWrite::poll_flush(self, cx)
    }

    fn poll_shutdown_direct(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        AsyncWrite::poll_shutdown(self, cx)
    }
}

pub enum InboundStream {
    Plain(httpupgrade::PrefixedStream<InboundIo>),
    Tls(penetrating_tls::ServerPenetratingTlsStream<httpupgrade::PrefixedStream<InboundIo>>),
    Reality(Box<reality::Tls13Stream<httpupgrade::PrefixedStream<InboundIo>>>),
    HttpObfs(http_obfs::PrefixedStream<httpupgrade::PrefixedStream<InboundIo>>),
}

impl InboundStream {
    /// Xray drains failed VMess handshakes only on a bare TCP connection.
    fn is_raw_tcp(&self) -> bool {
        matches!(self, Self::Plain(s) if matches!(s.get_ref(), InboundIo::Tcp(_)))
    }

    /// A second handle on a bare TCP connection's socket, for socket options set
    /// after the stream has been handed on.
    fn raw_tcp_socket(&self) -> Option<socket2::Socket> {
        match self {
            Self::Plain(s) => match s.get_ref() {
                #[cfg(unix)]
                InboundIo::Tcp(tcp) => std::os::fd::AsFd::as_fd(tcp)
                    .try_clone_to_owned()
                    .ok()
                    .map(socket2::Socket::from),
                #[cfg(windows)]
                InboundIo::Tcp(tcp) => std::os::windows::io::AsSocket::as_socket(tcp)
                    .try_clone_to_owned()
                    .ok()
                    .map(socket2::Socket::from),
                _ => None,
            },
            _ => None,
        }
    }

    fn handshake_info(&self) -> fallback::TlsInfo {
        match self {
            Self::Tls(stream) => stream.handshake_info(),
            Self::Reality(stream) => stream.handshake_info(),
            Self::Plain(_) | Self::HttpObfs(_) => fallback::TlsInfo::default(),
        }
    }
}

impl AsyncRead for InboundStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_read(cx, buf),
            Self::Reality(s) => Pin::new(s).poll_read(cx, buf),
            Self::HttpObfs(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for InboundStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_write(cx, buf),
            Self::Reality(s) => Pin::new(s).poll_write(cx, buf),
            Self::HttpObfs(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s).poll_flush(cx),
            Self::Reality(s) => Pin::new(s).poll_flush(cx),
            Self::HttpObfs(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s).poll_shutdown(cx),
            Self::Reality(s) => Pin::new(s).poll_shutdown(cx),
            Self::HttpObfs(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

impl xray_proxy::vless::VisionStreamIo for InboundStream {
    fn release_record_alignment(&mut self) {
        match self {
            Self::Plain(_) => {}
            Self::Tls(s) => s.release_record_alignment(),
            Self::Reality(_) => {}
            Self::HttpObfs(_) => {}
        }
    }

    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        output: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read_direct(cx, output),
            Self::Tls(s) => Pin::new(s).poll_read_direct(cx, output),
            Self::Reality(s) => Pin::new(&mut **s).poll_read_direct(cx, output),
            Self::HttpObfs(s) => Pin::new(s).poll_read_direct(cx, output),
        }
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        input: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write_direct(cx, input),
            Self::Tls(s) => Pin::new(s).poll_write_direct(cx, input),
            Self::Reality(s) => Pin::new(&mut **s).poll_write_direct(cx, input),
            Self::HttpObfs(s) => Pin::new(s).poll_write_direct(cx, input),
        }
    }

    fn poll_flush_direct(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush_direct(cx),
            Self::Tls(s) => Pin::new(s).poll_flush_direct(cx),
            Self::Reality(s) => Pin::new(&mut **s).poll_flush_direct(cx),
            Self::HttpObfs(s) => Pin::new(s).poll_flush_direct(cx),
        }
    }

    fn poll_shutdown_direct(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown_direct(cx),
            Self::Tls(s) => Pin::new(s).poll_shutdown_direct(cx),
            Self::Reality(s) => Pin::new(&mut **s).poll_shutdown_direct(cx),
            Self::HttpObfs(s) => Pin::new(s).poll_shutdown_direct(cx),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn accept_loop(
    listener: InboundListener,
    tproxy: config::TproxyMode,
    accept_proxy_protocol: proxy_proto::ProxyProtocolAccept,
    tls: Option<TlsAcceptors>,
    reality: Option<Arc<reality::RealityServer>>,
    handler: InboundHandler,
    http_obfs: Option<Arc<http_obfs::HttpObfsSettings>>,
    tcp_masks: Option<Arc<Vec<tcp_mask::TcpMask>>>,
) {
    loop {
        let (mut stream, mut peer, local, is_tcp_stream) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                crate::log::warn!("accept failed: {e}");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        if is_tcp_stream && !rate_limit::allow(peer.ip()) {
            crate::log::debug!("rate-limited tcp connection from {}", log::mask(peer));
            continue;
        }
        // Where a transparently proxied connection was going, as Xray's TCP hub
        // records it for dokodemo-door followRedirect.
        let original = if is_tcp_stream {
            match (&stream, tproxy) {
                (_, config::TproxyMode::Off) => None,
                (_, config::TproxyMode::Tproxy) => local,
                (InboundIo::Tcp(tcp), config::TproxyMode::Redirect) => {
                    sockopt::original_destination(tcp)
                }
                _ => None,
            }
        } else {
            None
        };
        let (tls, reality, handler, http_obfs, tcp_masks) = (
            tls.clone(),
            reality.clone(),
            handler.clone(),
            http_obfs.clone(),
            tcp_masks.clone(),
        );
        tokio::spawn(async move {
            let handshake_timeout = policy::get().handshake;
            let leftover = if accept_proxy_protocol.is_enabled() {
                let proxy_timeout = handshake_timeout.min(std::time::Duration::from_secs(10));
                match tokio::time::timeout(
                    proxy_timeout,
                    proxy_proto::read_proxy_header(&mut stream, accept_proxy_protocol, peer),
                )
                .await
                {
                    Ok(Ok((new_peer, leftover))) => {
                        peer = new_peer;
                        leftover
                    }
                    Ok(Err(e)) => {
                        crate::log::info!("proxy protocol from {} rejected: {e}", log::mask(peer));
                        return;
                    }
                    Err(_) => {
                        crate::log::info!("proxy protocol from {} timed out", log::mask(peer));
                        return;
                    }
                }
            } else {
                Vec::new()
            };

            let mut stream = httpupgrade::PrefixedStream::new(stream, leftover);
            if let Some(masks) = tcp_masks {
                let masked = tokio::time::timeout(
                    handshake_timeout,
                    Box::pin(tcp_mask::accept(stream, &masks, local, peer)),
                )
                .await;
                match masked {
                    Ok(Ok(masked)) => {
                        stream =
                            httpupgrade::PrefixedStream::new(InboundIo::Masked(masked), Vec::new())
                    }
                    Ok(Err(e)) => {
                        crate::log::debug!("finalmask from {} failed: {e}", log::mask(peer));
                        return;
                    }
                    Err(_) => {
                        crate::log::debug!("finalmask from {} timed out", log::mask(peer));
                        return;
                    }
                }
            }
            if let Some(reality) = reality {
                match Box::pin(reality.handle(stream, peer)).await {
                    Ok(Some(tls_stream)) => {
                        dispatch(
                            InboundStream::Reality(Box::new(tls_stream)),
                            peer,
                            local,
                            original,
                            handler,
                        )
                        .await
                    }
                    Ok(None) => {}
                    Err(e) => {
                        crate::log::debug!("reality handling from {} failed: {e}", log::mask(peer))
                    }
                }
            } else {
                match (tls, http_obfs) {
                    (Some(acceptor), _) => {
                        let offered_alpn = match tokio::time::timeout(
                            handshake_timeout,
                            first_record(&mut stream),
                        )
                        .await
                        {
                            Ok(Ok(FirstRecord::Tls(alpn))) => alpn,
                            Ok(Ok(FirstRecord::OldTls)) => {
                                use tokio::io::AsyncWriteExt;
                                let _ = stream.write_all(&TLS_PROTOCOL_VERSION_ALERT).await;
                                return;
                            }
                            _ => {
                                crate::log::debug!(
                                    "tls from {}: first record does not look like a TLS handshake",
                                    log::mask(peer)
                                );
                                return;
                            }
                        };
                        let acceptor = if !offered_alpn.is_empty()
                            && !offered_alpn
                                .iter()
                                .any(|offered| acceptor.alpn.contains(offered))
                        {
                            &acceptor.without_alpn
                        } else {
                            &acceptor.with_alpn
                        };
                        let captured = penetrating_tls::CapturedStream::new(stream);
                        match tokio::time::timeout(
                            handshake_timeout,
                            Box::pin(acceptor.accept(captured)),
                        )
                        .await
                        {
                            Ok(Ok(tls_stream)) => {
                                let penetrating =
                                    penetrating_tls::ServerPenetratingTlsStream::new(tls_stream);
                                dispatch(
                                    InboundStream::Tls(penetrating),
                                    peer,
                                    local,
                                    original,
                                    handler,
                                )
                                .await
                            }
                            Ok(Err(e)) => crate::log::debug!(
                                "tls handshake from {} failed: {e}",
                                log::mask(peer)
                            ),
                            Err(_) => crate::log::debug!(
                                "tls handshake from {} timed out",
                                log::mask(peer)
                            ),
                        }
                    }
                    (None, Some(obfs)) => {
                        match tokio::time::timeout(
                            handshake_timeout,
                            Box::pin(http_obfs::accept(stream, &obfs)),
                        )
                        .await
                        {
                            Ok(Ok(stream)) => {
                                dispatch(
                                    InboundStream::HttpObfs(stream),
                                    peer,
                                    local,
                                    original,
                                    handler,
                                )
                                .await
                            }
                            Ok(Err(e)) => {
                                crate::log::debug!("http obfs from {} failed: {e}", log::mask(peer))
                            }
                            Err(_) => {
                                crate::log::debug!("http obfs from {} timed out", log::mask(peer))
                            }
                        }
                    }
                    (None, None) => {
                        dispatch(InboundStream::Plain(stream), peer, local, original, handler).await
                    }
                }
            }
        });
    }
}

enum FirstRecord {
    Tls(Vec<Vec<u8>>),
    NotTls,
    /// A ClientHello offering nothing newer than TLS 1.1.
    OldTls,
}

/// Go's TLS server reads the first record header (and whatever else has arrived)
/// and closes without an alert when it is neither a handshake nor an alert, or
/// its version is 16.0 or later. rustls would answer with a decode_error alert.
async fn first_record(
    stream: &mut httpupgrade::PrefixedStream<InboundIo>,
) -> std::io::Result<FirstRecord> {
    use tokio::io::AsyncReadExt;
    let mut head = Vec::with_capacity(4096);
    while head.len() < 5 {
        if stream.read_buf(&mut head).await? == 0 {
            return Ok(FirstRecord::NotTls);
        }
    }
    // Read the rest of the first handshake record so the ALPN extension can be
    // inspected. Bound it: the header check below is what rejects non-TLS.
    let record_len = usize::from(u16::from_be_bytes([head[3], head[4]]));
    let want = 5 + record_len.min(16 * 1024);
    while head.len() < want {
        if stream.read_buf(&mut head).await? == 0 {
            break;
        }
    }
    let vers = u16::from_be_bytes([head[1], head[2]]);
    let kind = if !matches!(head[0], 0x15 | 0x16) || vers >= 0x1000 {
        FirstRecord::NotTls
    } else if client_hello_max_version(&head).is_some_and(|v| v < 0x0303) {
        FirstRecord::OldTls
    } else {
        FirstRecord::Tls(client_hello_alpn(&head))
    };
    stream.unread(head);
    Ok(kind)
}

/// The newest version a ClientHello offers, when the whole hello is in `record`.
fn client_hello_max_version(record: &[u8]) -> Option<u16> {
    let u16_at = |b: &[u8], i: usize| Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]));
    if *record.first()? != 0x16 {
        return None;
    }
    let body = record.get(5..5 + usize::from(u16_at(record, 3)?))?;
    if *body.first()? != 1 {
        return None;
    }
    let len = usize::from(*body.get(1)?) << 16 | usize::from(u16_at(body, 2)?);
    let hello = body.get(4..4 + len)?;
    let legacy = u16_at(hello, 0)?;
    let mut i = 34;
    i += 1 + usize::from(*hello.get(i)?);
    i += 2 + usize::from(u16_at(hello, i)?);
    i += 1 + usize::from(*hello.get(i)?);
    let Some(ext_len) = u16_at(hello, i) else {
        return Some(legacy);
    };
    let exts = hello.get(i + 2..i + 2 + usize::from(ext_len))?;
    let mut j = 0;
    while j + 4 <= exts.len() {
        let (kind, size) = (u16_at(exts, j)?, usize::from(u16_at(exts, j + 2)?));
        let data = exts.get(j + 4..j + 4 + size)?;
        if kind == 43 {
            let list = data.get(1..1 + usize::from(*data.first()?))?;
            return list
                .chunks_exact(2)
                .map(|v| u16::from_be_bytes([v[0], v[1]]))
                .filter(|v| v & 0x0f0f != 0x0a0a)
                .max();
        }
        j += 4 + size;
    }
    Some(legacy)
}

/// ALPN protocol names in a ClientHello record, in the client's order.
fn client_hello_alpn(record: &[u8]) -> Vec<Vec<u8>> {
    let u16_at = |b: &[u8], i: usize| Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]));
    let Some(body) = record
        .get(5..)
        .and_then(|body| body.get(..usize::from(u16_at(record, 3)?)))
    else {
        return Vec::new();
    };
    if body.first() != Some(&1) {
        return Vec::new();
    }
    let Some(len) = body
        .get(1)
        .zip(u16_at(body, 2))
        .map(|(high, low)| usize::from(*high) << 16 | usize::from(low))
    else {
        return Vec::new();
    };
    let Some(hello) = body.get(4..4 + len) else {
        return Vec::new();
    };
    let Some(mut i) = u16_at(hello, 0).map(|_| 34usize) else {
        return Vec::new();
    };
    let Some(session) = hello.get(i).copied() else {
        return Vec::new();
    };
    i += 1 + usize::from(session);
    let Some(ciphers) = u16_at(hello, i) else {
        return Vec::new();
    };
    i += 2 + usize::from(ciphers);
    let Some(compression) = hello.get(i).copied() else {
        return Vec::new();
    };
    i += 1 + usize::from(compression);
    let Some(ext_len) = u16_at(hello, i) else {
        return Vec::new();
    };
    let Some(exts) = hello.get(i + 2..i + 2 + usize::from(ext_len)) else {
        return Vec::new();
    };
    let mut protocols = Vec::new();
    let mut j = 0;
    while j + 4 <= exts.len() {
        let Some(kind) = u16_at(exts, j) else {
            break;
        };
        let Some(size) = u16_at(exts, j + 2) else {
            break;
        };
        let data = &exts[j + 4..(j + 4 + usize::from(size)).min(exts.len())];
        if kind == 16 && data.len() >= 2 {
            let total = usize::from(u16::from_be_bytes([data[0], data[1]]));
            let mut k = 2;
            while k < 2 + total && k < data.len() {
                let n = usize::from(data[k]);
                k += 1;
                if k + n > data.len() {
                    break;
                }
                protocols.push(data[k..k + n].to_vec());
                k += n;
            }
        }
        j += 4 + usize::from(size);
    }
    protocols
}

/// Go's answer to a hello without TLS 1.2: protocol_version in a TLS 1.0 record.
const TLS_PROTOCOL_VERSION_ALERT: [u8; 7] = [0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x46];

async fn dispatch(
    stream: InboundStream,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    original: Option<SocketAddr>,
    handler: InboundHandler,
) {
    let mut stream = stream;
    // Only Vision's direct copy needs TLS reads cut at record boundaries; that
    // costs extra syscalls per record, so every other handler drops it.
    if !matches!(handler, InboundHandler::VlessTcp(_)) {
        xray_proxy::vless::VisionStreamIo::release_record_alignment(&mut stream);
    }
    let f: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> = match handler {
        InboundHandler::VlessTcp(ctx) => Box::pin(async move {
            let tls = stream.handshake_info();
            if let Err(e) = vless::serve_stream(stream, &ctx, peer, &tls).await {
                crate::log::info!("vless from {} rejected: {e}", log::mask(peer));
            }
        }),
        InboundHandler::VlessWs(ctx, ws_settings, trusted_xff) => Box::pin(async move {
            match ws::accept(stream, &ws_settings, &trusted_xff, peer).await {
                Ok((ws_stream, peer)) => {
                    if let Err(e) = vless::serve_stream(
                        ws_stream,
                        &ctx,
                        peer,
                        &crate::fallback::TlsInfo::default(),
                    )
                    .await
                    {
                        crate::log::info!("vless-ws from {} rejected: {e}", log::mask(peer));
                    }
                }
                Err(e) => {
                    crate::log::info!("ws handshake from {} failed: {e}", log::mask(peer));
                }
            }
        }),
        InboundHandler::VlessHttpUpgrade(ctx, hu_settings, trusted_xff) => Box::pin(async move {
            match httpupgrade::accept(stream, &hu_settings, &trusted_xff, peer).await {
                Ok((prefixed_stream, peer)) => {
                    let (uplink, downlink) = tokio::io::split(prefixed_stream);
                    if let Err(e) = vless::serve(uplink, downlink, &ctx, peer).await {
                        crate::log::info!(
                            "vless-httpupgrade from {} rejected: {e}",
                            log::mask(peer)
                        );
                    }
                }
                Err(e) => {
                    crate::log::info!("httpupgrade handshake from {} failed: {e}", log::mask(peer));
                }
            }
        }),
        InboundHandler::TrojanTcp(ctx) => Box::pin(async move {
            let tls = stream.handshake_info();
            let (r, w) = tokio::io::split(stream);
            if let Err(e) = Box::pin(trojan::serve(r, w, &ctx, peer, &tls)).await {
                crate::log::info!("trojan from {} rejected: {e}", log::mask(peer));
            }
        }),
        InboundHandler::AnyTls(ctx) => Box::pin(async move {
            let (r, w) = tokio::io::split(stream);
            if let Err(e) = Box::pin(anytls::serve(r, w, &ctx, peer)).await {
                crate::log::info!("anytls from {} rejected: {e}", log::mask(peer));
            }
        }),
        InboundHandler::TrojanWs(ctx, ws_settings, trusted_xff) => Box::pin(async move {
            match ws::accept(stream, &ws_settings, &trusted_xff, peer).await {
                Ok((ws_stream, peer)) => {
                    let (uplink, downlink) = tokio::io::split(ws_stream);
                    if let Err(e) = Box::pin(trojan::serve(
                        uplink,
                        downlink,
                        &ctx,
                        peer,
                        &Default::default(),
                    ))
                    .await
                    {
                        crate::log::info!("trojan-ws from {} rejected: {e}", log::mask(peer));
                    }
                }
                Err(e) => {
                    crate::log::info!("ws handshake from {} failed: {e}", log::mask(peer));
                }
            }
        }),
        InboundHandler::TrojanHttpUpgrade(ctx, hu_settings, trusted_xff) => Box::pin(async move {
            match httpupgrade::accept(stream, &hu_settings, &trusted_xff, peer).await {
                Ok((prefixed_stream, peer)) => {
                    let (uplink, downlink) = tokio::io::split(prefixed_stream);
                    if let Err(e) = Box::pin(trojan::serve(
                        uplink,
                        downlink,
                        &ctx,
                        peer,
                        &Default::default(),
                    ))
                    .await
                    {
                        crate::log::info!(
                            "trojan-httpupgrade from {} rejected: {e}",
                            log::mask(peer)
                        );
                    }
                }
                Err(e) => {
                    crate::log::info!("httpupgrade handshake from {} failed: {e}", log::mask(peer));
                }
            }
        }),
        InboundHandler::VmessTcp(ctx) => Box::pin(async move {
            let drain = stream.is_raw_tcp();
            let (r, w) = tokio::io::split(stream);
            if let Err(e) = Box::pin(vmess::serve(r, w, &ctx, peer, drain)).await {
                crate::log::info!("vmess from {} rejected: {e}", log::mask(peer));
            }
        }),
        InboundHandler::VmessWs(ctx, ws_settings, trusted_xff) => Box::pin(async move {
            match ws::accept(stream, &ws_settings, &trusted_xff, peer).await {
                Ok((ws_stream, peer)) => {
                    let (uplink, downlink) = tokio::io::split(ws_stream);
                    if let Err(e) =
                        Box::pin(vmess::serve(uplink, downlink, &ctx, peer, false)).await
                    {
                        crate::log::info!("vmess-ws from {} rejected: {e}", log::mask(peer));
                    }
                }
                Err(e) => {
                    crate::log::info!("ws handshake from {} failed: {e}", log::mask(peer));
                }
            }
        }),
        InboundHandler::VmessHttpUpgrade(ctx, hu_settings, trusted_xff) => Box::pin(async move {
            match httpupgrade::accept(stream, &hu_settings, &trusted_xff, peer).await {
                Ok((prefixed_stream, peer)) => {
                    let (uplink, downlink) = tokio::io::split(prefixed_stream);
                    if let Err(e) =
                        Box::pin(vmess::serve(uplink, downlink, &ctx, peer, false)).await
                    {
                        crate::log::info!(
                            "vmess-httpupgrade from {} rejected: {e}",
                            log::mask(peer)
                        );
                    }
                }
                Err(e) => {
                    crate::log::info!("httpupgrade handshake from {} failed: {e}", log::mask(peer));
                }
            }
        }),
        InboundHandler::Socks(ctx, udp, level) => Box::pin(async move {
            let auth = ctx.socks_auth();
            if let Err(e) =
                inbound_proxy::serve_socks(stream, &auth, udp, &ctx, peer, local, level).await
            {
                crate::log::info!("socks from {} rejected: {e}", log::mask(peer));
            }
        }),
        InboundHandler::Http(ctx, level) => Box::pin(async move {
            let auth = ctx.socks_auth();
            if let Err(e) = inbound_proxy::serve_http(stream, &auth, &ctx, peer, level).await {
                crate::log::info!("http from {} rejected: {e}", log::mask(peer));
            }
        }),
        InboundHandler::Shadowsocks(ctx) => Box::pin(async move {
            let raw = stream.raw_tcp_socket();
            if let Err(e) = shadowsocks::serve_tcp(stream, &ctx, peer, raw).await {
                crate::log::info!("shadowsocks from {} rejected: {e}", log::mask(peer));
            }
        }),
        InboundHandler::Dokodemo(ctx, settings) => Box::pin(async move {
            if let Err(e) = dokodemo::serve_tcp(stream, &settings, &ctx, peer, original).await {
                crate::log::warn!("dokodemo from {} rejected: {e}", log::mask(peer));
            }
        }),
        InboundHandler::VlessGrpc(h) | InboundHandler::TrojanGrpc(h) => Box::pin(async move {
            grpc::serve(stream, peer, h).await;
        }),
        InboundHandler::VlessXhttp(h) => Box::pin(async move {
            serve_http(stream, peer, h).await;
        }),
    };
    f.await;
}

const XHTTP_HEADER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4);

/// Requests on one XHTTP connection, as seen by its service.
#[derive(Default)]
struct ConnRequests {
    started: std::sync::atomic::AtomicU64,
    open: std::sync::atomic::AtomicUsize,
}

/// Go's ReadHeaderTimeout: from accept, and on a keep-alive HTTP/1.1 connection from the
/// first byte of the next request, until hyper hands the request to the service. An idle
/// connection has no deadline, as in Go. h2 frames are not request headers.
/// Over the same span it counts the header bytes against Go's read limit,
/// MaxHeaderBytes plus 4096, and answers 431 past it.
struct HeaderDeadline<I> {
    io: I,
    requests: Arc<ConnRequests>,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    armed_at: u64,
    prefix: Vec<u8>,
    h2: bool,
    limit: usize,
    head_len: usize,
    head_done: bool,
    tail: [u8; 3],
}

const HEADERS_TOO_LARGE: &[u8] = b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n431 Request Header Fields Too Large";

impl<I: AsyncRead + AsyncWrite + Unpin> AsyncRead for HeaderDeadline<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::sync::atomic::Ordering::Relaxed;
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.io).poll_read(cx, buf);
        let started = self.requests.started.load(Relaxed);
        if self.deadline.is_some() && started != self.armed_at {
            self.deadline = None;
        }
        if matches!(polled, std::task::Poll::Ready(Ok(()))) && buf.filled().len() > before {
            if self.prefix.len() < 4 {
                let take = (4 - self.prefix.len()).min(buf.filled().len() - before);
                let head = buf.filled()[before..before + take].to_vec();
                self.prefix.extend_from_slice(&head);
                if self.prefix == b"PRI " {
                    self.h2 = true;
                    self.deadline = None;
                }
            } else if !self.h2 && self.deadline.is_none() && self.requests.open.load(Relaxed) == 0 {
                self.deadline = Some(Box::pin(tokio::time::sleep(XHTTP_HEADER_TIMEOUT)));
                self.armed_at = started;
                self.head_len = 0;
                self.head_done = false;
                self.tail = [0; 3];
            }
            if self.deadline.is_some() && !self.h2 && !self.head_done {
                // Only the head counts: hyper reads the body along with it.
                let mut seen = self.tail.to_vec();
                seen.extend_from_slice(&buf.filled()[before..]);
                let head = match seen.windows(4).position(|w| w == b"\r\n\r\n") {
                    Some(end) => {
                        self.head_done = true;
                        (end + 4).saturating_sub(3)
                    }
                    None => {
                        self.tail.copy_from_slice(&seen[seen.len() - 3..]);
                        seen.len() - 3
                    }
                };
                self.head_len += head;
                if self.head_len > self.limit + 4096 {
                    let _ = Pin::new(&mut self.io).poll_write(cx, HEADERS_TOO_LARGE);
                    crate::log::debug!("xhttp: request headers over {} bytes", self.head_len);
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "request headers too large",
                    )));
                }
            }
        }
        if polled.is_pending() {
            if let Some(deadline) = self.deadline.as_mut() {
                if std::future::Future::poll(deadline.as_mut(), cx).is_ready() {
                    return std::task::Poll::Ready(Err(std::io::ErrorKind::TimedOut.into()));
                }
            }
        }
        polled
    }
}

/// A response body that marks its request finished when hyper drops it.
struct TrackedBody {
    inner: xhttp::Body,
    requests: Arc<ConnRequests>,
}

impl Drop for TrackedBody {
    fn drop(&mut self) {
        self.requests
            .open
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

impl hyper::body::Body for TrackedBody {
    type Data = hyper::body::Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for HeaderDeadline<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

async fn serve_http<I>(io: I, peer: SocketAddr, handler: Arc<xhttp::Handler>)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let limit = handler.max_header_bytes();
    let h2_params = handler.h2_params().cloned();
    let requests = Arc::new(ConnRequests::default());
    let tracked = requests.clone();
    let service = service_fn(move |req| {
        use std::sync::atomic::Ordering::Relaxed;
        let (handler, requests) = (handler.clone(), tracked.clone());
        requests.open.fetch_add(1, Relaxed);
        requests.started.fetch_add(1, Relaxed);
        async move {
            let response = handler.handle(req, peer).await;
            Ok::<_, Infallible>(response.map(|inner| TrackedBody { inner, requests }))
        }
    });
    let mut builder = auto::Builder::new(TokioExecutor::new());
    let mut h2 = builder.http2();
    h2.initial_stream_window_size(4 * 1024 * 1024)
        .initial_connection_window_size(16 * 1024 * 1024)
        .max_concurrent_streams(1024);
    if let Some(params) = h2_params {
        if let Some(v) = params.max_concurrent_streams {
            h2.max_concurrent_streams(v);
        }
        if let Some(v) = params.max_read_frame_size {
            h2.max_frame_size(v);
        }
        if let Some(v) = params.initial_connection_window_size {
            h2.initial_connection_window_size(v);
        }
        if let Some(v) = params.initial_stream_window_size {
            h2.initial_stream_window_size(v);
        }
        if let Some(v) = params.keep_alive_interval {
            h2.keep_alive_interval(Some(v));
        }
        if let Some(v) = params.keep_alive_timeout {
            h2.keep_alive_timeout(v);
        }
        if let Some(v) = params.max_header_list_size {
            h2.max_header_list_size(v);
        }
    }
    // XHTTP header uplink splits data over many headers; Go limits only their total size.
    builder.http1().max_headers(MAX_HEADERS);
    // hyper's own head limit is its read buffer (about 408 KiB by default); a larger
    // serverMaxHeaderBytes must not be cut short by it. Smaller buffers cost CPU.
    if limit + 4096 > HYPER_DEFAULT_MAX_BUF {
        builder.http1().max_buf_size(limit + 4096 + 8192);
    }
    // Go's http.Server in Xray's XHTTP hub: ReadHeaderTimeout 4 s from accept. Not hyper's
    // header_read_timeout: it also runs while a keep-alive connection waits for its next
    // request, and Go keeps those open, so a reverse proxy's pooled connection would close
    // under it.
    let io = HeaderDeadline {
        io,
        requests,
        deadline: Some(Box::pin(tokio::time::sleep(XHTTP_HEADER_TIMEOUT))),
        armed_at: 0,
        prefix: Vec::new(),
        h2: false,
        limit,
        head_len: 0,
        head_done: false,
        tail: [0; 3],
    };
    if let Err(e) = builder.serve_connection(TokioIo::new(io), service).await {
        crate::log::debug!("http connection from {} ended: {e}", log::mask(peer));
    }
}

const MAX_HEADERS: usize = 1024;
const HYPER_DEFAULT_MAX_BUF: usize = 8192 + 4096 * 100;

/// Like Go's tls.X509KeyPair: the PEM label only has to end in "PRIVATE KEY",
/// and the DER is tried as PKCS #1, PKCS #8 and SEC 1 (`xray tls cert` labels
/// a PKCS #8 EC key "RSA PRIVATE KEY").
fn load_signing_key(
    provider: &rustls::crypto::CryptoProvider,
    pem: &[u8],
) -> Result<Arc<dyn rustls::sign::SigningKey>, String> {
    use rustls::pki_types::pem::SectionKind;
    use rustls::pki_types::{PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};
    let mut first_error = None;
    if let Ok(key) = PrivateKeyDer::from_pem_slice(pem) {
        match provider.key_provider.load_private_key(key) {
            Ok(k) => return Ok(k),
            Err(e) => first_error = Some(e.to_string()),
        }
    }
    let mut reader = pem;
    while let Ok(Some((kind, der))) = rustls::pki_types::pem::from_buf(&mut reader) {
        if !matches!(
            kind,
            SectionKind::RsaPrivateKey | SectionKind::PrivateKey | SectionKind::EcPrivateKey
        ) {
            continue;
        }
        for key in [
            PrivateKeyDer::from(PrivatePkcs1KeyDer::from(der.clone())),
            PrivateKeyDer::from(PrivatePkcs8KeyDer::from(der.clone())),
            PrivateKeyDer::from(PrivateSec1KeyDer::from(der.clone())),
        ] {
            if let Ok(k) = provider.key_provider.load_private_key(key) {
                return Ok(k);
            }
        }
        break;
    }
    Err(first_error.unwrap_or_else(|| "no usable private key found".to_owned()))
}

fn extract_cert_names(cert_der: &[u8]) -> Vec<String> {
    use x509_parser::prelude::{FromDer, GeneralName, ParsedExtension, X509Certificate};
    let mut names = Vec::new();
    if let Ok((_, cert)) = X509Certificate::from_der(cert_der) {
        for rdn in cert.subject().iter() {
            for attr in rdn.iter() {
                if attr.attr_type() == &x509_parser::oid_registry::OID_X509_COMMON_NAME {
                    if let Ok(cn) = attr.as_str() {
                        names.push(cn.to_ascii_lowercase());
                    }
                }
            }
        }
        for ext in cert.extensions() {
            if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
                for name in &san.general_names {
                    match name {
                        GeneralName::DNSName(dns) => names.push(dns.to_ascii_lowercase()),
                        GeneralName::IPAddress(ip) => {
                            if ip.len() == 4 {
                                names.push(
                                    std::net::Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]).to_string(),
                                );
                            } else if ip.len() == 16 {
                                let mut octets = [0u8; 16];
                                octets.copy_from_slice(ip);
                                names.push(std::net::Ipv6Addr::from(octets).to_string());
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    names
}

pub(crate) fn match_sni(pattern: &str, sni: &str) -> bool {
    let pattern = pattern.to_ascii_lowercase();
    let sni = sni.to_ascii_lowercase();
    if pattern == sni {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if let Some((prefix, domain)) = sni.split_once('.') {
            if !prefix.is_empty() && domain == suffix {
                return true;
            }
        }
    }
    false
}

struct ManagedCert {
    certified_key: Arc<rustls::sign::CertifiedKey>,
    allowed_names: Vec<String>,
    cert_path: Option<PathBuf>,
    key_path: Option<PathBuf>,
    cert_mtime: Option<SystemTime>,
    key_mtime: Option<SystemTime>,
    one_time_loading: bool,
    ocsp_stapling: u64,
}

impl ManagedCert {
    fn check_and_reload(&mut self, provider: &rustls::crypto::CryptoProvider) {
        if self.one_time_loading {
            return;
        }
        let (Some(cert_path), Some(key_path)) = (&self.cert_path, &self.key_path) else {
            return;
        };
        let c_mtime = std::fs::metadata(cert_path).and_then(|m| m.modified()).ok();
        let k_mtime = std::fs::metadata(key_path).and_then(|m| m.modified()).ok();
        if c_mtime == self.cert_mtime && k_mtime == self.key_mtime {
            return;
        }
        let cert_pem = match std::fs::read(cert_path) {
            Ok(b) => b,
            Err(_) => return,
        };
        let key_pem = match std::fs::read(key_path) {
            Ok(b) => b,
            Err(_) => return,
        };
        let certs = match CertificateDer::pem_slice_iter(&cert_pem).collect::<Result<Vec<_>, _>>() {
            Ok(c) if !c.is_empty() => c,
            _ => return,
        };
        let signing_key = match load_signing_key(provider, &key_pem) {
            Ok(k) => k,
            Err(_) => return,
        };
        let cert_names = extract_cert_names(certs[0].as_ref());
        let certified_key = rustls::sign::CertifiedKey::new(certs, signing_key);
        // A reload drops the staple until the next OCSP refresh, as in Xray.
        self.certified_key = Arc::new(certified_key);
        self.allowed_names = cert_names;
        self.cert_mtime = c_mtime;
        self.key_mtime = k_mtime;
    }
}

/// Xray's `setupOcspTicker` with `ocspStapling` set: a refresh at start, then
/// one per interval; a failed one keeps the old staple.
fn spawn_ocsp_stapling(resolver: &Arc<SniCheckingResolver>, index: usize) {
    let interval = {
        let cert = resolver.encipherment_certs[index]
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cert.one_time_loading || cert.ocsp_stapling == 0 {
            return;
        }
        cert.ocsp_stapling
    };
    let resolver = Arc::downgrade(resolver);
    let task = async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval));
        loop {
            ticker.tick().await;
            let Some(resolver) = resolver.upgrade() else {
                return;
            };
            let chain = resolver.encipherment_certs[index]
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .certified_key
                .cert
                .clone();
            match ocsp::fetch(&chain).await {
                Ok(staple) => {
                    let mut cert = resolver.encipherment_certs[index]
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    // A reload during the fetch replaced the chain the staple belongs to.
                    if cert.certified_key.cert != chain {
                        continue;
                    }
                    if cert.certified_key.ocsp.as_deref() != Some(staple.as_slice()) {
                        let mut key = (*cert.certified_key).clone();
                        key.ocsp = Some(staple);
                        cert.certified_key = Arc::new(key);
                    }
                }
                Err(e) => crate::log::warn!("ignoring invalid OCSP: {e}"),
            }
        }
    };
    // The startup config builds TLS before the runtime starts; `run` spawns
    // what waits here. Inbounds added through the API spawn at once.
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => drop(runtime.spawn(task)),
        Err(_) => OCSP_TASKS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(Box::pin(task)),
    }
}

type OcspTask = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

static OCSP_TASKS: std::sync::Mutex<Vec<OcspTask>> = std::sync::Mutex::new(Vec::new());

fn start_ocsp_stapling() {
    for task in OCSP_TASKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .drain(..)
    {
        tokio::spawn(task);
    }
}

const MAX_ISSUED_CERT_CACHE: usize = 4096;

struct ManagedCa {
    ca_cert_der: Vec<u8>,
    ca_key_pem: String,
    build_chain: bool,
    issued_cache: HashMap<String, (Arc<rustls::sign::CertifiedKey>, u64)>,
    next_seq: u64,
}

impl ManagedCa {
    fn get_cached(&self, key: &str) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.issued_cache.get(key).map(|(cert, _)| cert.clone())
    }

    /// Generates and signs an end-entity certificate without holding the CA lock.
    fn issue_unlocked(
        ca_cert_der: &[u8],
        ca_key_pem: &str,
        build_chain: bool,
        key: &str,
        provider: &rustls::crypto::CryptoProvider,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let ca_key = rcgen::KeyPair::from_pem(ca_key_pem).ok()?;
        let der = CertificateDer::from(ca_cert_der.to_vec());
        let issuer = rcgen::Issuer::from_ca_cert_der(&der, ca_key).ok()?;
        let mut params = rcgen::CertificateParams::new(vec![key.to_owned()]).ok()?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, key);
        params.use_authority_key_identifier_extension = true;
        params
            .key_usages
            .push(rcgen::KeyUsagePurpose::DigitalSignature);
        params
            .extended_key_usages
            .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
        let ee_key = rcgen::KeyPair::generate().ok()?;
        let ee_cert = params.signed_by(&ee_key, &issuer).ok()?;
        let mut chain = vec![CertificateDer::from(ee_cert.der().to_vec())];
        if build_chain {
            chain.push(der);
        }
        let key_der = PrivateKeyDer::Pkcs8(ee_key.serialize_der().into());
        let signing_key = provider.key_provider.load_private_key(key_der).ok()?;
        Some(Arc::new(rustls::sign::CertifiedKey::new(
            chain,
            signing_key,
        )))
    }

    fn insert_cached(
        &mut self,
        key: String,
        certified: Arc<rustls::sign::CertifiedKey>,
    ) -> Arc<rustls::sign::CertifiedKey> {
        if let Some((existing, _)) = self.issued_cache.get(&key) {
            return existing.clone();
        }
        // Evict the oldest 25% instead of clearing the entire cache at once.
        if self.issued_cache.len() >= MAX_ISSUED_CERT_CACHE {
            let mut seqs: Vec<u64> = self.issued_cache.values().map(|(_, s)| *s).collect();
            seqs.sort_unstable();
            let cutoff = seqs.get(seqs.len() / 4).copied().unwrap_or(u64::MAX);
            self.issued_cache.retain(|_, (_, s)| *s > cutoff);
        }
        self.next_seq = self.next_seq.wrapping_add(1);
        let seq = self.next_seq;
        self.issued_cache.insert(key, (certified.clone(), seq));
        certified
    }
}

struct SniCheckingResolver {
    encipherment_certs: Vec<RwLock<ManagedCert>>,
    ca_certs: Vec<RwLock<ManagedCa>>,
    reject_unknown_sni: bool,
    provider: Arc<rustls::crypto::CryptoProvider>,
    last_reload_check: std::sync::atomic::AtomicU64,
}

impl std::fmt::Debug for SniCheckingResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SniCheckingResolver")
            .field("reject_unknown_sni", &self.reject_unknown_sni)
            .finish()
    }
}

impl rustls::server::ResolvesServerCert for SniCheckingResolver {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let now = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let last = self
            .last_reload_check
            .load(std::sync::atomic::Ordering::Relaxed);
        if now >= last.saturating_add(5)
            && self
                .last_reload_check
                .compare_exchange(
                    last,
                    now,
                    std::sync::atomic::Ordering::Relaxed,
                    std::sync::atomic::Ordering::Relaxed,
                )
                .is_ok()
        {
            for m in &self.encipherment_certs {
                if let Ok(mut cert) = m.write() {
                    cert.check_and_reload(&self.provider);
                }
            }
        }
        let sni = client_hello.server_name().map(str::to_ascii_lowercase);
        if let Some(ref sni) = sni {
            for m in &self.encipherment_certs {
                if let Ok(cert) = m.read() {
                    if cert
                        .allowed_names
                        .iter()
                        .any(|allowed| match_sni(allowed, sni))
                    {
                        return Some(cert.certified_key.clone());
                    }
                }
            }
            for ca_lock in &self.ca_certs {
                let ca_params = {
                    let Ok(ca) = ca_lock.read() else {
                        continue;
                    };
                    if let Some(cert) = ca.get_cached(sni) {
                        return Some(cert);
                    }
                    (
                        ca.ca_cert_der.clone(),
                        ca.ca_key_pem.clone(),
                        ca.build_chain,
                    )
                };
                if let Some(cert) = ManagedCa::issue_unlocked(
                    &ca_params.0,
                    &ca_params.1,
                    ca_params.2,
                    sni,
                    &self.provider,
                ) {
                    if let Ok(mut ca) = ca_lock.write() {
                        return Some(ca.insert_cached(sni.clone(), cert));
                    }
                    return Some(cert);
                }
            }
        }
        if !self.reject_unknown_sni {
            if let Some(first) = self.encipherment_certs.first() {
                if let Ok(cert) = first.read() {
                    return Some(cert.certified_key.clone());
                }
            }
        }
        None
    }
}

/// Xray's `ParseCurveName`: unknown names are skipped with a warning and the
/// surviving groups keep the configured order.
fn selected_kx_groups(
    names: &[String],
    available: &[&'static dyn rustls::crypto::SupportedKxGroup],
) -> Vec<&'static dyn rustls::crypto::SupportedKxGroup> {
    let mut wanted: Vec<&'static dyn rustls::crypto::SupportedKxGroup> = Vec::new();
    for name in names {
        let group = match name.to_ascii_lowercase().as_str() {
            "curvep256" => Some(rustls::NamedGroup::secp256r1),
            "curvep384" => Some(rustls::NamedGroup::secp384r1),
            "curvep521" => Some(rustls::NamedGroup::secp521r1),
            "x25519" => Some(rustls::NamedGroup::X25519),
            "x25519mlkem768" => Some(rustls::NamedGroup::X25519MLKEM768),
            "secp256r1mlkem768" => Some(rustls::NamedGroup::secp256r1MLKEM768),
            _ => None,
        };
        let Some(group) = group else {
            crate::log::warn!("unsupported curve name: {name}");
            continue;
        };
        match available.iter().find(|candidate| candidate.name() == group) {
            Some(candidate) => {
                if !wanted.iter().any(|chosen| chosen.name() == group) {
                    wanted.push(*candidate);
                }
            }
            None => crate::log::warn!("unsupported curve name: {name}"),
        }
    }
    wanted
}

pub(crate) fn build_rustls_server_config(
    settings: &TlsSettings,
    alpn: Vec<Vec<u8>>,
    only_tls13: bool,
) -> Result<rustls::ServerConfig, String> {
    // aws-lc has VAES/AVX-512 AES-GCM (ring does not) and X25519MLKEM768. Go's server
    // (Xray) prefers the hybrid group, so it goes first, as there.
    let mut provider_builder = rustls::crypto::aws_lc_rs::default_provider();
    provider_builder
        .kx_groups
        .sort_by_key(|g| g.name() != rustls::NamedGroup::X25519MLKEM768);
    if !settings.curve_preferences.is_empty() {
        let wanted = selected_kx_groups(&settings.curve_preferences, &provider_builder.kx_groups);
        if !wanted.is_empty() {
            provider_builder.kx_groups = wanted;
        }
    }
    if !settings.cipher_suites.is_empty() {
        provider_builder.cipher_suites.retain(|cs| {
            let name = format!("{:?}", cs.suite());
            settings.cipher_suites.iter().any(|wanted| {
                wanted.eq_ignore_ascii_case(&name)
                    || wanted.eq_ignore_ascii_case(name.strip_prefix("TLS13_").unwrap_or(&name))
                    || wanted.eq_ignore_ascii_case(name.strip_prefix("TLS_").unwrap_or(&name))
            })
        });
    }
    let provider = Arc::new(provider_builder);

    let cert_configs: Vec<CertConfig> = if !settings.certificates.is_empty() {
        settings.certificates.clone()
    } else {
        vec![CertConfig {
            cert_pem: settings.cert_pem.clone(),
            key_pem: settings.key_pem.clone(),
            cert_file: None,
            key_file: None,
            usage: CertUsage::Encipherment,
            ocsp_stapling: 0,
            one_time_loading: false,
            build_chain: false,
        }]
    };

    let mut encipherment_certs = Vec::new();
    let mut ca_certs = Vec::new();

    for (idx, cert_cfg) in cert_configs.iter().enumerate() {
        match cert_cfg.usage {
            CertUsage::Encipherment => {
                let certs = CertificateDer::pem_slice_iter(&cert_cfg.cert_pem)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| format!("invalid certificate: {e}"))?;
                if certs.is_empty() {
                    return Err("certificate file has no certificates".into());
                }
                let signing_key = load_signing_key(&provider, &cert_cfg.key_pem)
                    .map_err(|e| format!("invalid private key: {e}"))?;
                let mut cert_names = extract_cert_names(certs[0].as_ref());
                if idx == 0 {
                    cert_names.extend(settings.server_names.clone());
                }
                let cert_path = cert_cfg.cert_file.as_ref().map(PathBuf::from);
                let key_path = cert_cfg.key_file.as_ref().map(PathBuf::from);
                let cert_mtime = cert_path
                    .as_ref()
                    .and_then(|p| std::fs::metadata(p).ok())
                    .and_then(|m| m.modified().ok());
                let key_mtime = key_path
                    .as_ref()
                    .and_then(|p| std::fs::metadata(p).ok())
                    .and_then(|m| m.modified().ok());
                let certified_key = rustls::sign::CertifiedKey::new(certs, signing_key);
                encipherment_certs.push(RwLock::new(ManagedCert {
                    certified_key: Arc::new(certified_key),
                    allowed_names: cert_names,
                    cert_path,
                    key_path,
                    cert_mtime,
                    key_mtime,
                    one_time_loading: cert_cfg.one_time_loading,
                    ocsp_stapling: cert_cfg.ocsp_stapling,
                }));
            }
            CertUsage::Issue => {
                let certs = CertificateDer::pem_slice_iter(&cert_cfg.cert_pem)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| format!("invalid CA certificate: {e}"))?;
                if certs.is_empty() {
                    return Err("CA certificate has no certificates".into());
                }
                let key_str = std::str::from_utf8(&cert_cfg.key_pem)
                    .map_err(|e| format!("invalid CA key utf8: {e}"))?;
                ca_certs.push(RwLock::new(ManagedCa {
                    ca_cert_der: certs[0].as_ref().to_vec(),
                    ca_key_pem: key_str.to_string(),
                    build_chain: cert_cfg.build_chain,
                    issued_cache: HashMap::new(),
                    next_seq: 0,
                }));
            }
            CertUsage::Verify => {
                // Client certificate verification authority
            }
        }
    }

    if encipherment_certs.is_empty() && ca_certs.is_empty() {
        return Err("certificate file has no certificates".into());
    }

    let now = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let resolver = Arc::new(SniCheckingResolver {
        encipherment_certs,
        ca_certs,
        reject_unknown_sni: settings.reject_unknown_sni,
        provider: provider.clone(),
        last_reload_check: std::sync::atomic::AtomicU64::new(now),
    });
    for index in 0..resolver.encipherment_certs.len() {
        spawn_ocsp_stapling(&resolver, index);
    }

    let versions: &[&'static rustls::SupportedProtocolVersion] = if only_tls13 {
        &[&rustls::version::TLS13]
    } else {
        match (
            settings.min_version.as_deref(),
            settings.max_version.as_deref(),
        ) {
            (Some("1.3"), _) => &[&rustls::version::TLS13],
            (_, Some("1.2")) => &[&rustls::version::TLS12],
            _ => rustls::ALL_VERSIONS,
        }
    };

    if settings.ech_server_keys.is_some() {
        crate::log::warn!(
            "tlsSettings.echServerKeys is not supported yet, ECH is off for this inbound"
        );
    }

    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    config.alpn_protocols = alpn;
    // Go's crypto/tls (Xray) never compresses certificates. Matching it also avoids a
    // memory spike: concurrent cache misses each run a brotli/zlib compressor.
    config.cert_compressors = Vec::new();
    Ok(config)
}

pub(crate) fn tls_acceptors(
    settings: &TlsSettings,
    is_xhttp: bool,
    is_grpc: bool,
) -> Result<TlsAcceptors, String> {
    let (alpn, only_tls13) = if is_xhttp && settings.alpn.as_slice() == ["h3"] {
        (vec![b"h3".to_vec()], true)
    } else {
        let alpn: Vec<Vec<u8>> = settings
            .alpn
            .iter()
            .filter(|p| *p != "h3")
            .map(|p| p.as_bytes().to_vec())
            .collect();
        // Xray's GetTLSConfig: grpc-go asks for h2, everything else gets h2 and
        // http/1.1, which the fallbacks' "alpn" match against.
        let alpn = if !alpn.is_empty() {
            alpn
        } else if is_grpc {
            vec![b"h2".to_vec()]
        } else {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        };
        (alpn, false)
    };
    let with_alpn = TlsAcceptor::from(Arc::new(build_rustls_server_config(
        settings,
        alpn.clone(),
        only_tls13,
    )?));
    let without_alpn = TlsAcceptor::from(Arc::new(build_rustls_server_config(
        settings,
        Vec::new(),
        only_tls13,
    )?));
    Ok(TlsAcceptors {
        with_alpn,
        without_alpn,
        alpn,
    })
}

fn run_test_route(args: &[String]) -> ExitCode {
    let mut config_path = "config.json".to_string();
    let mut ip_str = None;
    let mut domain = None;
    let mut port = 443u16;
    let mut source_str = "127.0.0.1:0".to_string();
    let mut is_udp = false;
    let mut inbound = "in".to_string();
    let mut sniffed_proto_str: Option<String> = None;
    let usage = format!("{} test-route -c <config.json> [OPTIONS]", program_name());

    let mut iter = args.iter().map(String::as_str);
    while let Some(arg) = iter.next() {
        macro_rules! value {
            () => {
                match iter.next() {
                    Some(value) => value,
                    None => {
                        return usage_error(format!("flag needs an argument: {arg}"), &usage);
                    }
                }
            };
        }
        match arg {
            "-c" | "--config" => config_path = value!().to_string(),
            "--ip" => ip_str = Some(value!().to_string()),
            "--domain" => domain = Some(value!().to_string()),
            "--port" => {
                let text = value!();
                port = match text.parse::<u16>() {
                    Ok(port) => port,
                    Err(_) => {
                        return usage_error(
                            format!("invalid --port {text:?}: expected 0-65535"),
                            &usage,
                        );
                    }
                };
            }
            "--source" => source_str = value!().to_string(),
            "--protocol" | "--network" => {
                let text = value!();
                if text.eq_ignore_ascii_case("udp") {
                    is_udp = true;
                } else if text.eq_ignore_ascii_case("tcp") {
                    is_udp = false;
                } else {
                    return usage_error(
                        format!("invalid --protocol {text:?}: expected tcp or udp"),
                        &usage,
                    );
                }
            }
            "--sniff" | "--sniffed" | "--protocol-l7" => {
                sniffed_proto_str = Some(value!().to_string())
            }
            "--inbound" => inbound = value!().to_string(),
            "--help" | "-h" => {
                outln!("Usage: {usage}");
                outln!();
                outln!("Options:");
                outln!("  -c, --config <FILE>     Configuration file (default: config.json)");
                outln!("  --ip <IP>               Destination IP address");
                outln!("  --domain <DOMAIN>       Destination domain name");
                outln!("  --port <PORT>           Destination port (default: 443)");
                outln!("  --source <IP:PORT>      Source socket address (default: 127.0.0.1:0)");
                outln!("  --protocol <tcp|udp>    L4 protocol / network (default: tcp)");
                outln!("  --sniff <tls|http|quic> Sniffed L7 application protocol");
                outln!("  --inbound <TAG>         Inbound tag (default: in)");
                return ExitCode::SUCCESS;
            }
            other => {
                return usage_error(format!("flag provided but not defined: {other}"), &usage);
            }
        }
    }

    let ip = match ip_str.as_deref() {
        Some(text) => match text.parse::<std::net::IpAddr>() {
            Ok(ip) => Some(ip),
            Err(e) => {
                return usage_error(format!("invalid --ip {text:?}: {e}"), &usage);
            }
        },
        None => None,
    };
    let source: std::net::SocketAddr = match source_str.parse() {
        Ok(source) => source,
        Err(e) => {
            return usage_error(format!("invalid --source {:?}: {e}", source_str), &usage);
        }
    };

    let config = match config::load(&config_path) {
        Ok(c) => c,
        Err(e) => return fail_start(e),
    };

    let router = config.router;

    let network = if is_udp {
        xray_config::Network::Udp
    } else {
        xray_config::Network::Tcp
    };

    let sniffed_proto: Option<&'static str> =
        sniffed_proto_str.map(|s| match s.to_ascii_lowercase().as_str() {
            "tls" => "tls",
            "http" => "http",
            "quic" => "quic",
            "bittorrent" => "bittorrent",
            other => Box::leak(other.to_string().into_boxed_str()) as &'static str,
        });

    let query = crate::routing::Query {
        inbound: &inbound,
        inbound_protocol: None,
        inbound_port: 0,
        user: "",
        source,
        network,
        domain: domain.as_deref(),
        ip,
        port,
        protocol: sniffed_proto,
        attributes: None,
        local_ip: None,
        vless_route: None,
        process_info: None,
    };

    let explanation = router.explain(&query);
    outln!("{explanation}");
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(legacy: u16, versions: Option<&[u16]>) -> Vec<u8> {
        let mut h = legacy.to_be_bytes().to_vec();
        h.extend([0u8; 32]); // random
        h.push(0); // session id
        h.extend([0, 2, 0x13, 0x01, 1, 0]); // one suite, null compression
        if let Some(vs) = versions {
            let list: Vec<u8> = vs.iter().flat_map(|v| v.to_be_bytes()).collect();
            let mut ext = vec![0, 43];
            ext.extend(((list.len() + 1) as u16).to_be_bytes());
            ext.push(list.len() as u8);
            ext.extend(list);
            h.extend((ext.len() as u16).to_be_bytes());
            h.extend(ext);
        }
        let mut body = vec![1, 0];
        body.extend((h.len() as u16).to_be_bytes());
        body.extend(h);
        let mut rec = vec![0x16, 3, 1];
        rec.extend((body.len() as u16).to_be_bytes());
        rec.extend(body);
        rec
    }

    #[test]
    fn loads_a_pkcs8_key_labeled_rsa_like_go() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let pem = rcgen::KeyPair::generate().unwrap().serialize_pem();
        let mislabeled = pem.replace("PRIVATE KEY", "RSA PRIVATE KEY");
        assert!(load_signing_key(&provider, mislabeled.as_bytes()).is_ok());
        assert!(load_signing_key(&provider, b"not a key").is_err());
    }

    #[test]
    fn curve_preferences_keep_configured_order_and_skip_unknown() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let names = vec![
            "CurveP256".to_owned(),
            "madeup".to_owned(),
            "X25519".to_owned(),
            "CurveP256".to_owned(),
        ];
        let groups = selected_kx_groups(&names, &provider.kx_groups);
        assert_eq!(
            groups.iter().map(|group| group.name()).collect::<Vec<_>>(),
            vec![rustls::NamedGroup::secp256r1, rustls::NamedGroup::X25519]
        );
    }

    #[test]
    fn reads_the_newest_offered_tls_version() {
        assert_eq!(client_hello_max_version(&hello(0x0301, None)), Some(0x0301));
        assert_eq!(client_hello_max_version(&hello(0x0303, None)), Some(0x0303));
        let tls13 = hello(0x0303, Some(&[0x0a0a, 0x0304, 0x0303]));
        assert_eq!(client_hello_max_version(&tls13), Some(0x0304));
        assert_eq!(
            client_hello_max_version(&hello(0x0303, Some(&[0x0302]))),
            Some(0x0302)
        );
        let cut = hello(0x0301, None);
        assert_eq!(client_hello_max_version(&cut[..cut.len() - 1]), None);
    }

    #[test]
    fn test_match_sni() {
        assert!(match_sni("example.com", "example.com"));
        assert!(match_sni("example.com", "EXAMPLE.COM"));
        assert!(!match_sni("example.com", "other.com"));
        assert!(match_sni("*.example.com", "api.example.com"));
        assert!(match_sni("*.example.com", "WWW.EXAMPLE.COM"));
        assert!(!match_sni("*.example.com", "example.com"));
        assert!(!match_sni("*.example.com", "deep.sub.example.com"));
    }

    #[test]
    fn test_extract_cert_names() {
        let cert = rcgen::generate_simple_self_signed(vec![
            "example.org".to_owned(),
            "*.sub.example.org".to_owned(),
            "127.0.0.1".to_owned(),
        ])
        .unwrap();
        let cert_der = cert.cert.der();
        let names = extract_cert_names(cert_der);
        assert!(names.contains(&"example.org".to_string()));
        assert!(names.contains(&"*.sub.example.org".to_string()));
        assert!(names.contains(&"127.0.0.1".to_string()));
    }

    #[test]
    fn test_tls_resolver_reload_and_ca_issue() {
        // 1. Generate CA certificate
        let mut ca_params = rcgen::CertificateParams::new(vec!["Test CA".to_string()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .key_usages
            .push(rcgen::KeyUsagePurpose::KeyCertSign);
        ca_params
            .key_usages
            .push(rcgen::KeyUsagePurpose::DigitalSignature);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_cert_pem = ca_cert.pem().into_bytes();
        let ca_key_pem = ca_key.serialize_pem().into_bytes();

        // 2. Generate regular server cert
        let srv_cert = rcgen::generate_simple_self_signed(vec!["srv.test".to_string()]).unwrap();
        let srv_cert_pem = srv_cert.cert.pem().into_bytes();
        let srv_key_pem = srv_cert.signing_key.serialize_pem().into_bytes();

        let tmp_dir = std::env::temp_dir().join(format!("xray_test_tls_{}", rand::random::<u64>()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let cert_path = tmp_dir.join("cert.pem");
        let key_path = tmp_dir.join("key.pem");
        std::fs::write(&cert_path, &srv_cert_pem).unwrap();
        std::fs::write(&key_path, &srv_key_pem).unwrap();

        let settings = TlsSettings {
            cert_pem: srv_cert_pem.clone(),
            key_pem: srv_key_pem.clone(),
            certificates: vec![
                CertConfig {
                    cert_pem: srv_cert_pem,
                    key_pem: srv_key_pem,
                    cert_file: Some(cert_path.to_str().unwrap().to_string()),
                    key_file: Some(key_path.to_str().unwrap().to_string()),
                    usage: CertUsage::Encipherment,
                    ocsp_stapling: 3600,
                    one_time_loading: false,
                    build_chain: false,
                },
                CertConfig {
                    cert_pem: ca_cert_pem,
                    key_pem: ca_key_pem,
                    cert_file: None,
                    key_file: None,
                    usage: CertUsage::Issue,
                    ocsp_stapling: 0,
                    one_time_loading: true,
                    build_chain: true,
                },
            ],
            alpn: vec!["h2".to_string()],
            reject_unknown_sni: true,
            server_names: vec![],
            min_version: None,
            max_version: None,
            cipher_suites: vec![],
            curve_preferences: vec![],
            ech_server_keys: Some("ACD2AjC5yuBQ3430geNDLdIRndloCry/DBb9ZeYp0TmeowBB/g0APQAAIAAgc4hPORS8ScksWQD0R7PAgwm7s9Ye+iPaS4XLQv5IEnAABAABAAEADnB1YmxpYy5leGFtcGxlAAA=".to_string()),
            ech_config_list: None,
        };

        let config = build_rustls_server_config(&settings, vec![b"h2".to_vec()], false).unwrap();
        assert_eq!(config.alpn_protocols, vec![b"h2".to_vec()]);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_x25519_generation_and_derivation() {
        let (priv1, pub1, hash1) = cli::generate_or_derive_x25519(None, false).unwrap();
        assert_eq!(priv1.len(), 43);
        assert_eq!(pub1.len(), 43);
        assert_eq!(hash1.len(), 43);

        let (priv2, pub2, hash2) = cli::generate_or_derive_x25519(Some(&priv1), false).unwrap();
        assert_eq!(priv2, priv1);
        assert_eq!(pub2, pub1);
        assert_eq!(hash2, hash1);

        assert!(cli::generate_or_derive_x25519(Some("not-a-valid-key"), false).is_err());

        let (wg_priv, wg_pub, wg_hash) = cli::generate_or_derive_x25519(None, true).unwrap();
        assert_eq!(wg_priv.len(), 44);
        assert_eq!(wg_pub.len(), 44);
        assert_eq!(wg_hash.len(), 44);
        let (wg_priv2, wg_pub2, wg_hash2) =
            cli::generate_or_derive_x25519(Some(&wg_priv), true).unwrap();
        assert_eq!((wg_priv2, wg_pub2, wg_hash2), (wg_priv, wg_pub, wg_hash));
    }

    #[test]
    fn test_mldsa65_mlkem768_and_vlessenc() {
        let (seed, verify) = cli::generate_or_derive_mldsa65(None).unwrap();
        assert_eq!(seed.len(), 43);
        let (seed2, verify2) = cli::generate_or_derive_mldsa65(Some(&seed)).unwrap();
        assert_eq!(seed2, seed);
        assert_eq!(verify2, verify);
        assert!(cli::generate_or_derive_mldsa65(Some("short")).is_err());

        let (kseed, kclient, khash) = cli::generate_or_derive_mlkem768(None).unwrap();
        assert_eq!(kseed.len(), 86);
        assert_eq!(khash.len(), 43);
        let (kseed2, kclient2, khash2) = cli::generate_or_derive_mlkem768(Some(&kseed)).unwrap();
        assert_eq!((kseed2, kclient2, khash2), (kseed, kclient, khash));
        assert!(cli::generate_or_derive_mlkem768(Some("short")).is_err());

        let vlessenc = cli::format_vlessenc_output();
        assert!(vlessenc.contains("Authentication: X25519, not Post-Quantum"));
        assert!(vlessenc.contains("Authentication: ML-KEM-768, Post-Quantum"));
        for line in vlessenc.lines() {
            if let Some(rest) = line.strip_prefix("\"decryption\": \"") {
                let dec = rest.trim_end_matches('"');
                let parsed = dec.parse::<xray_vless_encryption::ServerConfig>();
                assert!(parsed.is_ok(), "server decryption failed to parse: {dec}");
            } else if let Some(rest) = line.strip_prefix("\"encryption\": \"") {
                let enc = rest.trim_end_matches('"');
                let parsed = enc.parse::<xray_vless_encryption::Encryption>();
                assert!(parsed.is_ok(), "client encryption failed to parse: {enc}");
            }
        }
    }

    #[test]
    fn test_tls_cert_ech_hash_and_base64() {
        let dur = cli::parse_go_duration("240h30m").unwrap();
        assert_eq!(dur, std::time::Duration::from_secs(240 * 3600 + 30 * 60));

        let (cert_pem, key_pem) = cli::generate_tls_cert(
            &["example.test".into()],
            "Test CN",
            "Test Org",
            true,
            std::time::Duration::from_secs(3600),
        )
        .unwrap();
        assert!(cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(key_pem.contains("BEGIN PRIVATE KEY"));

        let hashes = cli::cert_hashes_from_bytes(cert_pem.as_bytes()).unwrap();
        assert_eq!(hashes.len(), 1);
        assert_eq!(hashes[0].0, "Test CN");
        assert_eq!(hashes[0].1.len(), 64);

        use base64::Engine;
        let (cfg, keys) = cli::generate_or_restore_ech("ech.test", None).unwrap();
        let keys_b64 = base64::engine::general_purpose::STANDARD.encode(&keys);
        let (cfg2, keys2) = cli::generate_or_restore_ech("ignored", Some(&keys_b64)).unwrap();
        assert_eq!(cfg2, cfg);
        assert_eq!(keys2, keys);
        assert!(cli::generate_or_restore_ech("x", Some("AAAA")).is_err());

        let payload = b"hello xray base64!\x00\xff";
        let plain = cli::encode_xray_base64(payload, false).unwrap();
        assert!(plain.starts_with("base64:"));
        assert_eq!(cli::decode_xray_base64(&plain, false).unwrap(), payload);

        let gz = cli::encode_xray_base64(payload, true).unwrap();
        assert!(gz.starts_with("base64+gzip:"));
        assert_eq!(cli::decode_xray_base64(&gz, false).unwrap(), payload);
    }

    #[test]
    fn test_config_merge_confdir_semantics() {
        let dir = std::env::temp_dir().join(format!("xray_merge_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let f1 = dir.join("01-base.json");
        let f2 = dir.join("02-override.json");
        let f3 = dir.join("03-tail.json");
        std::fs::write(
            &f1,
            r#"{"inbounds": [{"tag": "in-1", "port": 10001, "listen": "127.0.0.1", "protocol": "socks"}], "outbounds": [{"tag": "direct", "protocol": "freedom"}]}"#,
        )
        .unwrap();
        std::fs::write(
            &f2,
            r#"{"inbounds": [{"tag": "in-1", "port": 10002, "listen": "127.0.0.1", "protocol": "socks"}], "outbounds": [{"tag": "prepended", "protocol": "blackhole"}]}"#,
        )
        .unwrap();
        std::fs::write(
            &f3,
            r#"{"outbounds": [{"tag": "appended", "protocol": "blackhole"}]}"#,
        )
        .unwrap();

        let paths = vec![
            f1.to_string_lossy().into_owned(),
            f2.to_string_lossy().into_owned(),
            f3.to_string_lossy().into_owned(),
        ];
        let (cfg, merged) = config::load_merged(&paths).unwrap();
        assert_eq!(cfg.inbounds.len(), 1);
        assert_eq!(cfg.inbounds[0].port, 10002);
        let merged_tags: Vec<&str> = merged["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|o| o["tag"].as_str())
            .collect();
        assert_eq!(merged_tags, vec!["prepended", "direct", "appended"]);

        let collected = collect_config_paths(&[], Some(&dir.to_string_lossy())).unwrap();
        assert_eq!(collected.len(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_api_cli_end_to_end() {
        stats::init(stats::Policy::default());
        let router = Arc::new(
            routing::Router::build(
                &serde_json::json!({
                    "outbounds": [{"tag": "direct", "protocol": "freedom"}]
                }),
                &[],
            )
            .unwrap(),
        );
        let inbound_manager = Arc::new(api::InboundManager::new(router.clone()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        api::serve(
            addr,
            vec![
                "statsservice".into(),
                "handlerservice".into(),
                "loggerservice".into(),
                "routingservice".into(),
            ],
            inbound_manager,
            router,
            None,
        )
        .await
        .unwrap();

        let server = addr.to_string();
        let sys: api::SysStatsResponse = api_cli::grpc_unary(
            &server,
            "/xray.app.stats.command.StatsService/GetSysStats",
            &api::RestartLoggerRequest {},
            std::time::Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert!(sys.num_goroutine >= 1);

        let lsi: api::ListInboundsResponse = api_cli::grpc_unary(
            &server,
            "/xray.app.proxyman.command.HandlerService/ListInbounds",
            &api::ListInboundsRequest { is_only_tags: true },
            std::time::Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert!(lsi.inbounds.is_empty());

        let lso: api::ListOutboundsResponse = api_cli::grpc_unary(
            &server,
            "/xray.app.proxyman.command.HandlerService/ListOutbounds",
            &api::ListOutboundsRequest {},
            std::time::Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(lso.outbounds.len(), 1);
        assert_eq!(lso.outbounds[0].tag, "direct");

        let _: api::RestartLoggerResponse = api_cli::grpc_unary(
            &server,
            "/xray.app.log.command.LoggerService/RestartLogger",
            &api::RestartLoggerRequest {},
            std::time::Duration::from_secs(2),
        )
        .await
        .unwrap();

        use prost::Message;
        let rcfg = api::RouterConfigProto {
            domain_strategy: 0,
            rule: vec![api::RoutingRuleProto {
                tag: "direct".into(),
                rule_tag: "test-sib-rule".into(),
                source_ip: vec![api::IpRuleProto {
                    geoip: None,
                    custom: Some(api::CidrProto {
                        ip: vec![192, 0, 2, 10].into(),
                        prefix: 32,
                    }),
                }],
                ..Default::default()
            }],
            balancing_rule: Vec::new(),
            script: String::new(),
        };
        let _: api::AddRuleResponse = api_cli::grpc_unary(
            &server,
            "/xray.app.router.command.RoutingService/AddRule",
            &api::AddRuleRequest {
                config: Some(api::TypedMessage {
                    r#type: "xray.app.router.Config".into(),
                    value: rcfg.encode_to_vec().into(),
                }),
                should_append: true,
            },
            std::time::Duration::from_secs(2),
        )
        .await
        .unwrap();

        let rules: api::ListRuleResponse = api_cli::grpc_unary(
            &server,
            "/xray.app.router.command.RoutingService/ListRule",
            &api::ListRuleRequest {},
            std::time::Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(rules.rules.len(), 1);
        assert_eq!(rules.rules[0].rule_tag, "test-sib-rule");

        let _: api::RemoveRuleResponse = api_cli::grpc_unary(
            &server,
            "/xray.app.router.command.RoutingService/RemoveRule",
            &api::RemoveRuleRequest {
                rule_tag: "test-sib-rule".into(),
            },
            std::time::Duration::from_secs(2),
        )
        .await
        .unwrap();
    }

    #[test]
    fn uuid_matches_xray_short_input_rules() {
        // Xray hashes short input with the nil namespace.
        assert_eq!(
            uuid::Uuid::new_v5(&uuid::Uuid::nil(), b"example").to_string(),
            "feb54431-301b-52bb-a6dd-e1e93e81bb9e"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_inbound_socket_binds_and_accepts() {
        let sock_path =
            std::env::temp_dir().join(format!("xray-unix-in-{}.sock", rand::random::<u64>()));
        let cfg = config::parse(
            &serde_json::json!({
                "inbounds": [{
                    "tag": "unix-vless",
                    "listen": sock_path.to_string_lossy(),
                    "protocol": "vless",
                    "settings": {"clients": [{"id": "00000000-0000-0000-0000-000000000000"}], "decryption": "none"}
                }]
            })
            .to_string(),
        )
        .unwrap();
        let listener = bind(&cfg.inbounds[0]).await.unwrap();
        let client_fut = tokio::net::UnixStream::connect(&sock_path);
        let (accepted, connected) = tokio::join!(listener.accept(), client_fut);
        assert!(accepted.is_ok());
        assert!(connected.is_ok());
        drop(listener);
        assert!(!sock_path.exists());
    }
}
