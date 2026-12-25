//! The xdrive transport (transport/internet/xdrive in official Xray-core).
//!
//! A stream transport backed by storage (local filesystem, Google Drive, S3, template).
//! Non-slot stores (such as local storage) use a Write-Ahead Log (WAL) of segments:
//! - Sessions announced in `sessions/<unix_nano>-<session_id>`.
//! - Streams carried in `streams/<session_id>/c2s/` (uplink) and `streams/<session_id>/s2c/` (downlink).
//! - Segments named `%09d.seg` (e.g. `000000000.seg`, `000000001.seg`).
//! - End of stream marked by `%09d.end` on clean close.
//! - Error marked by `%09d.err`.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, Mutex, Notify, Semaphore};

use xray_transport::xdrive::{
    keep_alive_for, XdriveConfig as TransportXdriveConfig, XdriveHttpConfig, XdriveS3,
    XdriveServerStorage, XdriveStorageConfig, XdriveTemplate, XdriveTransport, XdriveTuning,
};
use xray_transport::{BoxedTransportStream, TlsClientConfig, TransportDialer};

use xray_proxy::vless::VisionStreamIo;

#[derive(Clone)]
pub struct CancellationToken {
    notify: Arc<Notify>,
    cancelled: Arc<AtomicBool>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self {
            notify: Arc::new(Notify::new()),
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub async fn cancelled(&self) {
        let notified = self.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.is_cancelled() {
            return;
        }
        notified.await;
    }
}

struct CancelOnDrop(CancellationToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

pub const DEFAULT_SEGMENT_BYTES: usize = 512 * 1024;
pub const DEFAULT_FLUSH_INTERVAL: Duration = Duration::from_millis(20);
pub const DEFAULT_MIN_POLL_INTERVAL: Duration = Duration::from_millis(50);
pub const DEFAULT_MAX_POLL_INTERVAL: Duration = Duration::from_millis(500);
pub const DEFAULT_EAGER_WINDOW: Duration = Duration::from_millis(2000);
pub const DEFAULT_HOLE_TIMEOUT: Duration = Duration::from_millis(30000);
pub const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(300);
pub const DEFAULT_CONCURRENCY: usize = 8;

pub const MAX_SEGMENT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_CONCURRENCY: usize = 64;
pub const MAX_COALESCED_TICKS: usize = 8;

pub const SESSIONS_DIR: &str = "sessions";
pub const STREAMS_DIR: &str = "streams";
pub const UPLINK_DIR: &str = "c2s";
pub const DOWNLINK_DIR: &str = "s2c";

pub const SEG_SUFFIX: &str = ".seg";
pub const END_SUFFIX: &str = ".end";
pub const ERR_SUFFIX: &str = ".err";

const TEMP_PREFIX: &str = ".xdrive-tmp-";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XdriveParams {
    pub segment_bytes: usize,
    pub flush_interval: Duration,
    pub min_poll_interval: Duration,
    pub max_poll_interval: Duration,
    pub eager_window: Duration,
    pub hole_timeout: Duration,
    pub session_ttl: Duration,
    pub concurrency: usize,
}

impl Default for XdriveParams {
    fn default() -> Self {
        Self {
            segment_bytes: DEFAULT_SEGMENT_BYTES,
            flush_interval: DEFAULT_FLUSH_INTERVAL,
            min_poll_interval: DEFAULT_MIN_POLL_INTERVAL,
            max_poll_interval: DEFAULT_MAX_POLL_INTERVAL,
            eager_window: DEFAULT_EAGER_WINDOW,
            hole_timeout: DEFAULT_HOLE_TIMEOUT,
            session_ttl: DEFAULT_SESSION_TTL,
            concurrency: DEFAULT_CONCURRENCY,
        }
    }
}

#[derive(Debug, Clone)]
pub struct XdriveConfig {
    pub remote_folder: String,
    pub service: String,
    pub secrets: Vec<String>,
    pub params: XdriveParams,
    pub transport: Option<Arc<XdriveTransport>>,
}

impl PartialEq for XdriveConfig {
    fn eq(&self, other: &Self) -> bool {
        self.remote_folder == other.remote_folder
            && self.service == other.service
            && self.secrets == other.secrets
            && self.params == other.params
    }
}

impl Eq for XdriveConfig {}

fn local_u32(settings: &Value, key: &str) -> Result<Option<u32>, String> {
    match settings.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .map(Some)
            .ok_or_else(|| format!("xdriveSettings.{key} must be a 32-bit unsigned number")),
        Some(_) => Err(format!("xdriveSettings.{key} must be a number")),
    }
}

pub fn parse_xdrive_settings(settings: &Value) -> Result<XdriveConfig, String> {
    if !settings.is_object() {
        return Err("xdriveSettings must be an object".into());
    }
    let service = settings
        .get("service")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let remote_folder = match settings.get("remoteFolder") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(folder)) => folder.clone(),
        Some(_) => return Err("xdriveSettings.remoteFolder must be a string".into()),
    };

    let secrets: Vec<String> = match settings.get("secrets") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(values)) => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(String::from)
                    .ok_or_else(|| "xdriveSettings.secrets must hold strings".to_string())
            })
            .collect::<Result<_, _>>()?,
        Some(_) => return Err("xdriveSettings.secrets must be an array".into()),
    };

    for key in ["s3", "template"] {
        if let Some(value) = settings.get(key).filter(|value| !value.is_null()) {
            if !value.is_object() {
                return Err(format!("xdriveSettings.{key} must be an object"));
            }
        }
    }

    let service = match service.as_str() {
        "local" => "local".to_string(),
        "Google Drive" => "google-drive".to_string(),
        "google-drive" => "google-drive".to_string(),
        "template" => "template".to_string(),
        "s3" => "s3".to_string(),
        _ => {
            return Err(format!(
                r#"unknown "service": "{service}", use "google-drive", "template", "s3" or "local""#
            ));
        }
    };

    match service.as_str() {
        "local" => {
            if remote_folder.is_empty() {
                return Err(r#"empty "remoteFolder""#.into());
            }
        }
        "google-drive" => {
            if remote_folder.is_empty() {
                return Err(r#"empty "remoteFolder", it must be a Google Drive folder id"#.into());
            }
            if secrets.len() != 3 {
                return Err(
                    "Google Drive needs 3 secrets in order of ClientID, ClientSecret, RefreshToken"
                        .into(),
                );
            }
            for (i, s) in secrets.iter().enumerate() {
                if s.is_empty() {
                    return Err(format!("Google Drive secret {i} is empty"));
                }
            }
        }
        "template"
            if settings.get("template").is_none()
                || settings.get("template") == Some(&Value::Null) =>
        {
            return Err(r#"service "template" needs a "template" object"#.into());
        }
        "s3" if settings.get("s3").is_none() || settings.get("s3") == Some(&Value::Null) => {
            return Err(r#"service "s3" needs an "s3" object"#.into());
        }
        _ => {}
    }
    let transport = if service == "local" {
        None
    } else {
        Some(Arc::new(build_http_xdrive_transport(settings)?))
    };

    let segment_bytes = local_u32(settings, "segmentBytes")?
        .map(|value| (value as usize).min(MAX_SEGMENT_BYTES))
        .filter(|value| *value > 0)
        .unwrap_or(DEFAULT_SEGMENT_BYTES);

    let flush_interval = local_u32(settings, "flushIntervalMs")?
        .filter(|value| *value > 0)
        .map(|value| Duration::from_millis(u64::from(value)))
        .unwrap_or(DEFAULT_FLUSH_INTERVAL);

    let min_poll_interval = local_u32(settings, "pollIntervalMs")?
        .filter(|value| *value > 0)
        .map(|value| Duration::from_millis(u64::from(value)))
        .unwrap_or(DEFAULT_MIN_POLL_INTERVAL);

    let mut max_poll_interval = local_u32(settings, "maxPollIntervalMs")?
        .filter(|value| *value > 0)
        .map(|value| Duration::from_millis(u64::from(value)))
        .unwrap_or(DEFAULT_MAX_POLL_INTERVAL);
    if max_poll_interval < min_poll_interval {
        max_poll_interval = min_poll_interval;
    }

    let eager_window = local_u32(settings, "eagerWindowMs")?
        .filter(|value| *value > 0)
        .map(|value| Duration::from_millis(u64::from(value)))
        .unwrap_or(DEFAULT_EAGER_WINDOW);

    let hole_timeout = local_u32(settings, "holeTimeoutMs")?
        .filter(|value| *value > 0)
        .map(|value| Duration::from_millis(u64::from(value)))
        .unwrap_or(DEFAULT_HOLE_TIMEOUT);

    let session_ttl = local_u32(settings, "sessionTtlSeconds")?
        .filter(|value| *value > 0)
        .map(|value| Duration::from_secs(u64::from(value)))
        .unwrap_or(DEFAULT_SESSION_TTL);

    let concurrency = local_u32(settings, "concurrency")?
        .map(|value| (value as usize).min(MAX_CONCURRENCY))
        .filter(|value| *value > 0)
        .unwrap_or(DEFAULT_CONCURRENCY);

    Ok(XdriveConfig {
        remote_folder,
        service,
        secrets,
        params: XdriveParams {
            segment_bytes,
            flush_interval,
            min_poll_interval,
            max_poll_interval,
            eager_window,
            hole_timeout,
            session_ttl,
            concurrency,
        },
        transport,
    })
}

fn build_http_xdrive_transport(settings: &Value) -> Result<XdriveTransport, String> {
    let synth = serde_json::json!({
        "outbounds": [{
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "127.0.0.1",
                    "port": 443,
                    "users": [{
                        "id": "00000000-0000-0000-0000-000000000000",
                        "encryption": "mlkem768x25519plus.native.0rtt.XKbaq1BuzJKKKPxZbwgRpn-gYQbnhrYketgezASCL1I"
                    }]
                }]
            },
            "mux": {"enabled": true, "concurrency": 8, "xudpConcurrency": 8},
            "streamSettings": {
                "network": "xdrive",
                "xdriveSettings": settings
            }
        }]
    });
    let parsed = xray_config::parse_xray_json(&synth.to_string()).map_err(|e| {
        let msgs: Vec<String> = e.diagnostics.iter().map(|d| d.message.clone()).collect();
        if msgs.is_empty() {
            "invalid xdriveSettings".to_owned()
        } else {
            msgs.join("; ")
        }
    })?;
    let stream = &parsed.config.outbounds[0].stream;
    let xray_config::StreamTransport::Xdrive(xs) = &stream.transport else {
        return Err("expected xdrive transport".to_owned());
    };
    let xmux = &xs.xmux;
    let to_range = |r: xray_config::XhttpRange| xray_transport::stream::XhttpRange {
        from: r.from,
        to: r.to,
    };
    let http = XdriveHttpConfig {
        tls: TlsClientConfig {
            server_name: String::new(),
            allow_insecure: false,
            pinned_peer_cert_sha256: Vec::new(),
            verify_peer_cert_by_name: Vec::new(),
            custom_roots: Vec::new(),
            alpn: Vec::new(),
            fingerprint: Some("chrome".to_owned()),
        },
        fronting: xs.fronting.as_ref().map(|(address, port)| {
            let addr = match address {
                xray_config::TargetAddr::Ip(ip) => xray_routing::TargetAddr::Ip(*ip),
                xray_config::TargetAddr::Domain(d) => xray_routing::TargetAddr::Domain(d.clone()),
            };
            (addr, *port)
        }),
        xmux: xray_transport::stream::XhttpXmuxPolicy {
            max_concurrency: to_range(xmux.max_concurrency),
            max_connections: to_range(xmux.max_connections),
            c_max_reuse_times: to_range(xmux.c_max_reuse_times),
            h_max_request_times: to_range(xmux.h_max_request_times),
            h_max_reusable_secs: to_range(xmux.h_max_reusable_secs),
            h_keep_alive_period_secs: xmux.h_keep_alive_period_secs,
        },
        keep_alive: keep_alive_for(xmux.h_keep_alive_period_secs),
        h3: None,
    };
    let storage = match xs.service {
        xray_config::XdriveService::GoogleDrive => XdriveStorageConfig::GoogleDrive {
            folder: xs.remote_folder.clone(),
            secrets: xs.secrets.clone(),
            http,
        },
        xray_config::XdriveService::S3 => {
            let s3 = xs
                .s3
                .as_ref()
                .ok_or_else(|| r#"service "s3" needs an "s3" object"#.to_owned())?;
            let secret = |idx: usize| xs.secrets.get(idx).cloned().unwrap_or_default();
            XdriveStorageConfig::S3 {
                s3: XdriveS3 {
                    endpoint: s3.endpoint.clone(),
                    region: s3.region.clone(),
                    bucket: s3.bucket.clone(),
                    path_style: s3.path_style,
                    remote_folder: xs.remote_folder.clone(),
                    access_key: secret(0),
                    secret_key: secret(1),
                    session_token: xs.secrets.get(2).cloned(),
                },
                http,
            }
        }
        xray_config::XdriveService::Template => {
            let template = xs
                .template
                .as_ref()
                .ok_or_else(|| r#"service "template" needs a "template" object"#.to_owned())?;
            XdriveStorageConfig::Template {
                template: XdriveTemplate {
                    template: template.clone(),
                    folder: xs.remote_folder.clone(),
                    secrets: xs.secrets.clone(),
                },
                http,
            }
        }
        xray_config::XdriveService::Local | xray_config::XdriveService::Unset => {
            return Err("unexpected local/unset service".to_owned())
        }
    };
    Ok(XdriveTransport::new(TransportXdriveConfig {
        storage,
        tuning: XdriveTuning {
            segment_bytes: xs.segment_bytes,
            flush_interval_ms: xs.flush_interval_ms,
            poll_interval_ms: xs.poll_interval_ms,
            max_poll_interval_ms: xs.max_poll_interval_ms,
            session_ttl_seconds: xs.session_ttl_seconds,
            concurrency: xs.concurrency,
            eager_window_ms: xs.eager_window_ms,
            hole_timeout_ms: xs.hole_timeout_ms,
        },
    }))
}

// ---------------------------------------------------------------------------
// LocalStorage: POSIX filesystem operations with atomic temp-rename
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct LocalStorage {
    root: PathBuf,
}

impl LocalStorage {
    pub fn new(root: impl AsRef<Path>) -> io::Result<Self> {
        let root = root.as_ref().to_path_buf();
        std::fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    fn resolve(&self, name: &str) -> io::Result<PathBuf> {
        let clean = name.trim_matches('/');
        if clean.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid object name: {name}"),
            ));
        }
        for part in clean.split('/') {
            if part == ".." || part == "." || part.starts_with(TEMP_PREFIX) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("reserved or invalid object name: {name}"),
                ));
            }
        }
        // The folder is shared with the peer: a directory swapped for a link
        // would send reads, writes and deletes outside the root.
        let mut path = self.root.clone();
        for part in clean.split('/') {
            path.push(part);
            match std::fs::symlink_metadata(&path) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("xdrive path contains a link: {name}"),
                    ));
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                Err(e) => return Err(e),
            }
        }
        Ok(self.root.join(clean))
    }

    pub async fn put(&self, name: &str, data: &[u8]) -> io::Result<()> {
        use tokio::io::AsyncWriteExt;

        let full = self.resolve(name)?;
        let dir = full.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "missing parent directory")
        })?;
        tokio::fs::create_dir_all(dir).await?;

        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let tmp_name = format!("{TEMP_PREFIX}{}-{id}-{nanos:x}", std::process::id());
        let tmp_path = dir.join(tmp_name);

        let res = async {
            // create_new (O_EXCL) never follows a symlink planted at the temp name.
            let mut file = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .await?;
            file.write_all(data).await?;
            file.flush().await?;
            file.sync_all().await?;
            Ok::<(), io::Error>(())
        }
        .await;

        if let Err(e) = res {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(e);
        }

        if let Err(e) = tokio::fs::rename(&tmp_path, &full).await {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(e);
        }
        Ok(())
    }

    pub async fn get(&self, name: &str) -> io::Result<Option<Vec<u8>>> {
        let full = self.resolve(name)?;
        use tokio::io::AsyncReadExt;
        // The folder is shared with the peer: O_NOFOLLOW keeps a planted link
        // from opening a device, O_NONBLOCK keeps a FIFO from blocking the
        // open, and the type is checked on the opened file itself.
        let mut options = tokio::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
        // FILE_FLAG_OPEN_REPARSE_POINT: a link is opened itself, not followed, and
        // then fails the is_file check below, as O_NOFOLLOW makes it fail on Unix.
        #[cfg(windows)]
        options.custom_flags(0x0020_0000);
        let file = match options.open(&full).await {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if !file.metadata().await?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "xdrive entry is not a regular file",
            ));
        }
        // The folder is shared with the peer, so the file size is untrusted.
        let mut data = Vec::new();
        file.take(MAX_SEGMENT_BYTES as u64 + 1)
            .read_to_end(&mut data)
            .await?;
        if data.len() > MAX_SEGMENT_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "xdrive segment is too large",
            ));
        }
        Ok(Some(data))
    }

    pub async fn delete(&self, name: &str) -> io::Result<()> {
        let full = self.resolve(name)?;
        match tokio::fs::metadata(&full).await {
            Ok(meta) => {
                if meta.is_dir() {
                    let _ = tokio::fs::remove_dir_all(&full).await;
                } else {
                    let _ = tokio::fs::remove_file(&full).await;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Ok(())
    }

    pub async fn list(&self, prefix: &str) -> io::Result<Vec<String>> {
        let full = self.resolve(prefix)?;
        let mut read_dir = match tokio::fs::read_dir(&full).await {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut entries = Vec::new();
        while let Some(entry) = read_dir.next_entry().await? {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with(TEMP_PREFIX) {
                continue;
            }
            entries.push(name);
        }
        Ok(entries)
    }
}

// ---------------------------------------------------------------------------
// Helpers: object naming, parsing
// ---------------------------------------------------------------------------

pub fn object_name(prefix: &str, seq: i64, suffix: &str) -> String {
    format!("{prefix}/{seq:09}{suffix}")
}

pub fn parse_entry(name: &str) -> Option<(i64, &'static str)> {
    let dot = name.rfind('.')?;
    let suffix = match &name[dot..] {
        SEG_SUFFIX => SEG_SUFFIX,
        END_SUFFIX => END_SUFFIX,
        ERR_SUFFIX => ERR_SUFFIX,
        _ => return None,
    };
    let seq = name[..dot].parse::<i64>().ok()?;
    if seq < 0 {
        return None;
    }
    Some((seq, suffix))
}

pub fn announce_name(session: &str, at: SystemTime) -> String {
    let nanos = at.duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    format!("{SESSIONS_DIR}/{nanos}-{session}")
}

pub fn parse_announce(entry: &str) -> Option<(String, u64)> {
    let (nanos_str, session) = entry.split_once('-')?;
    if nanos_str.is_empty() || session.is_empty() {
        return None;
    }
    let nanos = nanos_str.parse::<u64>().ok()?;
    Some((session.to_string(), nanos))
}

// ---------------------------------------------------------------------------
// WalWriter
// ---------------------------------------------------------------------------

struct WalWriterState {
    buf: Vec<u8>,
    seq: i64,
    last_size: usize,
    held: usize,
    closed: bool,
    err: Option<io::Error>,
}

pub struct WalWriter {
    storage: Arc<LocalStorage>,
    prefix: String,
    params: XdriveParams,
    state: Arc<Mutex<WalWriterState>>,
    sem: Arc<Semaphore>,
    active_uploads: Arc<AtomicUsize>,
    upload_done: Arc<Notify>,
    cancel_token: CancellationToken,
    last_observed_cleared: Arc<AtomicU64>,
    stream_start: Instant,
    last_peer_activity_ms: Arc<AtomicU64>,
    peer_stalled: Arc<AtomicBool>,
}

fn max_in_flight_segments(params: &XdriveParams) -> usize {
    params.concurrency.saturating_mul(2).max(16)
}

impl WalWriter {
    #[allow(dead_code)]
    pub fn new(
        storage: Arc<LocalStorage>,
        prefix: String,
        params: XdriveParams,
        cancel_token: CancellationToken,
    ) -> Self {
        let stream_start = Instant::now();
        let last_peer_activity_ms = Arc::new(AtomicU64::new(0));
        let peer_stalled = Arc::new(AtomicBool::new(false));
        Self::new_with_liveness(
            storage,
            prefix,
            params,
            cancel_token,
            stream_start,
            last_peer_activity_ms,
            peer_stalled,
        )
    }

    pub fn new_with_liveness(
        storage: Arc<LocalStorage>,
        prefix: String,
        params: XdriveParams,
        cancel_token: CancellationToken,
        stream_start: Instant,
        last_peer_activity_ms: Arc<AtomicU64>,
        peer_stalled: Arc<AtomicBool>,
    ) -> Self {
        let state = Arc::new(Mutex::new(WalWriterState {
            buf: Vec::new(),
            seq: 0,
            last_size: 0,
            held: 0,
            closed: false,
            err: None,
        }));
        let sem = Arc::new(Semaphore::new(params.concurrency));
        let active_uploads = Arc::new(AtomicUsize::new(0));
        let upload_done = Arc::new(Notify::new());

        let writer = Self {
            storage,
            prefix,
            params,
            state,
            sem,
            active_uploads,
            upload_done,
            cancel_token,
            last_observed_cleared: Arc::new(AtomicU64::new(0)),
            stream_start,
            last_peer_activity_ms,
            peer_stalled,
        };

        writer.start_flush_loop();
        writer
    }

    async fn wait_for_window(&self) -> io::Result<()> {
        let limit = max_in_flight_segments(&self.params) as u64;
        let stall_timeout = self
            .params
            .hole_timeout
            .min(self.params.session_ttl)
            .max(Duration::from_millis(50));
        let mut delay = self.params.min_poll_interval.max(Duration::from_millis(5));
        let mut prev_min_seq: Option<i64> = None;
        let mut prev_count: Option<usize> = None;
        loop {
            if self.cancel_token.is_cancelled() {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "xdrive session cancelled",
                ));
            }
            let seq = {
                let st = self.state.lock().await;
                if let Some(ref e) = st.err {
                    return Err(io::Error::new(e.kind(), e.to_string()));
                }
                if st.closed {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed writer"));
                }
                st.seq.max(0) as u64
            };
            let cleared = self.last_observed_cleared.load(Ordering::Relaxed);
            if seq.saturating_sub(cleared) < limit {
                return Ok(());
            }

            let listed = self.storage.list(&self.prefix).await.unwrap_or_default();
            let mut count = 0usize;
            let mut min_seq: Option<i64> = None;
            for entry in &listed {
                if let Some((s, suffix)) = parse_entry(entry) {
                    if suffix == SEG_SUFFIX {
                        count += 1;
                        min_seq = Some(min_seq.map_or(s, |cur| cur.min(s)));
                    }
                }
            }
            let progressed = match (prev_min_seq, min_seq, prev_count) {
                (Some(pm), Some(m), _) if m > pm => true,
                (_, _, Some(pc)) if count < pc => true,
                _ => false,
            };
            if progressed {
                let now_ms = self.stream_start.elapsed().as_millis() as u64;
                self.last_peer_activity_ms.store(now_ms, Ordering::Relaxed);
            }
            prev_min_seq = min_seq;
            prev_count = Some(count);

            let effective_in_flight =
                count.saturating_add(self.active_uploads.load(Ordering::SeqCst));
            if (effective_in_flight as u64) < limit {
                let new_cleared = seq.saturating_sub(effective_in_flight as u64);
                self.last_observed_cleared
                    .fetch_max(new_cleared, Ordering::Relaxed);
                return Ok(());
            }

            let now_ms = self.stream_start.elapsed().as_millis() as u64;
            let last_ms = self.last_peer_activity_ms.load(Ordering::Relaxed);
            let idle = Duration::from_millis(now_ms.saturating_sub(last_ms));
            if idle >= stall_timeout {
                let err = io::Error::new(
                    io::ErrorKind::TimedOut,
                    "xdrive peer stopped consuming downlink segments",
                );
                {
                    let mut st = self.state.lock().await;
                    if st.err.is_none() {
                        st.err = Some(io::Error::new(err.kind(), err.to_string()));
                    }
                }
                self.peer_stalled.store(true, Ordering::Relaxed);
                self.cancel_token.cancel();
                return Err(err);
            }

            tokio::select! {
                _ = self.cancel_token.cancelled() => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "xdrive peer stopped consuming downlink segments",
                    ));
                }
                _ = tokio::time::sleep(delay) => {}
            }
            delay = (delay * 2).min(self.params.max_poll_interval.max(Duration::from_millis(10)));
        }
    }

    fn start_flush_loop(&self) {
        let state = Arc::clone(&self.state);
        let storage = Arc::clone(&self.storage);
        let prefix = self.prefix.clone();
        let sem = Arc::clone(&self.sem);
        let active_uploads = Arc::clone(&self.active_uploads);
        let upload_done = Arc::clone(&self.upload_done);
        let params = self.params.clone();
        let cancel_token = self.cancel_token.clone();

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(params.flush_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    _ = cancel_token.cancelled() => return,
                    _ = interval.tick() => {
                        let to_upload = {
                            let mut st = state.lock().await;
                            if st.closed || st.err.is_some() || st.buf.is_empty() {
                                if st.closed || st.err.is_some() {
                                    return;
                                }
                                None
                            } else {
                                let grew = st.buf.len() > st.last_size;
                                st.last_size = st.buf.len();
                                if grew && st.held < MAX_COALESCED_TICKS {
                                    st.held += 1;
                                    None
                                } else {
                                    st.held = 0;
                                    Self::take_segment_locked(&mut st, params.segment_bytes)
                                }
                            }
                        };

                        if let Some((seq, chunk)) = to_upload {
                            Self::spawn_upload(
                                storage.clone(),
                                prefix.clone(),
                                seq,
                                chunk,
                                sem.clone(),
                                active_uploads.clone(),
                                upload_done.clone(),
                                state.clone(),
                                cancel_token.clone(),
                            );
                        }
                    }
                }
            }
        });
    }

    fn take_segment_locked(
        st: &mut WalWriterState,
        segment_bytes: usize,
    ) -> Option<(i64, Vec<u8>)> {
        if st.buf.is_empty() || st.err.is_some() {
            return None;
        }
        let n = st.buf.len().min(segment_bytes);
        let chunk = st.buf.drain(..n).collect();
        let seq = st.seq;
        st.seq += 1;
        st.last_size = st.buf.len();
        st.held = 0;
        Some((seq, chunk))
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_upload(
        storage: Arc<LocalStorage>,
        prefix: String,
        seq: i64,
        chunk: Vec<u8>,
        sem: Arc<Semaphore>,
        active_uploads: Arc<AtomicUsize>,
        upload_done: Arc<Notify>,
        state: Arc<Mutex<WalWriterState>>,
        cancel_token: CancellationToken,
    ) {
        active_uploads.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            let _permit = tokio::select! {
                p = sem.acquire() => match p {
                    Ok(permit) => permit,
                    Err(_) => {
                        active_uploads.fetch_sub(1, Ordering::SeqCst);
                        upload_done.notify_waiters();
                        return;
                    }
                },
                _ = cancel_token.cancelled() => {
                    active_uploads.fetch_sub(1, Ordering::SeqCst);
                    upload_done.notify_waiters();
                    return;
                }
            };

            let obj = object_name(&prefix, seq, SEG_SUFFIX);
            if let Err(e) = storage.put(&obj, &chunk).await {
                {
                    let mut st = state.lock().await;
                    if st.err.is_none() {
                        st.err = Some(io::Error::other(format!("failed to store segment: {e}")));
                    }
                }
                let err_obj = object_name(&prefix, seq, ERR_SUFFIX);
                let _ = storage.put(&err_obj, &[]).await;
            }

            active_uploads.fetch_sub(1, Ordering::SeqCst);
            upload_done.notify_waiters();
        });
    }

    pub async fn write(&self, data: &[u8]) -> io::Result<usize> {
        self.wait_for_window().await?;
        let mut segments = Vec::new();
        {
            let mut st = self.state.lock().await;
            if let Some(ref e) = st.err {
                return Err(io::Error::new(e.kind(), e.to_string()));
            }
            if st.closed {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed writer"));
            }
            st.buf.extend_from_slice(data);
            while st.buf.len() >= self.params.segment_bytes {
                if let Some(item) = Self::take_segment_locked(&mut st, self.params.segment_bytes) {
                    segments.push(item);
                }
            }
        }

        for (seq, chunk) in segments {
            Self::spawn_upload(
                self.storage.clone(),
                self.prefix.clone(),
                seq,
                chunk,
                self.sem.clone(),
                self.active_uploads.clone(),
                self.upload_done.clone(),
                self.state.clone(),
                self.cancel_token.clone(),
            );
        }

        Ok(data.len())
    }

    pub async fn shutdown(&self) -> io::Result<()> {
        let mut segments = Vec::new();
        let final_seq = {
            let mut st = self.state.lock().await;
            if st.closed {
                return Ok(());
            }
            st.closed = true;
            while !st.buf.is_empty() && st.err.is_none() {
                if let Some(item) = Self::take_segment_locked(&mut st, self.params.segment_bytes) {
                    segments.push(item);
                }
            }
            st.seq
        };

        for (seq, chunk) in segments {
            Self::spawn_upload(
                self.storage.clone(),
                self.prefix.clone(),
                seq,
                chunk,
                self.sem.clone(),
                self.active_uploads.clone(),
                self.upload_done.clone(),
                self.state.clone(),
                self.cancel_token.clone(),
            );
        }

        // Wait for all in-flight uploads to complete
        loop {
            let notified = self.upload_done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.active_uploads.load(Ordering::SeqCst) == 0 {
                break;
            }
            notified.await;
        }

        {
            let st = self.state.lock().await;
            if let Some(ref e) = st.err {
                return Err(io::Error::new(e.kind(), e.to_string()));
            }
        }

        // Write end marker
        let end_obj = object_name(&self.prefix, final_seq, END_SUFFIX);
        self.storage.put(&end_obj, &[]).await?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// WalReader
// ---------------------------------------------------------------------------

pub struct WalReader {
    chunk_rx: mpsc::Receiver<io::Result<Bytes>>,
    wake_tx: Arc<Notify>,
}

impl WalReader {
    #[allow(dead_code)]
    pub fn new(
        storage: Arc<LocalStorage>,
        prefix: String,
        params: XdriveParams,
        cancel_token: CancellationToken,
    ) -> Self {
        Self::new_with_liveness(
            storage,
            prefix,
            params,
            cancel_token,
            Instant::now(),
            Arc::new(AtomicU64::new(0)),
        )
    }

    pub fn new_with_liveness(
        storage: Arc<LocalStorage>,
        prefix: String,
        params: XdriveParams,
        cancel_token: CancellationToken,
        stream_start: Instant,
        last_peer_activity_ms: Arc<AtomicU64>,
    ) -> Self {
        let (chunk_tx, chunk_rx) = mpsc::channel(params.concurrency.max(1));
        let wake_tx = Arc::new(Notify::new());

        let wake_rx = Arc::clone(&wake_tx);
        tokio::spawn(async move {
            Self::run_poll_loop(
                storage,
                prefix,
                params,
                chunk_tx,
                wake_rx,
                cancel_token,
                stream_start,
                last_peer_activity_ms,
            )
            .await;
        });

        Self { chunk_rx, wake_tx }
    }

    pub fn wake(&self) {
        self.wake_tx.notify_one();
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_poll_loop(
        storage: Arc<LocalStorage>,
        prefix: String,
        params: XdriveParams,
        chunk_tx: mpsc::Sender<io::Result<Bytes>>,
        wake_rx: Arc<Notify>,
        cancel_token: CancellationToken,
        stream_start: Instant,
        last_peer_activity_ms: Arc<AtomicU64>,
    ) {
        let mut seq: i64 = 0;
        let mut delay = params.min_poll_interval;
        let mut active = Instant::now();
        let mut hole_since: Option<Instant> = None;

        loop {
            let polled = Instant::now();
            let poll_res = Self::poll_once(
                &storage,
                &prefix,
                &params,
                &mut seq,
                &mut hole_since,
                &chunk_tx,
                &cancel_token,
            )
            .await;

            match poll_res {
                Err(e) => {
                    let _ = chunk_tx.send(Err(e)).await;
                    return;
                }
                Ok((_advanced, true)) => {
                    // Clean EOF
                    return;
                }
                Ok((advanced, false)) => {
                    if advanced {
                        active = Instant::now();
                        delay = params.min_poll_interval;
                        last_peer_activity_ms
                            .store(stream_start.elapsed().as_millis() as u64, Ordering::Relaxed);
                    } else if active.elapsed() < params.eager_window {
                        delay = params.min_poll_interval;
                    } else {
                        delay = (delay * 2).min(params.max_poll_interval);
                    }
                }
            }

            tokio::select! {
                _ = cancel_token.cancelled() => return,
                _ = tokio::time::sleep(delay) => {},
                _ = wake_rx.notified() => {
                    active = Instant::now();
                    delay = params.min_poll_interval;
                    let elapsed = polled.elapsed();
                    if elapsed < params.min_poll_interval {
                        let rest = params.min_poll_interval - elapsed;
                        tokio::select! {
                            _ = cancel_token.cancelled() => return,
                            _ = tokio::time::sleep(rest) => {}
                        }
                    }
                }
            }
        }
    }

    async fn poll_once(
        storage: &Arc<LocalStorage>,
        prefix: &str,
        params: &XdriveParams,
        seq: &mut i64,
        hole_since: &mut Option<Instant>,
        chunk_tx: &mpsc::Sender<io::Result<Bytes>>,
        cancel_token: &CancellationToken,
    ) -> io::Result<(bool, bool)> {
        let listed = storage.list(prefix).await?;
        if listed.is_empty() {
            return Ok((false, false));
        }

        let mut pending = HashMap::with_capacity(listed.len());
        let mut ahead = false;
        for entry in &listed {
            if let Some((s, suffix)) = parse_entry(entry) {
                pending.insert(s, (entry.clone(), suffix));
                if s > *seq {
                    ahead = true;
                }
            }
        }

        if !pending.contains_key(seq) && ahead {
            match *hole_since {
                None => *hole_since = Some(Instant::now()),
                Some(since) if since.elapsed() >= params.hole_timeout => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        format!(
                            "segment {seq} never arrived while later ones did, the peer lost it"
                        ),
                    ));
                }
                _ => {}
            }
        } else {
            *hole_since = None;
        }

        let mut advanced = false;
        loop {
            if let Some((name, suffix)) = pending.get(seq) {
                if *suffix == ERR_SUFFIX {
                    let _ = storage.delete(&format!("{prefix}/{name}")).await;
                    return Err(io::Error::other(format!(
                        "the peer could not store segment {seq}"
                    )));
                }
            }

            // Find batch of contiguous segments starting from *seq
            let mut batch = Vec::new();
            let mut done = false;
            for i in 0..params.concurrency {
                let target_seq = *seq + i as i64;
                match pending.get(&target_seq) {
                    Some((name, suffix)) if *suffix == SEG_SUFFIX => {
                        batch.push((target_seq, name.clone()));
                    }
                    Some((name, suffix)) if *suffix == END_SUFFIX && i == 0 => {
                        let _ = storage.delete(&format!("{prefix}/{name}")).await;
                        done = true;
                        break;
                    }
                    _ => break,
                }
            }

            if done {
                return Ok((advanced, true));
            }
            if batch.is_empty() {
                return Ok((advanced, false));
            }

            // Fetch segments
            for (curr_seq, name) in batch {
                let full_name = format!("{prefix}/{name}");
                match storage.get(&full_name).await? {
                    Some(data) => {
                        tokio::select! {
                            _ = cancel_token.cancelled() => return Ok((advanced, true)),
                            res = chunk_tx.send(Ok(Bytes::from(data))) => {
                                if res.is_err() {
                                    return Ok((advanced, true));
                                }
                            }
                        }
                        *seq = curr_seq + 1;
                        advanced = true;
                        let st = storage.clone();
                        tokio::spawn(async move {
                            let _ = st.delete(&full_name).await;
                        });
                    }
                    None => {
                        // File not found (e.g. peer deleted or in-flight), retry next tick
                        return Ok((advanced, false));
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// XdriveStream: AsyncRead + AsyncWrite + VisionStreamIo
// ---------------------------------------------------------------------------

pub struct XdriveStream {
    writer: Arc<WalWriter>,
    reader: WalReader,
    current_chunk: Option<Bytes>,
    chunk_offset: usize,
    cancel_token: CancellationToken,
    write_fut: Option<Pin<Box<dyn Future<Output = io::Result<usize>> + Send>>>,
    shutdown_fut: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send>>>,
}

impl XdriveStream {
    #[allow(dead_code)]
    pub fn new(
        storage: Arc<LocalStorage>,
        write_prefix: String,
        read_prefix: String,
        params: XdriveParams,
    ) -> Self {
        Self::new_with_stall_flag(
            storage,
            write_prefix,
            read_prefix,
            params,
            Arc::new(AtomicBool::new(false)),
        )
    }

    pub fn new_with_stall_flag(
        storage: Arc<LocalStorage>,
        write_prefix: String,
        read_prefix: String,
        params: XdriveParams,
        peer_stalled: Arc<AtomicBool>,
    ) -> Self {
        let cancel_token = CancellationToken::new();
        let stream_start = Instant::now();
        let last_peer_activity_ms = Arc::new(AtomicU64::new(0));
        let writer = Arc::new(WalWriter::new_with_liveness(
            storage.clone(),
            write_prefix,
            params.clone(),
            cancel_token.clone(),
            stream_start,
            Arc::clone(&last_peer_activity_ms),
            peer_stalled,
        ));
        let reader = WalReader::new_with_liveness(
            storage,
            read_prefix,
            params,
            cancel_token.clone(),
            stream_start,
            last_peer_activity_ms,
        );

        Self {
            writer,
            reader,
            current_chunk: None,
            chunk_offset: 0,
            cancel_token,
            write_fut: None,
            shutdown_fut: None,
        }
    }
}

impl Drop for XdriveStream {
    fn drop(&mut self) {
        self.cancel_token.cancel();
    }
}

impl AsyncRead for XdriveStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if let Some(ref chunk) = self.current_chunk {
                let chunk_len = chunk.len();
                let avail = chunk_len - self.chunk_offset;
                let to_copy = avail.min(buf.remaining());
                buf.put_slice(&chunk[self.chunk_offset..self.chunk_offset + to_copy]);
                self.chunk_offset += to_copy;
                if self.chunk_offset >= chunk_len {
                    self.current_chunk = None;
                    self.chunk_offset = 0;
                }
                return Poll::Ready(Ok(()));
            }

            match Pin::new(&mut self.reader.chunk_rx).poll_recv(cx) {
                Poll::Ready(Some(Ok(bytes))) => {
                    self.current_chunk = Some(bytes);
                    self.chunk_offset = 0;
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(e)),
                Poll::Ready(None) => return Poll::Ready(Ok(())), // EOF
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for XdriveStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let writer = &this.writer;
        let fut = this.write_fut.get_or_insert_with(|| {
            let writer = Arc::clone(writer);
            let bytes = data.to_vec();
            Box::pin(async move { writer.write(&bytes).await })
        });
        match fut.as_mut().poll(cx) {
            Poll::Ready(res) => {
                this.write_fut = None;
                if res.is_ok() {
                    this.reader.wake();
                }
                Poll::Ready(res)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let writer = &this.writer;
        let fut = this.shutdown_fut.get_or_insert_with(|| {
            let writer = Arc::clone(writer);
            Box::pin(async move { writer.shutdown().await })
        });
        match fut.as_mut().poll(cx) {
            Poll::Ready(res) => {
                this.shutdown_fut = None;
                Poll::Ready(res)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl VisionStreamIo for XdriveStream {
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

// ---------------------------------------------------------------------------
// Dialer (Client Outbound side)
// ---------------------------------------------------------------------------

pub async fn dial(config: &XdriveConfig) -> io::Result<BoxedTransportStream> {
    if let Some(ref transport) = config.transport {
        let dialer = TransportDialer::system().map_err(|e| io::Error::other(e.to_string()))?;
        return transport
            .open_stream(&dialer)
            .await
            .map_err(|e| io::Error::other(e.to_string()));
    }
    let storage = Arc::new(LocalStorage::new(&config.remote_folder)?);
    let session_id = hex_encode(&rand::random::<[u8; 16]>());
    let announce = announce_name(&session_id, SystemTime::now());

    storage.put(&announce, &[]).await?;

    let write_prefix = format!("{STREAMS_DIR}/{session_id}/{UPLINK_DIR}");
    let read_prefix = format!("{STREAMS_DIR}/{session_id}/{DOWNLINK_DIR}");

    Ok(Box::new(crate::outbound_transport::TransportStreamWrapper(
        XdriveStream::new(storage, write_prefix, read_prefix, config.params.clone()),
    )))
}

// ---------------------------------------------------------------------------
// Listener (Server Inbound side)
// ---------------------------------------------------------------------------

pub struct XdriveListener {
    storage: Arc<LocalStorage>,
    params: XdriveParams,
    active: Arc<Mutex<HashSet<String>>>,
    handled: Arc<Mutex<HashMap<String, Instant>>>,
    idle_since: Arc<Mutex<HashMap<String, Instant>>>,
    cancel_token: CancellationToken,
}

impl XdriveListener {
    pub fn new(
        storage: Arc<LocalStorage>,
        params: XdriveParams,
        cancel_token: CancellationToken,
    ) -> Self {
        Self {
            storage,
            params,
            active: Arc::new(Mutex::new(HashSet::new())),
            handled: Arc::new(Mutex::new(HashMap::new())),
            idle_since: Arc::new(Mutex::new(HashMap::new())),
            cancel_token,
        }
    }

    pub fn start_cleanup_loop(&self) {
        let storage = Arc::clone(&self.storage);
        let active = Arc::clone(&self.active);
        let handled = Arc::clone(&self.handled);
        let idle_since = Arc::clone(&self.idle_since);
        let session_ttl = self.params.session_ttl;
        let cancel_token = self.cancel_token.clone();

        tokio::spawn(async move {
            let interval = (session_ttl / 2).max(Duration::from_millis(500));
            let mut timer = tokio::time::interval(interval);
            timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    _ = cancel_token.cancelled() => return,
                    _ = timer.tick() => {
                        let sessions = match storage.list(STREAMS_DIR).await {
                            Ok(s) => s,
                            Err(_) => continue,
                        };

                        let now = Instant::now();
                        let mut expired = Vec::new();
                        {
                            let act = active.lock().await;
                            let mut idle = idle_since.lock().await;
                            let mut hand = handled.lock().await;

                            let present: HashSet<String> = sessions.into_iter().collect();
                            const MAX_XDRIVE_TRACKED: usize = 16_384;
                            for session in &present {
                                if act.contains(session) {
                                    idle.remove(session);
                                    continue;
                                }
                                match idle.get(session) {
                                    None if idle.len() < MAX_XDRIVE_TRACKED => {
                                        idle.insert(session.clone(), now);
                                    }
                                    Some(&since) if now.duration_since(since) >= session_ttl => {
                                        expired.push(session.clone());
                                        idle.remove(session);
                                    }
                                    _ => {}
                                }
                            }
                            idle.retain(|k, _| present.contains(k));
                            hand.retain(|k, &mut at| act.contains(k) || now.duration_since(at) < session_ttl);
                            if hand.len() > MAX_XDRIVE_TRACKED {
                                hand.retain(|k, _| act.contains(k));
                            }
                        }

                        for session in expired {
                            let _ = storage.delete(&format!("{STREAMS_DIR}/{session}")).await;
                        }
                    }
                }
            }
        });
    }

    pub async fn accept_pending(&self) -> io::Result<(bool, Vec<String>)> {
        let sessions = self.storage.list(SESSIONS_DIR).await?;
        let mut accepted = Vec::new();

        for entry in sessions {
            let full = format!("{SESSIONS_DIR}/{entry}");
            let (session, nanos) = match parse_announce(&entry) {
                Some(res) => res,
                None => {
                    let st = self.storage.clone();
                    tokio::spawn(async move {
                        let _ = st.delete(&full).await;
                    });
                    continue;
                }
            };

            let now_nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64;

            if now_nanos > nanos
                && (now_nanos - nanos) / 1_000_000_000 > self.params.session_ttl.as_secs()
            {
                let st = self.storage.clone();
                let sess = session.clone();
                tokio::spawn(async move {
                    let _ = st.delete(&full).await;
                    let _ = st.delete(&format!("{STREAMS_DIR}/{sess}")).await;
                });
                continue;
            }

            let claimed = {
                let mut act = self.active.lock().await;
                let mut hand = self.handled.lock().await;
                if act.contains(&session) || hand.contains_key(&session) {
                    false
                } else {
                    act.insert(session.clone());
                    hand.insert(session.clone(), Instant::now());
                    true
                }
            };

            if claimed {
                let st = self.storage.clone();
                tokio::spawn(async move {
                    let _ = st.delete(&full).await;
                });
                accepted.push(session);
            }
        }

        let is_any = !accepted.is_empty();
        Ok((is_any, accepted))
    }
}

pub async fn start_inbound(
    _inbound: &crate::config::Inbound,
    ctx: Arc<crate::vless::Context>,
    settings: Arc<XdriveConfig>,
) -> Result<tokio::task::AbortHandle, String> {
    if let Some(ref transport) = settings.transport {
        return start_http_inbound(transport.clone(), ctx, settings).await;
    }
    let storage = Arc::new(LocalStorage::new(&settings.remote_folder).map_err(|e| e.to_string())?);
    let cancel_token = CancellationToken::new();
    let listener = XdriveListener::new(
        storage.clone(),
        settings.params.clone(),
        cancel_token.clone(),
    );
    listener.start_cleanup_loop();

    let task = tokio::spawn(async move {
        // Aborting the task (RemoveInbound) must also stop the cleanup loop.
        let _stop_cleanup = CancelOnDrop(cancel_token.clone());
        let mut delay = settings.params.min_poll_interval;
        let mut active = Instant::now();

        loop {
            let (accepted, sessions) = match listener.accept_pending().await {
                Ok(res) => res,
                Err(e) => {
                    crate::log::warn!("xdrive listener: failed to list sessions: {e}");
                    (false, Vec::new())
                }
            };

            for session_id in sessions {
                let vless_ctx = Arc::clone(&ctx);
                let storage = Arc::clone(&storage);
                let params = settings.params.clone();
                let active_set = Arc::clone(&listener.active);
                let sess = session_id.clone();

                tokio::spawn(async move {
                    let write_prefix = format!("{STREAMS_DIR}/{sess}/{DOWNLINK_DIR}");
                    let read_prefix = format!("{STREAMS_DIR}/{sess}/{UPLINK_DIR}");
                    let peer_stalled = Arc::new(AtomicBool::new(false));
                    let stream = XdriveStream::new_with_stall_flag(
                        storage.clone(),
                        write_prefix,
                        read_prefix,
                        params,
                        Arc::clone(&peer_stalled),
                    );
                    let peer = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
                    let tls = crate::fallback::TlsInfo::default();

                    let res = crate::vless::serve_stream(stream, &vless_ctx, peer, &tls).await;
                    if let Err(e) = res {
                        crate::log::debug!("xdrive session {sess} closed: {e}");
                    }
                    if peer_stalled.load(Ordering::Relaxed) {
                        let _ = storage.delete(&format!("{STREAMS_DIR}/{sess}")).await;
                    }
                    active_set.lock().await.remove(&sess);
                });
            }

            if accepted {
                active = Instant::now();
                delay = settings.params.min_poll_interval;
            } else if active.elapsed() < settings.params.eager_window {
                delay = settings.params.min_poll_interval;
            } else {
                delay = (delay * 2).min(settings.params.max_poll_interval);
            }

            tokio::select! {
                _ = cancel_token.cancelled() => return,
                _ = tokio::time::sleep(delay) => {}
            }
        }
    });

    Ok(task.abort_handle())
}

async fn start_http_inbound(
    transport: Arc<XdriveTransport>,
    ctx: Arc<crate::vless::Context>,
    settings: Arc<XdriveConfig>,
) -> Result<tokio::task::AbortHandle, String> {
    let dialer =
        TransportDialer::system().map_err(|e| format!("xdrive inbound open failed: {e}"))?;
    let storage: XdriveServerStorage = transport
        .open_server_storage(&dialer)
        .await
        .map_err(|e| format!("xdrive inbound open failed: {e}"))?;
    let cancel_token = CancellationToken::new();
    let active: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
    let handled: Arc<Mutex<HashMap<String, Instant>>> = Arc::new(Mutex::new(HashMap::new()));
    let idle_since: Arc<Mutex<HashMap<String, Instant>>> = Arc::new(Mutex::new(HashMap::new()));

    // Cleanup loop for expired non-slot streams.
    if !storage.uses_slots() {
        let st_clean = storage.clone();
        let active_clean = Arc::clone(&active);
        let handled_clean = Arc::clone(&handled);
        let idle_clean = Arc::clone(&idle_since);
        let ttl = settings.params.session_ttl;
        let tok = cancel_token.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(10));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = tok.cancelled() => return,
                    _ = interval.tick() => {
                        let Ok(entries) = st_clean.list(STREAMS_DIR).await else {
                            continue;
                        };
                        let now = Instant::now();
                        let mut expired = Vec::new();
                        {
                            let act = active_clean.lock().await;
                            let mut hand = handled_clean.lock().await;
                            let mut idle = idle_clean.lock().await;
                            let mut present = HashSet::new();
                            for (sess, _) in entries {
                                present.insert(sess.clone());
                                if act.contains(&sess) {
                                    idle.remove(&sess);
                                    continue;
                                }
                                if let Some(&at) = hand.get(&sess) {
                                    if now.duration_since(at) < ttl {
                                        idle.remove(&sess);
                                        continue;
                                    }
                                }
                                match idle.get(&sess) {
                                    None => {
                                        idle.insert(sess, now);
                                    }
                                    Some(&since) if now.duration_since(since) >= ttl => {
                                        expired.push(sess.clone());
                                        idle.remove(&sess);
                                    }
                                    Some(_) => {}
                                }
                            }
                            idle.retain(|k, _| present.contains(k));
                            hand.retain(|k, &mut at| act.contains(k) || now.duration_since(at) < ttl);
                        }
                        for sess in expired {
                            let _ = st_clean.delete(&format!("{STREAMS_DIR}/{sess}")).await;
                        }
                    }
                }
            }
        });
    }

    let task = tokio::spawn(async move {
        let _stop_cleanup = CancelOnDrop(cancel_token.clone());
        let mut delay = settings.params.min_poll_interval;
        let mut active_since = Instant::now();

        loop {
            let mut accepted_any = false;
            match storage.list(SESSIONS_DIR).await {
                Ok(entries) => {
                    for (entry, inline) in entries {
                        let full = format!("{SESSIONS_DIR}/{entry}");
                        let Some((sess, nanos)) = parse_announce(&entry) else {
                            let st = storage.clone();
                            tokio::spawn(async move {
                                let _ = st.delete(&full).await;
                            });
                            continue;
                        };
                        let now_nanos = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_nanos() as u64;
                        if now_nanos > nanos
                            && (now_nanos - nanos) / 1_000_000_000
                                > settings.params.session_ttl.as_secs()
                        {
                            let st = storage.clone();
                            let s = sess.clone();
                            tokio::spawn(async move {
                                let _ = st.delete(&full).await;
                                if !st.uses_slots() {
                                    let _ = st.delete(&format!("{STREAMS_DIR}/{s}")).await;
                                }
                            });
                            continue;
                        }
                        let claimed = {
                            let mut act = active.lock().await;
                            let mut hand = handled.lock().await;
                            if act.contains(&sess) || hand.contains_key(&sess) {
                                false
                            } else {
                                act.insert(sess.clone());
                                hand.insert(sess.clone(), Instant::now());
                                true
                            }
                        };
                        if !claimed {
                            continue;
                        }
                        accepted_any = true;
                        let st = storage.clone();
                        let vless_ctx = Arc::clone(&ctx);
                        let active_set = Arc::clone(&active);
                        tokio::spawn(async move {
                            let ann = if inline.is_some() {
                                inline
                            } else if st.uses_slots() {
                                st.get(&full).await.ok().flatten()
                            } else {
                                None
                            };
                            let _ = st.delete(&full).await;
                            let stream = crate::vless::DirectIoWrapper {
                                inner: st.accept_session(&sess, ann.as_deref()),
                            };
                            let peer = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
                            let tls = crate::fallback::TlsInfo::default();
                            if let Err(e) =
                                crate::vless::serve_stream(stream, &vless_ctx, peer, &tls).await
                            {
                                crate::log::debug!("xdrive session {sess} closed: {e}");
                            }
                            active_set.lock().await.remove(&sess);
                        });
                    }
                }
                Err(e) => {
                    crate::log::warn!("xdrive listener: failed to list sessions: {e}");
                }
            }

            if accepted_any {
                active_since = Instant::now();
                delay = settings.params.min_poll_interval;
            } else if active_since.elapsed() < settings.params.eager_window {
                delay = settings.params.min_poll_interval;
            } else {
                delay = (delay * 2).min(settings.params.max_poll_interval);
            }

            tokio::select! {
                _ = cancel_token.cancelled() => return,
                _ = tokio::time::sleep(delay) => {}
            }
        }
    });

    Ok(task.abort_handle())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn local_storage_refuses_paths_through_links() {
        let base = std::env::temp_dir().join(format!("xdrive-test-{}", rand::random::<u64>()));
        let outside = base.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let storage = LocalStorage::new(base.join("root")).unwrap();
        std::os::unix::fs::symlink(&outside, base.join("root/session")).unwrap();
        assert!(storage.put("session/s2c/1", b"data").await.is_err());
        assert!(storage.get("session/s2c/1").await.is_err());
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
        storage.put("other/s2c/1", b"data").await.unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn local_storage_get_rejects_oversized_files() {
        let dir = std::env::temp_dir().join(format!("xdrive-test-{}", rand::random::<u64>()));
        let storage = LocalStorage::new(&dir).unwrap();
        let f = std::fs::File::create(dir.join("big.seg")).unwrap();
        f.set_len(MAX_SEGMENT_BYTES as u64 + 1).unwrap();
        assert!(storage.get("big.seg").await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_local_storage_crud() {
        let temp_dir = std::env::temp_dir().join(format!("xdrive-test-{}", rand::random::<u64>()));
        let storage = LocalStorage::new(&temp_dir).unwrap();

        storage
            .put("foo/bar/baz.txt", b"hello world")
            .await
            .unwrap();
        let read = storage.get("foo/bar/baz.txt").await.unwrap();
        assert_eq!(read.as_deref(), Some(&b"hello world"[..]));

        let list = storage.list("foo/bar").await.unwrap();
        assert_eq!(list, vec!["baz.txt".to_string()]);

        storage.delete("foo/bar/baz.txt").await.unwrap();
        assert_eq!(storage.get("foo/bar/baz.txt").await.unwrap(), None);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn downlink_backpressure_aborts_when_client_stops_consuming() {
        let temp_dir = std::env::temp_dir().join(format!("xdrive-bp-{}", rand::random::<u64>()));
        let storage = Arc::new(LocalStorage::new(&temp_dir).unwrap());
        let params = XdriveParams {
            segment_bytes: 1024,
            concurrency: 2,
            flush_interval: Duration::from_millis(10),
            min_poll_interval: Duration::from_millis(15),
            max_poll_interval: Duration::from_millis(40),
            hole_timeout: Duration::from_millis(250),
            session_ttl: Duration::from_secs(10),
            ..XdriveParams::default()
        };
        let max_in_flight = max_in_flight_segments(&params);
        let peer_stalled = Arc::new(AtomicBool::new(false));
        let cancel = CancellationToken::new();
        let writer = WalWriter::new_with_liveness(
            storage.clone(),
            "streams/s1/s2c".to_owned(),
            params,
            cancel,
            Instant::now(),
            Arc::new(AtomicU64::new(0)),
            Arc::clone(&peer_stalled),
        );

        let chunk = vec![0xABu8; 1024];
        let mut timed_out = false;
        for _ in 0..(max_in_flight + 8) {
            match writer.write(&chunk).await {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                    timed_out = true;
                    break;
                }
                Err(e) => panic!("unexpected write error: {e}"),
            }
        }
        assert!(timed_out, "expected TimedOut when peer stops consuming");
        assert!(peer_stalled.load(Ordering::Relaxed));

        let listed = storage.list("streams/s1/s2c").await.unwrap();
        assert!(
            listed.len() <= max_in_flight + 2,
            "stored too many unconsumed segments: {} > {}",
            listed.len(),
            max_in_flight
        );
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_xdrive_stream_transfer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let temp_dir =
            std::env::temp_dir().join(format!("xdrive-stream-test-{}", rand::random::<u64>()));
        let storage = Arc::new(LocalStorage::new(&temp_dir).unwrap());

        let params = XdriveParams {
            segment_bytes: 4096,
            flush_interval: Duration::from_millis(5),
            min_poll_interval: Duration::from_millis(5),
            max_poll_interval: Duration::from_millis(20),
            ..Default::default()
        };

        let mut client = XdriveStream::new(
            storage.clone(),
            "streams/test/c2s".into(),
            "streams/test/s2c".into(),
            params.clone(),
        );

        let mut server = XdriveStream::new(
            storage.clone(),
            "streams/test/s2c".into(),
            "streams/test/c2s".into(),
            params.clone(),
        );

        let payload = vec![0x42u8; 16384];
        let p_clone = payload.clone();

        let client_task = tokio::spawn(async move {
            client.write_all(&p_clone).await.unwrap();
            client.shutdown().await.unwrap();
        });

        let mut received = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            let n = server.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
        }

        client_task.await.unwrap();
        assert_eq!(received, payload);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn parses_s3_google_drive_and_template_services() {
        let s3 = serde_json::json!({
            "service": "s3",
            "remoteFolder": "xray-s3",
            "secrets": ["AKIA", "SECRET"],
            "s3": {
                "endpoint": "https://s3.example.com",
                "region": "us-east-1",
                "bucket": "my-bucket",
                "pathStyle": true
            }
        });
        let cfg = parse_xdrive_settings(&s3).unwrap();
        assert_eq!(cfg.service, "s3");
        assert!(cfg.transport.is_some());

        let gdrive = serde_json::json!({
            "service": "google-drive",
            "remoteFolder": "folder-id-123",
            "secrets": ["cid", "csecret", "rtoken"]
        });
        let cfg = parse_xdrive_settings(&gdrive).unwrap();
        assert_eq!(cfg.service, "google-drive");
        assert!(cfg.transport.is_some());

        let bad_s3 = serde_json::json!({
            "service": "s3",
            "remoteFolder": "xray-s3"
        });
        assert!(parse_xdrive_settings(&bad_s3).is_err());

        let template = serde_json::json!({
            "service": "template",
            "remoteFolder": "xray-tpl",
            "template": {
                "put": {"method": "PUT", "url": "https://storage.example.com/{name}"},
                "get": {"method": "GET", "url": "https://storage.example.com/{name}"},
                "delete": {"method": "DELETE", "url": "https://storage.example.com/{name}"},
                "list": {"method": "GET", "url": "https://storage.example.com/?prefix={prefix}", "response": {"items": "$.items[*]"}}
            }
        });
        let cfg = parse_xdrive_settings(&template).unwrap();
        assert_eq!(cfg.service, "template");
        assert!(cfg.transport.is_some());
    }
}
