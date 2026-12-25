//! Background `geodata` auto-updater matching Xray-core's `app/geodata`:
//! parses standard 5-field cron expressions (and `@hourly`/`@daily`/etc.),
//! downloads `.dat` or `.dat.gz` assets over HTTPS (following redirects),
//! and atomically replaces files in the asset directory.

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAX_ASSET_BYTES: usize = 128 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeodataAsset {
    pub url: String,
    pub file: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeodataConfig {
    pub cron: String,
    pub outbound: String,
    pub assets: Vec<GeodataAsset>,
}

#[derive(Debug, Clone)]
pub struct CronSchedule {
    minutes: [bool; 60],
    hours: [bool; 24],
    dom: [bool; 32],    // 1..=31
    months: [bool; 13], // 1..=12
    dow: [bool; 7],     // 0=Sun..=6=Sat
}

impl CronSchedule {
    pub fn parse(expr: &str) -> Result<Self, String> {
        let trimmed = expr.trim();
        let expanded = match trimmed {
            "@yearly" | "@annually" => "0 0 1 1 *",
            "@monthly" => "0 0 1 * *",
            "@weekly" => "0 0 * * 0",
            "@daily" | "@midnight" => "0 0 * * *",
            "@hourly" => "0 * * * *",
            other => other,
        };
        let parts: Vec<&str> = expanded.split_whitespace().collect();
        if parts.len() != 5 {
            return Err("invalid geodata cron".into());
        }
        let mut minutes = [false; 60];
        let mut hours = [false; 24];
        let mut dom = [false; 32];
        let mut months = [false; 13];
        let mut dow = [false; 7];

        parse_cron_field(parts[0], 0, 59, &mut minutes)?;
        parse_cron_field(parts[1], 0, 23, &mut hours)?;
        parse_cron_field(parts[2], 1, 31, &mut dom)?;
        parse_cron_field(parts[3], 1, 12, &mut months)?;
        parse_cron_dow(parts[4], &mut dow)?;

        Ok(Self {
            minutes,
            hours,
            dom,
            months,
            dow,
        })
    }

    pub fn matches_utc(&self, unix_secs: u64) -> bool {
        let (month, day, dow, hour, minute) = utc_components(unix_secs);
        self.minutes[minute]
            && self.hours[hour]
            && self.dom[day]
            && self.months[month]
            && self.dow[dow]
    }

    /// Computes the next Unix timestamp (in seconds, aligned to minute boundary)
    /// strictly after `after_unix_secs` matching this schedule.
    pub fn next_after(&self, after_unix_secs: u64) -> Option<u64> {
        // Start from the next whole minute.
        let mut candidate = (after_unix_secs / 60 + 1) * 60;
        // Search up to 4 years ahead (covers leap years).
        let max_steps = 4 * 366 * 24 * 60;
        for _ in 0..max_steps {
            if self.matches_utc(candidate) {
                return Some(candidate);
            }
            candidate += 60;
        }
        None
    }
}

fn parse_cron_field(field: &str, min: usize, max: usize, out: &mut [bool]) -> Result<(), String> {
    for part in field.split(',') {
        let (range_str, step) = match part.split_once('/') {
            Some((r, s)) => {
                let step: usize = s
                    .parse()
                    .ok()
                    .filter(|&v| v > 0)
                    .ok_or_else(|| "invalid geodata cron".to_string())?;
                (r, step)
            }
            None => (part, 1),
        };
        let (start, end) = if range_str == "*" {
            (min, max)
        } else if let Some((a, b)) = range_str.split_once('-') {
            let a: usize = a.parse().map_err(|_| "invalid geodata cron".to_string())?;
            let b: usize = b.parse().map_err(|_| "invalid geodata cron".to_string())?;
            if a < min || b > max || a > b {
                return Err("invalid geodata cron".into());
            }
            (a, b)
        } else {
            let v: usize = range_str
                .parse()
                .map_err(|_| "invalid geodata cron".to_string())?;
            if v < min || v > max {
                return Err("invalid geodata cron".into());
            }
            (v, v)
        };
        let mut cur = start;
        while cur <= end {
            out[cur] = true;
            cur += step;
        }
    }
    Ok(())
}

fn parse_cron_dow(field: &str, out: &mut [bool; 7]) -> Result<(), String> {
    let mut raw = [false; 8];
    parse_cron_field(field, 0, 7, &mut raw)?;
    out.copy_from_slice(&raw[..7]);
    if raw[7] {
        out[0] = true;
    }
    Ok(())
}

/// Converts Unix timestamp (UTC) into `(month 1..=12, day 1..=31, dow 0..=6 Sun=0, hour 0..=23, min 0..=59)`.
fn utc_components(secs: u64) -> (usize, usize, usize, usize, usize) {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let hour = (rem / 3600) as usize;
    let minute = ((rem % 3600) / 60) as usize;
    // 1970-01-01 was Thursday (4).
    let dow = ((days + 4) % 7) as usize;
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as usize;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as usize;
    (month, day, dow, hour, minute)
}

/// Starts the background geodata auto-updater task if `cron` and `assets` are configured.
pub fn start(cfg: GeodataConfig, asset_dir: PathBuf) {
    if cfg.cron.is_empty() || cfg.assets.is_empty() {
        return;
    }
    let Ok(schedule) = CronSchedule::parse(&cfg.cron) else {
        crate::log::warn!("geodata: invalid cron {:?}, updater disabled", cfg.cron);
        return;
    };
    crate::log::info!(
        "geodata: auto-updater started (cron={:?}, assets={}, dir={})",
        cfg.cron,
        cfg.assets.len(),
        asset_dir.display()
    );
    tokio::spawn(async move {
        loop {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let Some(next) = schedule.next_after(now) else {
                return;
            };
            let wait_secs = next.saturating_sub(now).max(1);
            tokio::time::sleep(Duration::from_secs(wait_secs)).await;
            for asset in &cfg.assets {
                if let Err(e) = update_asset(asset, &asset_dir).await {
                    crate::log::warn!("geodata: failed to update {}: {e}", asset.url);
                }
            }
        }
    });
}

fn resolve_target_filename(asset: &GeodataAsset) -> Result<String, String> {
    let raw = if !asset.file.is_empty() {
        asset.file.as_str()
    } else {
        let path_part = asset
            .url
            .strip_prefix("https://")
            .and_then(|s| s.split_once('/'))
            .map(|(_, p)| p.split(['?', '#']).next().unwrap_or(""))
            .unwrap_or("");
        let base = path_part.rsplit('/').next().unwrap_or("");
        base.strip_suffix(".gz").unwrap_or(base)
    };
    if raw.is_empty()
        || raw.contains('/')
        || raw.contains('\\')
        || raw.contains("..")
        || !raw.to_ascii_lowercase().ends_with(".dat")
    {
        return Err(format!("invalid geodata target filename {raw:?}"));
    }
    Ok(raw.to_owned())
}

async fn update_asset(asset: &GeodataAsset, asset_dir: &Path) -> Result<(), String> {
    let filename = resolve_target_filename(asset)?;
    let raw_bytes = download_https(&asset.url).await?;
    let is_gzip =
        asset.url.to_ascii_lowercase().ends_with(".gz") || raw_bytes.starts_with(&[0x1f, 0x8b]);
    let data = if is_gzip {
        decompress_gzip(&raw_bytes)?
    } else {
        raw_bytes
    };
    if data.is_empty() {
        return Err("downloaded geodata asset is empty".into());
    }
    write_atomic(asset_dir, &filename, &data).map_err(|e| e.to_string())?;
    crate::log::info!(
        "geodata: updated {filename} ({} bytes) from {}",
        data.len(),
        asset.url
    );
    Ok(())
}

fn decompress_gzip(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut decoder = GzDecoder::new(raw);
    let mut out = Vec::new();
    let mut limited = (&mut decoder).take((MAX_ASSET_BYTES + 1) as u64);
    limited
        .read_to_end(&mut out)
        .map_err(|e| format!("gzip decode failed: {e}"))?;
    if out.len() > MAX_ASSET_BYTES {
        return Err("decompressed geodata exceeds 128 MiB limit".into());
    }
    Ok(out)
}

pub(crate) fn write_atomic(dir: &Path, filename: &str, data: &[u8]) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".{filename}.tmp"));
    let target = dir.join(filename);
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, &target)?;
    Ok(())
}

pub(crate) async fn download_https(initial_url: &str) -> Result<Vec<u8>, String> {
    let mut current = initial_url.to_owned();
    for _ in 0..=MAX_REDIRECTS {
        let rest = current
            .strip_prefix("https://")
            .ok_or_else(|| format!("geodata download requires https:// URL, got {current:?}"))?;
        let (host_port, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let (host, port) = match host_port.rsplit_once(':') {
            Some((h, p)) if !h.contains(']') || h.ends_with(']') => (
                h.trim_matches(|c| c == '[' || c == ']'),
                p.parse::<u16>().unwrap_or(443),
            ),
            _ => (host_port.trim_matches(|c| c == '[' || c == ']'), 443),
        };
        let (status, location, body) =
            tokio::time::timeout(DOWNLOAD_TIMEOUT, https_get_once(host, port, path))
                .await
                .map_err(|_| "download timed out".to_string())??;

        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let loc = location.ok_or("redirect without Location header")?;
            current = if loc.starts_with("https://") {
                loc
            } else if loc.starts_with('/') {
                format!("https://{host_port}{loc}")
            } else {
                return Err(format!("unsupported redirect target {loc:?}"));
            };
            continue;
        }
        if status != 200 {
            return Err(format!("HTTP status {status}"));
        }
        return Ok(body);
    }
    Err("too many redirects".into())
}

async fn https_get_once(
    host: &str,
    port: u16,
    path: &str,
) -> Result<(u16, Option<String>, Vec<u8>), String> {
    let tcp = tokio::net::TcpStream::connect((host, port))
        .await
        .map_err(|e| format!("connect {host}:{port}: {e}"))?;
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let tls_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    let server_name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|e| format!("invalid host {host:?}: {e}"))?;
    let mut stream = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| format!("TLS connect {host}: {e}"))?;

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: xray-server/{}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        crate::COMPAT_VERSION
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;

    let mut raw = Vec::new();
    let limit = (MAX_ASSET_BYTES + 64 * 1024) as u64;
    (&mut stream)
        .take(limit + 1)
        .read_to_end(&mut raw)
        .await
        .map_err(|e| e.to_string())?;
    if raw.len() as u64 > limit {
        return Err("response exceeds 128 MiB limit".into());
    }

    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("malformed HTTP response")?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head.lines();
    let status_line = lines.next().ok_or("empty HTTP status line")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or("invalid HTTP status code")?;

    let mut location = None;
    let mut chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("location") {
                location = Some(v.trim().to_owned());
            } else if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }

    let body_raw = &raw[split + 4..];
    let body = if chunked {
        decode_chunked(body_raw)?
    } else {
        body_raw.to_vec()
    };
    Ok((status, location, body))
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let crlf = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("malformed chunked encoding")?;
        let size_str = std::str::from_utf8(&data[..crlf])
            .map_err(|_| "invalid chunk size utf8")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16).map_err(|_| "invalid hex chunk size")?;
        data = &data[crlf + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size + 2 {
            return Err("truncated chunked body".into());
        }
        if out.len().saturating_add(size) > MAX_ASSET_BYTES {
            return Err("chunked body exceeds 128 MiB limit".into());
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    #[test]
    fn cron_schedule_parses_and_computes_next_fire() {
        let daily = CronSchedule::parse("@daily").unwrap();
        // 2026-01-01 00:00:00 UTC = 1767225600
        assert!(daily.matches_utc(1_767_225_600));
        assert!(!daily.matches_utc(1_767_225_660));
        assert_eq!(
            daily.next_after(1_767_225_600),
            Some(1_767_225_600 + 86_400)
        );

        let step = CronSchedule::parse("*/15 * * * *").unwrap();
        assert_eq!(step.next_after(1_767_225_600), Some(1_767_225_600 + 900));

        assert!(CronSchedule::parse("invalid").is_err());
        assert!(CronSchedule::parse("60 * * * *").is_err());
    }

    #[test]
    fn resolves_filename_and_rejects_traversal() {
        let a = GeodataAsset {
            url: "https://example.com/releases/geoip.dat.gz".into(),
            file: String::new(),
        };
        assert_eq!(resolve_target_filename(&a).unwrap(), "geoip.dat");

        let bad = GeodataAsset {
            url: "https://example.com/geoip.dat".into(),
            file: "../evil.dat".into(),
        };
        assert!(resolve_target_filename(&bad).is_err());
    }

    #[test]
    fn decodes_chunked_and_gzip_and_writes_atomically() {
        let chunked = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(chunked).unwrap(), b"hello world");

        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"geodata-payload").unwrap();
        let gz = enc.finish().unwrap();
        assert_eq!(decompress_gzip(&gz).unwrap(), b"geodata-payload");

        let dir = std::env::temp_dir().join(format!("xray-geodata-test-{}", std::process::id()));
        write_atomic(&dir, "test.dat", b"abc").unwrap();
        assert_eq!(std::fs::read(dir.join("test.dat")).unwrap(), b"abc");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
