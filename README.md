# xray-rs

A Rust server core that can stand in for `xray-linux-amd64` in the 3x-ui panel.
Clients keep using the regular Xray core.

This is a fork of [aimalygin/xray-rust](https://github.com/aimalygin/xray-rust),
a Rust client core for Xray-style configs. The server lives in the new
`crates/xray-server` crate and reuses the upstream config parser, routing
matcher and WireGuard client. The rest of the upstream workspace is kept as is.

The server crate and every workspace crate it is built from (`xray-config`,
`xray-proxy`, `xray-transport`, `xray-routing`, `xray-utls`,
`xray-vless-encryption`, `xray-wireguard`) are `#![forbid(unsafe_code)]`.

## What works

| Area | Supported |
|---|---|
| Inbound protocols | VLESS (including XTLS Vision, VLESS encryption and `reverse`), VMess (AEAD), Trojan, Shadowsocks (AEAD and 2022, multi-user), Hysteria2, WireGuard, MASQUE, SOCKS 5/4a and HTTP proxy (`mixed`, with keep-alive), dokodemo-door / `tunnel` (including `followRedirect`) |
| Security | TLS (`minVersion`, `maxVersion`, `cipherSuites`, `rejectUnknownSni`, certificate reload, `usage`, `ocspStapling`), REALITY (dest mirroring and padding, `mldsa65Seed`), or plain behind nginx |
| Transports | XHTTP over HTTP/1.1, HTTP/2 (`h2Params`) and HTTP/3 (packet-up, stream-up, stream-one, Xray 26 obfuscation settings, `responseHeaders`, `downloadSettings`), Hysteria2 (`brutal` congestion), raw TCP (including `header: http`), WebSocket (with early data), HTTPUpgrade, gRPC (gun and multi mode), mKCP, `masque`, `xdrive` (`local`, `s3`, `google-drive`, `template`); Unix domain socket inbound `listen` (`/path`, `@abstract`); `acceptProxyProtocol`; `sockopt` (`mark`, `interface`, `tcpFastOpen`, keepalive, `tcpCongestion`, `tcpUserTimeout`, `tcpMaxSeg`, `tcpWindowClamp`, `customSockopt`, `v6only`, `tcpMptcp`, `tproxy`, `trustedXForwardedFor`, `happyEyeballs`); `finalmask` (`fragment`, `noise`, `header-custom`, `sudoku` and outbound `xmc` on TCP, `salamander`, `udphop`, `mkcp-legacy`, `quicParams`) |
| VLESS / Trojan | TCP, UDP, Mux.Cool and XUDP; `fallbacks` by `name`, `alpn` and `path` with PROXY protocol v1/v2 |
| Sniffing | `destOverride` `http`, `tls`, `quic`, `fakedns`; `routeOnly`, `metadataOnly`, `domainsExcluded`, `ipsExcluded` (including `geosite:`, `geoip:` and `ext:`) |
| Outbound | `freedom` / `direct` (every `domainStrategy`, `fragment`, `noises`, `redirect`), `blackhole` / `block`, `wireguard` (Cloudflare WARP), `socks`, `vless` (raw, WS, gRPC, XHTTP, mKCP, TLS, REALITY), `vmess`, `trojan`, `shadowsocks`, `hysteria`, `masque` (`warp`, `xmux`, `remoteDNS`), `http`, `dns` (`rules`, `nonIPQuery`, `blockTypes`), `loopback`; `sockopt` on every outbound, `sendThrough`, `proxySettings`, `mux`; balancers (`random`, `roundRobin`, `leastPing`, `leastLoad`) with `observatory` and `burstObservatory` |
| Routing | `domain`, `geosite`, `ip`, `geoip`, `port`, `network`, `inboundTag`, `user`, `source`, `sourcePort`, `localPort`, `localIP`, `protocol`, `attrs`, `vlessRoute`, `process`, `webhook`, `balancerTag`; `domainStrategy` AsIs, IPIfNonMatch, IPOnDemand |
| DNS and policy | built-in `dns` section (servers, `hosts`, `queryStrategy`), `fakedns`; `policy` levels (timeouts, `bufferSize`, per-user stats and online tracking) |
| 3x-ui | `-c`, `run -test -c`, `-version`; gRPC `StatsService`, `HandlerService` (users for VLESS, VMess, Trojan and Shadowsocks, `AddInbound`, `RemoveInbound`, `AddOutbound`, `RemoveOutbound`), `RoutingService`, `LoggerService`, `ObservatoryService`; the `log` section (`loglevel`, `access`, `error`, `maskAddress`, `dnsLog`); `metrics` (`/debug/vars`); `version` |
| CLI | `run`, `-test`, `-c` (repeatable), `-confdir`, `-format`, `-dump`, `-version`, `-h`, `uuid`, `x25519`, `wg`, `mldsa65`, `mlkem768`, `vlessenc`, `tls` (`cert`, `ech`, `hash`, `ping`), `base64`, `api`, `test-route` |

Configuration errors print `Failed to start: ...` and exit with code 23 like
Xray, so systemd does not restart a core that cannot load its config. Errors
after the config was accepted (a busy port, for example) exit with 255.

Tested against the official Xray-core 26.11.9 as client, outbound peer,
WireGuard peer and `xray api` client.

### Known divergences

- `dns.script` (the Lua DNS engine) is refused with a clear configuration error.
  It is not silently ignored, and no Lua runtime is embedded.
- An inbound `port` above 65535 is rejected. Official Xray truncates it to
  `uint16` and listens on a different port, which hides operator typos.
- `AlterOutbound` with no operation returns a gRPC status; official Xray panics
  on that request.
- `AddInbound` accepts only plain TCP VLESS, VMess and Trojan inbounds with
  plain user accounts. TLS, REALITY, fallbacks, VLESS encryption, shadowsocks,
  SOCKS, HTTP, dokodemo and Hysteria settings are refused with an error instead
  of being dropped; 3x-ui restarts the core with the full JSON config in that
  case.
- `geoip:private` in a routing rule uses the built-in private ranges even when
  `geoip.dat` is missing. Official Xray refuses to start without the file; with
  the standard geo data both match the same addresses.
- An empty `fakedns` pool (`ipPool` empty or `poolSize: 0`) is rejected by
  `-test`. Official Xray accepts it in `-test` and then fails at startup with
  `invalid fakeDNS setting`.
- A single fragmented WebSocket message is capped at 16 MiB and closed with
  code 1002 beyond that. Xray streams fragments without assembling them, so a
  message that large would pass there; normal clients send small messages.

## Resource use

Same server config for every core, the official Xray-core as the client, only
the server process measured, on loopback. Median of 5 runs, whiskers show
min and max.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/server-cpu-dark.svg">
  <img alt="Server CPU time per GiB, lower is better. XHTTP+TLS download: xray-rs 1.18 s, Xray-core 2.00 s. XHTTP+TLS upload: 1.26 vs 2.42. Raw TLS download: 0.22 vs 0.36. WebSocket+TLS download: 0.26 vs 0.46." src="assets/server-cpu-light.svg">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/server-memory-dark.svg">
  <img alt="Server memory (RSS), lower is better. Idle: xray-rs 8.55 MiB, Xray-core 42.2 MiB. 100 open flows: 15.7 and 51.0. 1000 open flows: 60.2 and 125." src="assets/server-memory-light.svg">
</picture>

Many open connections, each its own TCP+TLS connection (VLESS over raw TCP).
Median of 3 runs.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/server-flows-dark.svg">
  <img alt="Server memory with many open flows in MiB, lower is better. 1000 flows: xray-rs 133, Xray-core 96.8. 5000 flows: 263 and 337. 10000 flows: 447 and 666." src="assets/server-flows-light.svg">
</picture>

Throughput over an emulated link (network namespace with netem: 50 ms RTT,
MTU 1500, 0 and 5% packet loss). Without loss xray-rs is up to 20% faster.
With loss the kernel's TCP recovery dominates and the cores land within run
to run noise. At 1% loss a single flow on this link stalls in some runs for
every core, so that panel is left out.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/server-throughput-dark.svg">
  <img alt="Download through the tunnel in Mbit/s, higher is better. No loss: XHTTP xray-rs 592, Xray-core 550; raw 612 and 560; WebSocket 607 and 504. 5% loss: XHTTP 148 and 142; raw 252 and 251; WebSocket 247 and 245." src="assets/server-throughput-light.svg">
</picture>

Peer-to-peer loopback suite comparing `xray-server` and `Xray-core` across 512 MiB bulk transfers (VLESS TCP, TLS 1.3, post-quantum ML-KEM-768 VLESS encryption, 16 concurrent streams), 500 short connections across 1,000 configured users, and a symmetric P2P pair (Rust to Rust vs Go to Go). Median of 3 runs, whiskers show min and max.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/p2p-cpu-dark.svg">
  <img alt="P2P CPU time in seconds, lower is better. VLESS TCP: xray-rs 0.08, Xray-core 0.09. VLESS+TLS: 0.24 vs 0.29. VLESS+PQ: 0.33 vs 0.32. 16 streams: 0.09 vs 0.10. 1k users: 0.09 vs 0.23. P2P pair combined: 0.14 vs 0.16." src="assets/p2p-cpu-light.svg">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/p2p-memory-dark.svg">
  <img alt="P2P peak memory VmHWM in MiB, lower is better. VLESS TCP: xray-rs 23.8, Xray-core 41.1. VLESS+TLS: 28.2 vs 43.8. VLESS+PQ: 27.6 vs 39.4. 16 streams: 25.7 vs 43.0. 1k users: 29.3 vs 45.6. P2P pair combined: 46.7 vs 80.5." src="assets/p2p-memory-light.svg">
</picture>

## Not supported yet

- TLS `echServerKeys` (rustls has no server-side ECH yet): skipped with a
  warning, ECH stays off.
- `finalmask` masks `xmc` on inbounds, `filter`, `xdns`, `xicmp`, `realm`, and `header-custom` / `sudoku` on UDP: skipped with a warning.
- `metrics` serves `/debug/vars` without Go's `memstats`, and no `pprof`.

## Build

```bash
cargo build --release -p xray-server
```

The binary is `target/release/xray-server`. It runs on glibc 2.34 or newer
(Ubuntu 22.04, Debian 12 and later).

Releases carry a binary per CPU, named as 3x-ui names its core:
`xray-linux-amd64`, `xray-linux-arm64`, `xray-linux-arm32` (ARMv7),
`xray-linux-arm32-v6`, `xray-linux-386` and `xray-linux-s390x`. 3x-ui runs
every 32-bit ARM core as `xray-linux-arm32`. The amd64 build needs glibc 2.34,
the others glibc 2.31. ARMv5 is not built: it has no 64-bit atomics.

Static builds without glibc, for routers such as OpenWrt:
`xray-linux-musl-amd64`, `xray-linux-musl-arm64`, `xray-linux-musl-arm32`.
macOS builds: `xray-macos-arm64`, `xray-macos-amd64`.

## Install into 3x-ui

`scripts/install-3x-ui.sh` picks the build for the CPU, tests the current
panel config with the new core, keeps the original core as
`xray-linux-<arch>.orig` and rolls back if the core does not come up. Install or update from the latest release:

```bash
curl -fsSL https://raw.githubusercontent.com/VLOD-ZDOV/xray-rs/main/scripts/install-3x-ui.sh | sudo bash
```

Back to the original Xray core:

```bash
curl -fsSL https://raw.githubusercontent.com/VLOD-ZDOV/xray-rs/main/scripts/install-3x-ui.sh | sudo bash -s -- --rollback
```

From a checkout:

```bash
sudo ./scripts/install-3x-ui.sh                      # latest release
sudo ./scripts/install-3x-ui.sh --build              # build from source here
sudo ./scripts/install-3x-ui.sh path/to/xray-server  # a binary you have
sudo ./scripts/install-3x-ui.sh --rollback           # back to the original core
```

Manual steps (amd64 shown; use your CPU's core name):

```bash
systemctl stop x-ui
cd /usr/local/x-ui/bin
cp xray-linux-amd64 xray-linux-amd64.orig
cp /path/to/xray-server xray-linux-amd64
./xray-linux-amd64 run -test -c config.json
systemctl start x-ui
```

Do not use the panel's "update Xray" button afterwards: it overwrites the core.
To roll back, copy `xray-linux-amd64.orig` back.

For a debug log, stop the panel and run
`XRAY_SERVER_DEBUG=1 ./xray-linux-amd64 -c config.json`.

## License

[MPL-2.0](LICENSE), same as upstream. Third-party data notices are in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
