# xray-rs

A Rust server core that can stand in for `xray-linux-amd64` in the 3x-ui panel,
with **~99% parity with official Xray-core 26.12.22** (every server protocol,
transport, routing rule, API and FinalMask feature except server-side TLS ECH).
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
| Inbound protocols | VLESS (including XTLS Vision, VLESS encryption and `reverse`), VMess (AEAD), Trojan, Shadowsocks (AEAD and 2022, multi-user), Hysteria2, **TUIC v5**, **AnyTLS**, WireGuard, MASQUE, TUN (Xray 26 + userspace `smoltcp` TCP stack, Full Cone UDP, ICMPv4 echo, `fd`/`autoRoute`/`strictRoute`), SOCKS 5/4a and HTTP proxy (`mixed`, with keep-alive), dokodemo-door / `tunnel` (including `followRedirect`) |
| Security | TLS (`minVersion`, `maxVersion`, `cipherSuites`, `rejectUnknownSni`, certificate reload, `usage`, `ocspStapling`), REALITY (dest mirroring and padding, `mldsa65Seed`), or plain behind nginx |
| Transports | XHTTP over HTTP/1.1, HTTP/2 (`h2Params`) and HTTP/3 (packet-up, stream-up, stream-one, packet-down, Xray 26 obfuscation settings, `responseHeaders`, `downloadSettings`), Hysteria2 (`brutal` congestion), raw TCP (including `header: http` and Linux zero-copy `splice`), WebSocket (with early data), HTTPUpgrade, gRPC (gun and multi mode), mKCP, `masque`, `xdrive` (`local`, `s3`, `google-drive`, `template`); Unix domain socket inbound `listen` (`/path`, `@abstract`); `acceptProxyProtocol`; `sockopt` (`mark`, `interface`, `tcpFastOpen`, keepalive, `tcpCongestion`, `tcpUserTimeout`, `tcpMaxSeg`, `tcpWindowClamp`, `customSockopt`, `v6only`, `tcpMptcp`, `tproxy`, `trustedXForwardedFor`, `happyEyeballs`); `finalmask` (`fragment`, `noise`, `header-custom`, `sudoku`, `xmc` on TCP, `turn`, `xdns`, `xicmp`, `salamander`, `udphop`, `mkcp-legacy`, `quicParams` on UDP) |
| VLESS / Trojan | TCP, UDP, Mux.Cool and XUDP; `fallbacks` by `name`, `alpn` and `path` with PROXY protocol v1/v2 |
| Sniffing | `destOverride` `http`, `tls`, `quic`, `fakedns`; `routeOnly`, `metadataOnly`, `domainsExcluded`, `ipsExcluded` (including `geosite:`, `geoip:` and `ext:`) |
| Outbound | `freedom` / `direct` (every `domainStrategy`, `fragment`, `noises`, `redirect`), `blackhole` / `block`, `wireguard` (Cloudflare WARP), `socks`, `vless` (raw, WS, gRPC, XHTTP, mKCP, TLS, REALITY), `vmess`, `trojan`, `shadowsocks`, `hysteria`, `masque` (`warp`, `xmux`, `remoteDNS`), `http`, `dns` (`rules`, `nonIPQuery`, `blockTypes`), `loopback`; `sockopt` on every outbound, `sendThrough`, `proxySettings`, `mux`; balancers (`random`, `roundRobin`, `leastPing`, `leastLoad`) with `observatory` and `burstObservatory` |
| Routing | `domain`, `geosite`, `ip`, `geoip`, sing-box binary **`ruleSet` (`.srs` v1–v3)**, `port`, `network`, `inboundTag`, `user`, `source`, `sourcePort`, `localPort`, `localIP`, `protocol`, `attrs`, `vlessRoute`, `process`, `webhook`, `balancerTag`; `domainStrategy` AsIs, IPIfNonMatch, IPOnDemand |
| DNS and policy | built-in `dns` section (servers, `hosts`, `queryStrategy`), `fakedns`, background `geodata` cron/HTTPS auto-updater; `policy` levels (timeouts, `bufferSize`, per-user stats, online tracking, opt-in `maxIps`/`maxConnections`/`speedLimitKbps`/`trafficLimitBytes`, and `policy.system.maxHandshakesPerSec` pre-auth rate limiter) |
| 3x-ui | `-c`, `run -test -c`, `-version`; gRPC `StatsService`, `HandlerService` (users for VLESS, VMess, Trojan, Shadowsocks, Hysteria and SOCKS with live connection revocation on `RemoveUser`/`RemoveInbound`, dynamic `AddInbound` with TLS, REALITY, WS, HTTPUpgrade and gRPC, `RemoveInbound`, `AddOutbound`, `RemoveOutbound`), `RoutingService`, `LoggerService`, `ObservatoryService`; the `log` section (`loglevel`, `access`, `error`, `maskAddress`, `dnsLog`, `accessBytes`); `metrics` (`/debug/vars` and Prometheus `/metrics`); `version` |
| CLI | `run`, `-test`, `-c` (repeatable), `-confdir`, `-format`, `-dump`, `-version`, `-h`, `uuid`, `x25519`, `wg`, `mldsa65`, `mlkem768`, `vlessenc`, `tls` (`cert`, `ech`, `hash`, `ping`), `base64`, `api`, `test-route` |

Configuration errors print `Failed to start: ...` and exit with code 23 like
Xray, so systemd does not restart a core that cannot load its config. Errors
after the config was accepted (a busy port, for example) exit with 255.

Tested against the official Xray-core 26.12.22 as client, outbound peer,
WireGuard peer and `xray api` client.

## Extensions beyond Xray-core

Features added on top of official Xray-core (all opt-in, documented with config
examples in [EXTENSIONS.md](EXTENSIONS.md)):

- **sing-box `.srs` rule-sets** (local and auto-updating HTTPS `routing.ruleSets` / `ruleSet`, versions 1-3)
- **TUIC v5** (`"protocol": "tuic"`) and **AnyTLS** (`"protocol": "anytls"`) inbounds
- **Extended TUN** (userspace `smoltcp` TCP stack, ICMPv4 echo, Full Cone UDP, `fd`/`autoRoute`/`strictRoute`)
- **Per-user limits & quotas** (`maxIps`, `maxConnections`, `speedLimitKbps`, `trafficLimitBytes`)
- **Pre-auth per-IP handshake rate limiter** (`policy.system.maxHandshakesPerSec`)
- **Zero-downtime `SIGHUP` hot-reload** (routing rules, policies, rate limits, and inbound users without dropping active connections)
- **Prometheus `/metrics`**, routing `webhook`, `test-route` CLI, and automatic Linux zero-copy `splice(2)`

### Known divergences

- `dns.script` (the Lua DNS engine) is refused with a clear configuration error.
  It is not silently ignored, and no Lua runtime is embedded.
- An inbound `port` above 65535 is rejected. Official Xray truncates it to
  `uint16` and listens on a different port, which hides operator typos.
- `AlterOutbound` with no operation returns a gRPC status; official Xray panics
  on that request.
- `AddInbound` supports VLESS, VMess and Trojan with plain TCP, WebSocket,
  HTTPUpgrade, gRPC, TLS and REALITY. Fallbacks, VLESS encryption, Shadowsocks,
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
  <img alt="Server memory (RssAnon), lower is better. Idle: xray-rs 2.29 MiB, Xray-core 12.7 MiB. 100 open flows: 5.71 and 21.7. 1000 open flows: 29.7 and 90.1." src="assets/server-memory-light.svg">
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
  <img alt="P2P CPU time in seconds, lower is better. VLESS TCP: xray-rs 0.07, Xray-core 0.07. VLESS+TLS: 0.15 vs 0.21. VLESS+PQ: 0.19 vs 0.22. 16 streams: 0.12 vs 0.11. 1k users: 0.10 vs 0.24. P2P pair combined: 0.16 vs 0.14." src="assets/p2p-cpu-light.svg">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/p2p-memory-dark.svg">
  <img alt="P2P peak memory VmHWM in MiB, lower is better. VLESS TCP: xray-rs 12.8, Xray-core 38.2. VLESS+TLS: 15.5 vs 41.9. VLESS+PQ: 14.8 vs 39.4. 16 streams: 13.7 vs 40.6. 1k users: 15.0 vs 45.3. P2P pair combined: 24.3 vs 78.6." src="assets/p2p-memory-light.svg">
</picture>

### Memory optimization (before vs after)

Server process A/B comparison on Linux loopback without extra environment variables (`v26.11.9.17` vs `v26.11.9.18`).

| Scenario | RSS (MiB) | Anon (MiB) | Post-close Anon (MiB) |
|---|---:|---:|---:|
| Idle (2 cores) | `18.1 -> 10.7` (`-40.7%`) | `8.8 -> 1.3` (`-85.4%`) | n/a |
| Idle (32 cores) | `20.5 -> 11.6` (`-43.4%`) | `11.1 -> 2.2` (`-79.9%`) | n/a |
| 500 VLESS TCP flows | `41.3 -> 18.7` (`-54.8%`) | `31.3 -> 8.4` (`-73.1%`) | `33.4 -> 8.8` (`-73.8%`) |
| 500 VLESS TLS flows | `58.6 -> 33.6` (`-42.8%`) | `46.0 -> 20.7` (`-55.0%`) | `48.1 -> 21.3` (`-55.7%`) |
| 200 VLESS TLS+Vision flows | `45.0 -> 22.6` (`-49.9%`) | `31.9 -> 9.1` (`-71.6%`) | `31.9 -> 9.1` (`-71.6%`) |
| 200 VLESS REALITY+Vision flows | `45.7 -> 21.3` (`-53.4%`) | `31.9 -> 7.2` (`-77.4%`) | `31.9 -> 7.2` (`-77.4%`) |
| 200 VLESS UDP flows | `61.3 -> 16.1` (`-73.7%`) | `51.3 -> 5.8` (`-88.7%`) | `54.6 -> 7.0` (`-87.2%`) |

Client vs Server RAM in the symmetric P2P 512 MiB transfer (median of 3 runs):

| Process | `xray-rs` VmHWM | `Xray-core` VmHWM | VmHWM diff | `xray-rs` RssAnon | `Xray-core` RssAnon | RssAnon diff |
|---|---:|---:|---:|---:|---:|---:|
| Client | `11.8 MiB` | `40.2 MiB` | `-70.5%` | `2.41 MiB` | `15.0 MiB` | `-84.0%` |
| Server | `12.4 MiB` | `38.4 MiB` | `-67.7%` | `2.41 MiB` | `13.1 MiB` | `-81.6%` |
| Combined (Client + Server) | `24.3 MiB` | `78.6 MiB` | `-69.0%` | `4.82 MiB` | `28.1 MiB` | `-82.9%` |

Combined P2P peak memory dropped from `46.7 MiB` to `24.3 MiB` (`-47.9%`) compared to the previous `xray-rs` release. Interleaved 1 GiB throughput and CPU checks showed no regression (`-3.3%` to `-3.6%` CPU on Vision TLS and REALITY).

## Not supported yet

- TLS `echServerKeys` (rustls has no server-side ECH yet): skipped with a
  warning, ECH stays off.
- `metrics` serves `/debug/vars` without Go's `memstats`, and no `pprof`
  (Prometheus `/metrics` is served instead, including process RSS/VSZ).

## Build

```bash
cargo build --release -p xray-server
```

The binary is `target/release/xray-server`.

Releases carry a binary per CPU, named as 3x-ui names its core:
`xray-linux-amd64`, `xray-linux-arm64`, `xray-linux-arm32` (ARMv7),
`xray-linux-arm32-v6`, `xray-linux-386` and `xray-linux-s390x`. 3x-ui runs
every 32-bit ARM core as `xray-linux-arm32`. Linux glibc builds require glibc
2.31 or newer (Ubuntu 20.04, Debian 11 and later). ARMv5 is not built: it has
no 64-bit atomics.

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
