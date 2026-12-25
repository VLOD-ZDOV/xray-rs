# Extensions Beyond Official Xray-core

All features listed here are opt-in and do not affect standard Xray-core or
3x-ui configs. Every extension is implemented in safe Rust
(`#![forbid(unsafe_code)]`).

## 1. sing-box Binary Rule-Sets (`.srs`) — Local and Remote Auto-Updating

Routing rules accept sing-box compiled `.srs` files (versions 1, 2, and 3) via
the `ruleSet` field, either as local files, direct `https://` URLs, or named
entries in `routing.ruleSets` with background HTTPS auto-update and disk cache.
Supported items include the succinct domain trie, O(log N) IPv4/IPv6 ranges,
domain keywords and regexes, ports and port ranges, source IP/port, network,
process name/path, and logical AND/OR/invert rules. Files are decompressed with
a 64 MiB safety cap and cached in memory.

```json
{
  "routing": {
    "ruleSets": [
      {
        "tag": "geosite-ads",
        "type": "remote",
        "url": "https://example.com/geosite-category-ads.srs",
        "updateInterval": "24h"
      }
    ],
    "rules": [
      {
        "type": "field",
        "ruleSet": ["geosite-ads", "srs:geoip-private.srs"],
        "outboundTag": "block"
      }
    ]
  }
}
```

Relative local paths and remote disk caches use the Xray asset directories
(`XRAY_LOCATION_ASSET`, binary directory, `/usr/local/share/xray`, `/usr/share/xray`).
If a remote download fails, the cached or previously loaded rule-set stays active.

## 2. TUIC v5 Inbound (`"protocol": "tuic"`)

QUIC-based proxy inbound implementing TUIC v5 (`0x05`):
- Authentication via TLS exporter (`export_keying_material`) using user UUID
  and password.
- TCP relay over bidirectional QUIC streams (`Connect`).
- Full Cone UDP relay over QUIC native datagrams or unidirectional streams
  (`Packet`), with fragmentation/reassembly and `Dissociate`.
- `Heartbeat`, BBR congestion control, per-user stats, policy limits, and live
  session revocation.

```json
{
  "tag": "tuic-in",
  "port": 8443,
  "protocol": "tuic",
  "settings": {
    "users": [
      {
        "uuid": "00000000-0000-0000-0000-000000000000",
        "password": "change-me",
        "email": "user@example.com",
        "level": 0
      }
    ]
  },
  "streamSettings": {
    "security": "tls",
    "tlsSettings": {
      "alpn": ["h3"],
      "certificates": [
        {
          "certificateFile": "/path/to/fullchain.pem",
          "keyFile": "/path/to/privkey.pem"
        }
      ]
    }
  }
}
```

## 3. AnyTLS Inbound (`"protocol": "anytls"`)

sing-box AnyTLS v1/v2 server over standard TLS:
- SHA-256 password authentication with client padding.
- Stream multiplexing (`Syn`, `SynAck`, `Psh`, `Fin`), `Settings` /
  `ServerSettings` (`v=2`), and `HeartRequest` / `HeartResponse`.
- Full integration with routing, sniffing, stats, policy limits, and live
  revocation.

```json
{
  "tag": "anytls-in",
  "port": 9443,
  "protocol": "anytls",
  "settings": {
    "users": [
      {
        "password": "change-me",
        "email": "user@example.com",
        "level": 0
      }
    ]
  },
  "streamSettings": {
    "security": "tls",
    "tlsSettings": {
      "certificates": [
        {
          "certificateFile": "/path/to/fullchain.pem",
          "keyFile": "/path/to/privkey.pem"
        }
      ]
    }
  }
}
```

## 4. Extended TUN Inbound (`"protocol": "tun"`)

In addition to official Xray-core 26.12.22 TUN fields (`name`, `mtu`,
`gateway`, `dns`, `guid`, `autoSystemRoutingTable`, `autoOutboundsInterface`,
`autoSystemDnsToGateway`, `autoSystemWfpBlockLeak`, `userLevel`), `xray-rs`
adds:

- Userspace `smoltcp` TCP stack in `any_ip` mode (accepts IPv4/IPv6 TCP
  connections to any destination, with TLS/HTTP/FakeDNS sniffing and routing).
- Built-in ICMPv4 echo responder (instant local `ping` replies).
- Full Cone UDP NAT with pooled buffers.
- Optional sing-box-compatible fields:
  - `fd`: attach a pre-opened TUN file descriptor safely via `/proc/self/fd/<N>`
    (for Android `VpnService` or external setup).
  - `autoRoute` (bool): configure interface IP, MTU, and routes on Linux.
  - `strictRoute` (bool, default `true`): drop multicast, broadcast, and
    unspecified packets.
  - `endpointIndependentNat` (bool, default `true`): Full Cone UDP mapping.
  - `udpTimeout` (seconds): idle timeout for UDP NAT sessions.
  - `gso` (bool): flag for GSO-capable interfaces.

```json
{
  "tag": "tun-in",
  "protocol": "tun",
  "settings": {
    "name": "xray0",
    "mtu": 1500,
    "gateway": ["172.19.0.1/30"],
    "autoRoute": true,
    "strictRoute": true,
    "endpointIndependentNat": true,
    "udpTimeout": 120,
    "fd": 12
  },
  "sniffing": {
    "enabled": true,
    "destOverride": ["http", "tls", "quic", "fakedns"]
  }
}
```

## 5. Per-User Limits and Traffic Quotas

Configured per policy level under `policy.levels.<N>`. A value of `0` (default)
disables the limit.

| Field | Unit | Behavior |
|---|---|---|
| `maxIps` | count | Maximum concurrent distinct client IPs per user. |
| `maxConnections` | count | Maximum concurrent active connections per user. |
| `speedLimitKbps` | KiB/s | Per-connection throughput cap (token bucket). |
| `trafficLimitBytes` | bytes | Total uplink + downlink quota per user. Rejects new connections and immediately revokes active sessions once reached. |

```json
{
  "policy": {
    "levels": {
      "0": {
        "maxIps": 3,
        "maxConnections": 100,
        "speedLimitKbps": 10240,
        "trafficLimitBytes": 10737418240
      }
    }
  }
}
```

## 6. Pre-Auth Per-IP Handshake Rate Limiter

Configured under `policy.system.maxHandshakesPerSec` (`0` = disabled). Runs
before TLS, REALITY, or transport handshakes to drop TCP handshake floods per
source IP using a bounded token-bucket table (max 32,768 tracked IPs, burst =
2x rate).

```json
{
  "policy": {
    "system": {
      "maxHandshakesPerSec": 50
    }
  }
}
```

## 7. Routing Webhooks and `test-route` CLI

- **Routing `webhook`**: any routing rule can include a `webhook` object
  (`url`, `headers`, `deduplication` window in seconds) to send async HTTP/HTTPS
  POST notifications when the rule matches.
- **`test-route` CLI**: offline routing debugger that explains which rule
  matched a query:
  ```bash
  xray-server test-route -c config.json -domain example.com -port 443 -network tcp
  ```

## 8. Prometheus `/metrics` Endpoint

When the `metrics` section is enabled, `xray-rs` serves both `/debug/vars`
(Xray-compatible JSON) and `/metrics` (Prometheus text format) with traffic
counters, online users/IPs, observatory latencies, and process RSS/VSZ memory.

## 9. Automatic Linux Zero-Copy `splice(2)`

Plain TCP VLESS relays on Linux automatically transfer data in-kernel via
`splice(2)` using a bounded 128 KiB pipe pool (`nix::fcntl::splice`, zero
`unsafe`). No configuration is required; speed limits and non-TCP transports
fall back to pooled userspace copies transparently.

## 10. Zero-Downtime Config Hot-Reload (`SIGHUP`)

On Unix systems, sending `SIGHUP` (`kill -HUP <pid>`) reloads the config files
without restarting the process or dropping active connections:
- Routing rules, outbounds, and route caches are swapped atomically.
- Policy timeouts, limits (`maxIps`, `maxConnections`, `speedLimitKbps`,
  `trafficLimitBytes`), and `maxHandshakesPerSec` are updated live.
- Inbound user lists (VLESS, VMess, Trojan, Shadowsocks, Hysteria, TUIC,
  AnyTLS) are updated in place; removed users are revoked while surviving
  sessions stay connected.
- If the updated config has syntax or validation errors, `SIGHUP` logs a
  warning and keeps the current running config intact.
