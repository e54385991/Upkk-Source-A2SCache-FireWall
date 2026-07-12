# Upkk Source Engine Firewall

[English](README.en.md) | [Simplified Chinese](README.md)

Upkk Source Engine Firewall is a Linux network protection and forwarding gateway for CS2, CS:GO, and other Source Engine servers. It uses deep packet inspection and is a high-performance Linux redesign of the earlier NDIS filter. XDP/TC eBPF identifies and handles packets as close to the NIC as possible. A C++20 daemon manages configuration, BPF map updates, statistics, active A2S probing, and the Web API, so normal traffic does not make a per-packet round trip through user space.

Protocol recognition, challenge/retry gates, layered rate limiting, temporary bans, and query caching can mitigate A2S query floods, QConnect attacks, and spoofed UDP traffic. The project also supports UDP port forwarding, local or remote backends, and centralized management of multiple public endpoints.

> [!IMPORTANT]
> This project is not a traffic-scrubbing center and cannot solve volumetric DDoS attacks that saturate the public link, carrier circuit, or upstream network. Once congestion occurs before traffic reaches the server, local XDP cannot recover that bandwidth. Use carrier scrubbing, protected IP services, Anycast/BGP scrubbing, or another upstream mitigation service for those attacks. This project aims to drop identifiable malicious packets early and reduce host/backend load; it does not promise to stop every attack.

The filtering data plane is disabled by default. After installation, verify the interface, protected ports, forwarding rules, and allowlist before enabling it in the Web UI.

## Interface Preview

### Runtime Overview

![Upkk Source Engine Firewall overview](docs/images/web-dashboard.png)

Monitor packet rate, bandwidth, allowed and blocked traffic, active bans, A2S/QConnect sources, forwarding statistics, and active policies.

### A2S Cache and Player Adjustment

![A2S cache and player adjustment](docs/images/web-a2s-cache.png)

Each public endpoint can independently configure INFO, PLAYER, and RULES caching, active backend probes, and INFO player-count adjustments. Addresses shown in documentation screenshots are reserved examples, not real servers.

## Core Features

### A2S Protection and Query Cache

- Strict recognition of `A2S_INFO`, `A2S_PLAYER`, and `A2S_RULES`, with scope-wide and per-source PPS limits, temporary bans, and endpoint-isolated state.
- Active probing of a local forwarder or remote Source backend. The daemon handles challenges and caches valid single-packet INFO, PLAYER, and RULES responses.
- XDP can answer cache hits directly, reducing query-flood load on the game process and backend network. Hard TTLs, response bandwidth budgets, and bounded probe concurrency are supported.
- Cache-only mode drops misses, expired entries, split/compressed responses, incompatible responses, and disabled query types for non-allowlisted clients instead of forwarding them to the backend.

### Player Count and Server MaxPlayers Adjustment

- Adjust the displayed player count in valid single-packet `A2S_INFO` responses with up to 16 signed percentage tiers, such as `10:+50, 30:+20`.
- Configure both a minimum and a maximum displayed player count. The result is always limited to the protocol range and the backend `MaxPlayers` value.
- Independently enable a server `MaxPlayers` override to rewrite the capacity reported by cached A2S_INFO responses. The current player count is clamped to the new `MaxPlayers` value.
- Transformation runs once before an active probe writes the response into the cache. The XDP hot path only copies the prepared response.
- The feature changes only the INFO player-count field and never fabricates an `A2S_PLAYER` list.

### QConnect and UDP Attack Mitigation

- CS2 and CS:GO QConnect recognition, retry-count gating, valid retry intervals, independent flood windows, and temporary bans.
- Challenge/retry state, temporary source trust, default-deny admission, and trust levels reduce the effectiveness of spoofed connection attempts.
- Generic packet, byte, and large-packet limits, adaptive protection, and custom port-window rules can be calculated per public endpoint, per destination port, or globally.
- IPv4/CIDR allowlists and blocklists, GeoIP2 country policies, UDP fragment handling, and bounded DPI signatures can drop, ban, or retry-gate matching traffic.

### Port Forwarding and Backend Proxying

- Up to 256 IPv4 forwarding rules. Protection, A2S caching, and forwarding share the same data path.
- `xdp_route` provides high-performance direct routing to a remote backend over a dual-interface topology.
- `tc_nat` provides stateful DNAT/SNAT for local listeners and remote backends.
- Multiple ingress interfaces, wildcard or exact bind addresses, independent frontend/backend ports, connection timeouts, and a configurable source-port pool are supported.
- An A2S active probe may query either the forwarder or the actual backend. A cache miss enters the selected forwarding path only after firewall admission.

### Operations and Observability

- Hot configuration updates, live statistics, ban removal, allowlist/blocklist management, GeoIP database updates, and module-specific rule import/export.
- Live capture of IPv4 UDP metadata and the first 128 bytes of L4 data for one selected port, useful when authoring DPI rules.
- Integrated systemd service, stale XDP cleanup after abnormal termination, API tokens, localhost-only defaults, and documented HTTPS reverse-proxy deployment.
- Fixed limits for data structures and loops. The XDP hot path has no unbounded scan and no per-packet user-space processing.

## Feature Summary

- Native XDP with automatic fallback to Generic XDP when the driver does not support native mode.
- IPv4 UDP destination-port-range filtering with up to two 802.1Q/802.1ad VLAN layers.
- Highest-priority IPv4/CIDR allowlist and ingress blocklist using BPF LPM tries.
- Strict `A2S_INFO`, `A2S_PLAYER`, `A2S_RULES`, and complete QCONNECT token recognition.
- A2S scope-wide PPS, per-source PPS, and temporary bans.
- QConnect retry gate plus independent flood windows and bans.
- `per_endpoint`, `per_port`, and `global` scopes for generic, A2S, QConnect, and adaptive statistics.
- Default isolation by `{source IPv4, destination IPv4, destination port}` with bounded fragment and ban maps.
- ABI v9 four-stage XDP tail-call data plane: ingress, generic limits, trust/failsafe, and cache/forwarding.
- Up to 64 port-rate rules with multiple ports/ranges, independent windows, drop, or temporary-ban actions.
- Kernel LRU trust levels and endpoint-isolated CS2 failsafe with separate UDP/A2S/QConnect hysteresis thresholds.
- Up to 256 forwarding rules with `xdp_route` and local/remote-compatible `tc_nat`.
- Bounded 262,144-entry LRU client state without synchronous full-map clearing.
- Page-specific Web forms use partial `PUT /api/config` updates, preventing one page from overwriting another module.
- Up to eight bounded UDP DPI rules with optional destination port, L4 length checks, exact/contains matching, `??` wildcard bytes, rate limits, and drop/ban/gate actions.
- A2S_INFO player adjustments with up to 16 tiers and minimum/maximum limits.
- GeoIP2 country allowlist/blocklist expansion into an XDP LPM trie. MMDB files are never read per packet.
- English and Chinese Web UI. Browser languages beginning with `zh` default to Chinese; all others default to English. Manual selection is stored in browser `localStorage`.

## Supported Environment

- Recommended: Ubuntu 24.04 LTS or Debian 13, with Linux 6.8 or newer.
- Minimum target kernel: Linux 6.8. Bounded cache response copying and checksums use `bpf_loop`.
- Main protection scope: IPv4 UDP ingress for Source game services.
- Not currently included: IPv6, an AF_XDP user-space slow path, and split/compressed multi-packet caching.

The daemon can actively probe `probe_ip:probe_port` on independent INFO, PLAYER, and RULES schedules, handle backend challenges, and update XDP maps. Both the cache and active-probe switches are disabled by default. In normal non-cache-only mode, misses, expiration, split packets, and incompatible responses safely use `XDP_PASS` for an existing Source service or forwarder.

WSL2 is suitable for functional verification but not PPS, latency, or zero-copy performance measurements. Measure production performance on the target physical NIC and driver.

## Architecture

```text
NIC RX
  |
  v
XDP/eBPF ingress stage
  +-- highest-priority static allowlist --> tail-call core
  +-- temporary ban/static blocklist ----> XDP_DROP
  +-- GeoIP2 LPM country policy ---------> XDP_DROP/continue
  +-- port-rate policy ------------------> XDP_DROP/temporary ban
  `-- bounded DPI rules -----------------> XDP_DROP/ban/gate/tail-call
                                               |
                                               v
XDP/eBPF core stages
  +-- unrelated traffic -----------------> XDP_PASS
  +-- allowlisted traffic ---------------> XDP_PASS / forward
  +-- blocklist/strict allowlist --------> XDP_DROP
  +-- packet/byte/large-packet limits ---> XDP_DROP/PASS
  +-- A2S/QConnect state machines --------> XDP_DROP/PASS
  +-- trust levels/CS2 failsafe ----------> XDP_DROP/PASS
  +-- valid query cache hit -------------> XDP_TX
  +-- admitted cache miss ---------------> XDP route or PASS to TC NAT
  `-- backend return --------------------> reverse NAT -> client

C++20 daemon
  +-- JSON configuration persistence
  +-- libbpf loading and hot map updates
  +-- active A2S probes/challenges/hard TTL
  +-- REST API and live statistics
  `-- static Web UI
```

## Installation

### One-line Installer (Ubuntu/Debian)

```bash
curl -fsSL https://raw.githubusercontent.com/e54385991/Upkk-Source-A2SCache-FireWall/main/scripts/quick-install.sh | sudo bash
```

The installer asks whether the Web management interface should listen publicly. Pressing Enter uses the secure default, `127.0.0.1:8787`. Use an HTTPS reverse proxy or SSH port forwarding for remote access. Only an explicit `y` selects `0.0.0.0:8787`; that mode serves plain HTTP and is not recommended for production.

The script installs dependencies, downloads the `main` branch, performs a Release build and tests, installs and starts the systemd service, and generates a new 256-bit access token. It prints the listen address, URL, token, configuration path, and service-check commands. The browser prompts for the token on the first API request and stores it only in local `localStorage`.

For unattended installation, explicitly select the listen mode:

```bash
curl -fsSL https://raw.githubusercontent.com/e54385991/Upkk-Source-A2SCache-FireWall/main/scripts/quick-install.sh \
  | sudo env LINUX_FILTER_PUBLIC_ACCESS=no bash
```

### Manual Installation

Install build dependencies:

```bash
sudo apt update
sudo apt install -y build-essential clang llvm cmake ninja-build pkg-config libbpf-dev libelf-dev zlib1g-dev bpftool libcpp-httplib-dev nlohmann-json3-dev libmaxminddb-dev libcurl4-openssl-dev
```

Build, test, install, and start:

```bash
git clone https://github.com/e54385991/Upkk-Source-A2SCache-FireWall.git
cd Upkk-Source-A2SCache-FireWall
chmod +x ./scripts/install.sh
sudo ./scripts/install.sh
```

The installer performs a Release build, runs tests, installs the systemd unit, and starts the management service. The filtering engine remains disabled by default. Reinstallation overwrites and verifies each Web asset, restarts the service, and prints the deployed `index.html` SHA256. Static responses use `no-store/no-cache/must-revalidate/max-age=0`, and HTML references versioned JS/CSS URLs.

Install without starting:

```bash
sudo ./scripts/install.sh --no-start
```

Manual build commands:

```bash
cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX=/usr
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

### Open the Web UI

The default address is:

```text
http://127.0.0.1:8787
```

It does not accept public connections. For temporary remote management:

```bash
ssh -L 8787:127.0.0.1:8787 user@server
```

Then open `http://127.0.0.1:8787` locally. Use an HTTPS reverse proxy for long-term remote management.

## First-time Setup

> [!IMPORTANT]
> **Configuring the primary interface is mandatory.** Run `ip a` on the server first and identify the main interface carrying public or game traffic, such as `eth0`, `ens3`, or `enp1s0`. Enter that exact name under Base / Port Protection -> Base Settings -> Interface. Do not use `lo`. You must also enter the actual UDP start and end ports to protect, then save the configuration. An incorrect interface or port range means XDP will not protect the real ingress traffic.
>
> On a multi-interface server, also run `ip route show default` and confirm the ingress interface from the actual network topology. After enabling the engine, return to Overview and verify `XDP firewall online`; a successful save alone does not prove that protection is active.

```bash
ip a
ip route show default
```

1. Run `ip -brief link` to identify the production interface.
2. Enter the interface and UDP port range under Base / Port Protection.
3. Add trusted management and monitoring sources to the allowlist first.
4. Configure thresholds appropriate for the server capacity.
5. Enable the filtering engine and save.
6. Confirm that the Overview page reports `XDP firewall online`.

The configuration file is `/etc/linux-filter/config.json`. Web saves use a temporary file and atomic replacement, then update BPF maps immediately without restarting the service.

## XDP Modes

- `auto`: try Native XDP first and fall back to Generic only when the driver explicitly does not support native mode.
- `native`: require driver-native XDP. Recommended for performance-focused production deployments.
- `generic`: use the kernel SKB path for broader compatibility at lower performance.

`auto` does not overwrite another XDP program already attached to the interface. The service reports an error and remains detached instead.

## PPS and Rate Calculation Scope

`rate_calculation_mode` applies consistently to adaptive protection, A2S protection, QConnect protection, and generic traffic limits:

- `per_endpoint`: separate state per destination IPv4 plus destination port. This is the default and is best for multiple public IPs or same-port instances.
- `per_port`: separate state per destination port. The same port shares a window across destination IPs; different ports are isolated.
- `global`: all globally protected ports share one machine-wide window.

Per-IP thresholds still distinguish source IPv4 within the selected scope. "Global" in `a2s_global_pps` means independent of source IP but still follows the selected endpoint/port/machine scope. Port-rate protection keeps its own exact endpoint counters and is not changed by this setting. Scope selection changes only bounded BPF map keys and adds no per-packet user-space work.

## Rule Priority

IPv4 UDP traffic in the protected destination-port range is processed in this order:

1. Static allowlist: pass immediately.
2. Existing temporary ban or static blocklist: drop.
3. GeoIP2 country policy.
4. Port-rate protection.
5. Custom DPI matching, rate limits, and action.
6. `whitelist_only` / `drop_all_udp`.
7. Generic, A2S, and QConnect limits and gates.
8. Trust-level and CS2 failsafe admission.
9. Valid cache challenge, response budget, and `XDP_TX`; cache-only misses or incompatible requests are dropped.
10. Direct `xdp_route` redirect or pass to TC for `tc_nat`.
11. Remaining traffic enters the local network stack.

A threshold of `0` disables that limit. The packet that reaches a threshold is allowed; dropping starts with the next packet.

The first protected fragmented packet records its tuple and is dropped; registered later fragments are also dropped. `drop_ipv4_fragments` additionally controls unknown later UDP fragments that cannot be associated with a protected port.

## Main Configuration Fields

| Field | Meaning |
|---|---|
| `interface` | Interface where XDP is attached |
| `xdp_mode` | `auto`, `native`, or `generic` |
| `rate_calculation_mode` | `per_endpoint`, `per_port`, or `global` |
| `port_min` / `port_max` | Protected UDP destination-port range |
| `enabled` | Global data-plane switch |
| `drop_all_udp` | Drop all UDP in the protected range except allowlisted sources |
| `whitelist_only` | Allow only allowlisted sources in the protected range |
| `a2s_global_pps` | Source-independent A2S PPS limit within the selected scope |
| `a2s_per_ip_pps` | Per-source A2S PPS limit within the selected scope |
| `qconnect_game_mode` | `cs2` or `csgo` packet recognition mode |
| `qconnect_attempts` | Retry-gate attempts dropped before admission |
| `qconnect_delay_min_ms` / `qconnect_delay_max_ms` | Valid reconnect interval; faster/slower retries reset the gate |
| `qconnect_allow_hours` | Source-IP admission TTL after passing the gate; default 6 hours |
| `qconnect_default_deny` | Reject non-QConnect UDP before a non-static source passes the gate |
| `overview_stats_enabled` | Maintain active A2S/QConnect IPs and source rankings |
| `max_packets_per_sec` | Per-source packet limit in the selected scope |
| `max_bytes_per_sec` | Per-source frame-byte limit in the selected scope |
| `max_large_packets_per_sec` | Per-source large-packet limit |
| `adaptive_protection` | Attack thresholds, hold time, and overlay restrictions |
| `port_rate_protection` | Up to 64 per-IP port/range window rules |
| `cs2_failsafe` | Trust TTLs, normal admission level, and failsafe hysteresis |
| `query_cache` | Challenge, XDP_TX, probe, TTL, budget, and endpoint settings |
| `port_forwarding` | Interfaces, source-port pool, timeouts, and forwarding rules |
| `packet_capture` | Selected-port capture and event limits |
| `dpi_protection` | DPI switch and up to eight bounded UDP rules |
| `geoip` | GeoIP2 mode, MMDB path, and country codes |

For `query_cache.endpoints`, `frontend_ip/frontend_port` is the public tuple observed at XDP ingress. `probe_ip/probe_port` is the local forwarder or remote Source backend queried by the daemon. `probe_mode` is `forwarder` or `backend`. Only unicast IPv4 addresses are accepted, and each frontend tuple must be unique.

`query_cache.enabled` controls XDP cache use. `query_cache.active_probe_enabled` independently controls active backend queries; active probing requires both switches. `max_concurrent_probes` accepts values from 1 through 64.

With `query_cache.cache_only=true`, non-allowlisted A2S requests receive a response only from a valid cache hit or challenge flow. Misses, hard-TTL expiration, incompatible responses, disabled query types, and unavailable transmission state are dropped and never forwarded. Active probes use separate daemon sockets and are unaffected. Static allowlists retain highest priority.

### Player Count Configuration

Only valid single-packet A2S_INFO is modified. If multiple tiers match, the highest threshold wins. The signed percentage is rounded, then the minimum and displayed-player cap are applied. When `server_max_players_enabled` is true, the A2S_INFO `MaxPlayers` field is rewritten to `server_max_players`; the current player count is finally clamped to `0..MaxPlayers`.

```json
"player_count_adjustment": {
  "enabled": true,
  "minimum_enabled": true,
  "minimum_players": 8,
  "maximum_enabled": true,
  "maximum_players": 64,
  "server_max_players_enabled": true,
  "server_max_players": 64,
  "tiers": [
    {"threshold": 10, "percent": 50},
    {"threshold": 30, "percent": 20}
  ]
}
```

### Adjusting Displayed Players Through the A2S Cache

Player adjustment requires active probing and a valid cached `A2S_INFO` response. First configure the correct ingress interface and protected port, enable the filtering engine, and confirm that the gateway can reach the Source backend over UDP.

1. On the **A2S Query Cache** page, enable the cache, **Allow XDP_TX replies**, and **Actively probe backend**. Keep **Client Challenge** enabled on public endpoints. Enable cache-only mode only after probes are healthy.
2. Add an endpoint. Set `Frontend IPv4/port` to the tuple seen at XDP ingress and `Probe IPv4/port` to the reachable Source service. Select `backend` for the actual game server or `forwarder` for a forwarding endpoint.
3. Enable at least `INFO`, then enable **Adjust INFO player count**. Caching `PLAYER` and `RULES` is optional and does not affect the INFO count adjustment.
4. Enable the desired minimum, displayed-player cap, or server MaxPlayers override. Tiers use `threshold:signed-percent`, for example `10:+50, 30:+20`; when the backend count is strictly greater than multiple thresholds, only the highest matching tier applies.
5. Save, select **Clear cache**, and then **Probe now**. Confirm that `INFO` is `HEALTHY` under active probe status. Probe failures usually indicate an incorrect address, blocked UDP port, or a backend that is not answering A2S.
6. Send a new external `A2S_INFO` query to verify the result. The Steam server browser may retain an older result, so allow it to refresh or verify with a separate A2S query tool.

The G3 demonstration below sets minimum players to `232`, the displayed-player cap to `233`, and server MaxPlayers to `233`, producing `232/233` in the server browser. These values are a configuration test, not recommended production settings.

![G3 virtual A2S player-count example](docs/images/G3.png)

Processing order is fixed: tier adjustment, minimum, displayed-player cap, then the effective `MaxPlayers` limit. This changes only cached `A2S_INFO` display fields. It neither adds real players nor fabricates `A2S_PLAYER` entries, so the displayed INFO count can differ from the real PLAYER list.

### Schema v3 Module Import

The Port Rate and DPI pages support JSON export, import preview, and whole-module replacement. Import changes only the selected module. After approving the preview, save the configuration to apply it. A file may contain the module itself or a wrapper:

```json
{
  "schema_version": 3,
  "module": "port_rate_protection",
  "port_rate_protection": {
    "enabled": true,
    "rules": [{
      "enabled": true,
      "name": "game ports",
      "ports": [{"from": 27015, "to": 27020}],
      "window_seconds": 2,
      "max_packets": 1200,
      "action": "ban",
      "ban_seconds": 600
    }]
  }
}
```

Enabled port rules cannot overlap. Every port and every nonzero DPI `port` must be within the global `port_min..port_max` range.

### CS2 Trust and Automatic Failsafe

The trust table is a kernel LRU map. Valid A2S promotes a source to level 1. Passing the QConnect retry gate promotes it to level 2. Only a source already at level 2 can become level 3 when a case-insensitive `STEAMID` or `steamid:` marker is found in the first 1500 bytes. Levels only increase, each level has an independent TTL, and the static allowlist remains highest priority.

`cs2_failsafe` tracks post-filter UDP, A2S, and QConnect PPS independently for each `{public destination IPv4, port}`. A nonzero entry threshold must be exceeded continuously for `enter_seconds`. Recovery requires every nonzero exit threshold to remain below its limit for `exit_seconds`. While failsafe is active, trust mode admits only level 3 in addition to the static allowlist; without trust mode, only the static allowlist is admitted. `normal_required_level` may be 1 or 2, and leaving failsafe does not bulk-demote existing sources.

The CS2 Protection page reports endpoint PPS, trigger reasons, active duration, and recovery countdown. Setting an entry/exit threshold to `0` disables that trigger.

### Custom DPI Rules

DPI matches the L4 packet for protected ports or configured forwarding ingress tuples. Offset 0 is the source port, so hex copied from Live Capture can be used directly. `match_mode=exact` requires the pattern to cover the whole L4 packet. `contains` searches the first 128 bytes. Patterns contain at most 32 bytes, and `??` matches one arbitrary byte.

```json
{
  "dpi_protection": {
    "enabled": true,
    "rules": [{
      "enabled": true,
      "name": "UDP A2S_INFO limit",
      "protocol": "udp",
      "match_mode": "contains",
      "length_op": "gt",
      "length_value": 20,
      "port": 27015,
      "pattern": "ff ff ff ff 54 53 6f 75 72 63 65 20 45 6e 67 69 6e 65 20 51 75 65 72 79 00",
      "per_ip_pps": 20,
      "global_pps": 1000,
      "action": "ban",
      "ban_seconds": 600
    }]
  }
}
```

`length_op` is `any`, `eq`, `lt`, or `gt`. If both rate limits are zero, the action runs on the first match; otherwise it runs when either configured threshold is exceeded. `action` is `drop`, `ban`, or `gate`. Rule count, anchor checks, and contains scans are fixed and bounded.

### GeoIP2 Database

The project uses `Country.mmdb` from [Loyalsoldier/geoip](https://github.com/Loyalsoldier/geoip/releases). The installer creates:

```text
/var/lib/linux-filter/geoip2/Country.mmdb
```

The Web UI can download or update the database. The backend permits only `https://github.com/Loyalsoldier/geoip/releases/latest/download/Country.mmdb` and writes only under `/var/lib/linux-filter/geoip2/`. Downloads are limited to 128 MiB, validated through libmaxminddb, and atomically replaced. Other local absolute paths may be configured, but online writes are disabled for custom directories.

The daemon reads MMDB only during download and configuration application, merges adjacent IPv4 prefixes for selected countries, and writes them into a BPF LPM trie. The data plane never calls libmaxminddb or reads disk; enabled GeoIP adds one kernel LPM lookup per IPv4 UDP packet.

Priority is fixed: static allowlist, temporary/static blocklist, GeoIP country decision, then DPI/A2S/QConnect/generic limits/cache/forwarding. A country allowlist never overrides an IP ban, and a country blocklist never blocks an explicit static allowlist.

### XDP/TC Port Forwarding

`port_forwarding.enabled` is a module switch; the global `enabled` still controls data-plane loading. Every rule selects a data plane:

- `xdp_route`: highest-performance dual-interface path to a remote backend. Requires `ip_forward=1`, valid routes/neighbors, and a return interface.
- `tc_nat`: after XDP protection and caching, TC ingress/egress performs stateful DNAT/SNAT for local listeners or remote backends. It uses fixed handles/priorities and does not remove existing qdiscs or filters.

Old configurations without `dataplane` migrate to `xdp_route`. New Web rules default to `tc_nat`. A protected UDP bind port gets a direct cache response on hits; misses enter forwarding only after admission.

```json
{
  "port_forwarding": {
    "enabled": true,
    "interfaces": ["eth1"],
    "source_port_min": 40000,
    "source_port_max": 60999,
    "allocation_attempts": 8,
    "udp_timeout_seconds": 120,
    "rules": [{
      "enabled": true,
      "protocol": "udp",
      "dataplane": "xdp_route",
      "bind_ip": "74.91.124.21",
      "bind_port": 27015,
      "backend_ip": "192.168.50.121",
      "backend_port": 27015
    }]
  }
}
```

`bind_ip` may be the actual ingress destination IPv4 or wildcard `0.0.0.0`; exact rules win. XDP/TC creates no socket, so `ss` and `netstat` show only real local backend listeners. A `tc_nat` backend at `127.0.0.1` requires `route_localnet` on the ingress interface:

```bash
sudo sysctl -w net.ipv4.conf.eth0.route_localnet=1
sudo sysctl -w net.ipv4.ip_forward=1
```

The forwarding page reports installed rules, active connections, FIB/TC attachment, and `route_localnet` warnings. Source-port pools should be substantially larger than expected concurrent connections. Port exhaustion and FIB failure fail closed and increment diagnostics.

If NAT before this host has already changed the destination address, configure `frontend_ip` with the address actually observed at XDP ingress. Confirm with `tcpdump -ni <interface> udp port 27015`.

## Remote Web Management

The service listens only on `127.0.0.1:8787` by default. Expose it through an HTTPS reverse proxy instead of changing Linux Filter to `0.0.0.0`:

```nginx
server {
    listen 443 ssl;
    server_name filter.example.com;

    ssl_certificate     /etc/letsencrypt/live/filter.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/filter.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

A reverse proxy does not replace the API token. The browser still prompts for the generated token on its first API request. Restrict management ingress with the host firewall as well.

If direct remote listening is unavoidable, edit `/etc/linux-filter/linux-filter.env`:

```ini
LINUX_FILTER_LISTEN=0.0.0.0
LINUX_FILTER_PORT=8787
LINUX_FILTER_API_TOKEN=replace-with-a-long-random-string
```

Then restart:

```bash
sudo systemctl restart linux-filter
```

The service refuses to start on a non-loopback address without a token. Direct `0.0.0.0` mode is plain HTTP and exposes the Bearer token in clear text; use it only on a trusted isolated network with firewall restrictions.

## API

```text
GET    /api/health
GET    /api/config
PUT    /api/config
GET    /api/stats
GET    /api/cache/status
POST   /api/cache/refresh
DELETE /api/cache
GET    /api/geoip/status
POST   /api/geoip/download
GET    /api/capture/events?after=0&limit=200
DELETE /api/capture/events
GET    /api/qconnect/allowlist
DELETE /api/qconnect/allowlist?ip=198.51.100.10
DELETE /api/qconnect/allowlist
GET    /api/bans
DELETE /api/bans?ip=198.51.100.10
DELETE /api/bans
GET    /api/lists?kind=whitelist|blacklist
POST   /api/lists             {"kind":"blacklist","cidr":"203.0.113.0/24"}
DELETE /api/lists?kind=blacklist&cidr=203.0.113.0%2F24
```

Remote request example:

```bash
curl -H "Authorization: Bearer $LINUX_FILTER_API_TOKEN" \
  http://127.0.0.1:8787/api/stats
```

## Live Capture

Select one port and start/stop capture from the Live Capture page. XDP submits a fixed 168-byte event to a 1 MiB ring buffer only when the UDP source or destination port matches; it never copies the full packet or all traffic into user space. Events contain timestamp, ingress ifindex, source/destination IPv4 and ports, frame/L4/payload lengths, and the first 128 bytes beginning at the L4 header.

The Web UI supports Hex/String display, content/IP/port/length search, and copying in the active mode. The daemon queue is bounded from 100 to 5000 events, and the UI polls incrementally every 500 ms. Disable capture after production troubleshooting to keep hot-path overhead minimal.

## Runtime Checks

```bash
systemctl status linux-filter
journalctl -u linux-filter -f
sudo bash -c '. /etc/linux-filter/linux-filter.env; curl -H "Authorization: Bearer ${LINUX_FILTER_API_TOKEN:-}" http://127.0.0.1:8787/api/stats'
sudo bpftool net show dev eth0
ip -details link show dev eth0
```

Native mode normally appears as `xdp`; Generic mode appears as `xdpgeneric`.

## Stop, Detach, and Uninstall

A normal service stop safely detaches the XDP program it attached:

```bash
sudo systemctl stop linux-filter
```

After `SIGKILL`, systemd `ExecStopPost` removes a stale attachment by program name and interface. Manual detach is also available:

```bash
sudo /usr/sbin/linux-filterd \
  --config /etc/linux-filter/config.json \
  --detach
```

This removes only a program named `filter_xdp`; it does not remove unrelated XDP programs.

Uninstall while retaining configuration:

```bash
sudo /usr/libexec/linux-filter/uninstall.sh
```

Purge configuration as well:

```bash
sudo /usr/libexec/linux-filter/uninstall.sh --purge
```

## Performance Guidance

- Use a NIC and driver with Native XDP support and explicitly select `native` in production.
- Measure Mpps, loss, CPU, and p99/p999 latency with realistic replay traffic. Do not use WSL results as production evidence.
- Aggregate allowlist/blocklist entries as CIDRs to reduce trie entries.
- The default rate key is `{source IPv4, destination IPv4, destination port}`; `per_port` and `global` deliberately collapse destination fields.
- Web polling, logs, and statistics do not participate in per-packet decisions.
- Add an AF_XDP slow path only for traffic that genuinely needs complex application-layer processing; do not send every packet to user space by default.

## Design Source and License Note

The rule/connection/reverse-port map layering is informed by the high-performance XDP NAT architecture in [gamemann/XDP-Proxy](https://github.com/gamemann/XDP-Proxy), which is MIT licensed. This project integrates forwarding into one filtering data path so UDP must pass firewall and cache policies first, and adds shared multi-interface state, Web configuration, generation invalidation, and statistics.
