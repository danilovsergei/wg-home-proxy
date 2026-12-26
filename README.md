# wg-home-proxy

`wg-home-proxy` is a Docker Compose stack that pairs a WireGuard server (`linuxserver/wireguard`) with a small Go transparent proxy sidecar (`vpn-pool-proxy`). It gives remote devices access to your home LAN and optionally routes their internet TCP traffic through one or more upstream HTTP, HTTPS, or SOCKS5 proxies.

I built it because I needed two things from one home VPN: direct access to local services without bouncing regular internet traffic through a slow remote proxy, and a quick way to flip specific apps (or specific peers) through an upstream proxy when needed.

<p>
  <img src="docs/images/how-it-works.png" alt="How wg-home-proxy routes HomeLAN traffic to local services and Proxy Mode traffic through an HTTPS or SOCKS5 proxy" width="760" />
</p>

## Features

- Your home LAN (`LAN_SUBNET`) always bypasses the upstream proxy, so local services stay reachable even in proxy mode.
- Keeps a pre-warmed pool of outer connections per healthy configured upstream (`PROXY_POOL_PER_IP`) plus a shared 128-entry LRU TLS session cache for burst dials. Unlike `glider`, new client connections skip a fresh outer TCP and TLS handshake.
- Checks upstream health on a schedule (`PROXY_CHECK_INTERVAL`), routes around unhealthy upstream entries automatically, and retries once via the next pooled socket or a fresh dial if a pooled connection goes stale.
- Optionally redirects DNS to local caching CoreDNS (`DNS_REDIRECT=true`, forwarding to `1.1.1.1` and `8.8.8.8` with empty `AAAA` replies) and rejects non-LAN UDP `443`/`80` for proxied peers so QUIC falls back to TCP right away.
- Supports direct home VPN, per-peer proxying, or two-profile phone switching (see [Routing modes](#routing-modes)), and accepts HTTP, HTTPS (`CONNECT`), and SOCKS5 upstreams (see [Upstream proxy formats](#upstream-proxy-formats)).
- `vpn-pool-proxy` compiles to a single static Go binary (stdlib only) and runs as a read-only, non-root `alpine:3.20` sidecar with all Linux capabilities dropped and `no-new-privileges` set.

### Benchmark vs. glider

Measured on a home Linux server talking to a TLS 1.2 HTTPS `CONNECT` proxy (~163 ms ping RTT, `PROXY_POOL_PER_IP=5`) with all traffic going through the VPN and no domain bypass rules.

Cold HTTPS requests to unrelated sites (from the home server, cold `glider`-style dial vs. a pre-warmed `vpn-pool-proxy` pool hit):

| Site | Cold dial (`glider`-style) | `vpn-pool-proxy` (pool hit) | Change |
| --- | ---: | ---: | ---: |
| `www.google.com` | `1,052 ms` | `523 ms` | `-50%` |
| `www.youtube.com` | `1,106 ms` | `545 ms` | `-51%` |
| `1.1.1.1` | `1,146 ms` | `585 ms` | `-49%` |
| `api.github.com` | `1,536 ms` | `956 ms` | `-38%` |

End-to-end from an Android phone over WireGuard (6 parallel requests, 100% through VPN; 3 runs on `vpn-pool-proxy`):

| Workload | Original `glider` | `vpn-pool-proxy` + CoreDNS |
| --- | ---: | ---: |
| DNS lookup *(CoreDNS UDP vs. proxied TCP)* | `87 ms` (`907 ms` when `glider` proxied DNS over TCP) | `26–58 ms` uncached (`11 ms` cached) |
| 6 parallel small images (`dart:io`, cold) | `1,389 ms` | `847–944 ms` |
| 6 parallel HD images (`dart:io`, ~850 KB total) | `3,761 ms` (2 upstream resets) | `1,569–1,999 ms` (`0` resets) |
| 6 parallel small images (`cronet_http`, cold) | `1,635–1,698 ms` | `1,143–1,483 ms` |

These gains cover DNS (from local CoreDNS forwarding directly over UDP), new connection setup, and parallel requests. Single-connection bulk downloads remain bounded by the upstream proxy's per-connection bandwidth cap (~200–335 KB/s in my test); in the `cronet_http` 6-HD-image single-socket test, total time was `2,956–3,035 ms` vs. `2,028 ms` in the earlier `glider` run.

## Routing modes

The same server stack supports three setups without rebuilding containers:

- Two profiles on one phone can share a single peer key because Android keeps only one VPN active at a time:
  - `HomeLAN`: set `AllowedIPs = 192.168.1.0/24, 10.13.13.0/24` (matching `LAN_SUBNET` and `INTERNAL_SUBNET`), leave DNS blank, and set `PersistentKeepalive = 25`. LAN traffic uses the tunnel; everything else stays on Wi-Fi or cellular.
  - `Proxy Mode`: set `AllowedIPs = 0.0.0.0/0, ::/0`, `DNS = 1.1.1.1`, and split-tunnel only the apps you want proxied. Home LAN traffic still bypasses the upstream proxy on the server.
- Set `PROXY_PEERS=10.13.13.3/32` in `.env` to redirect only specific peers through `:9999` (and reject their non-LAN UDP `443`/`80` so QUIC falls back to TCP). Other peers exit through your home ISP.
- Set `PROXY_ENABLED=false` for a direct-only VPN with no transparent proxying or QUIC/IPv6 rejection. The proxy sidecar enters standby and waits for a signal instead of restart-looping.

Packet flow internals, pooling behavior, and test commands are documented in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Upstream proxy formats

Set `PROXY_UPSTREAMS` to a comma-separated list of URLs:

- `https://host:port` or `tls+http://host:port` (HTTPS `CONNECT` proxy, default port `443`)
- `http://host:port` (plain HTTP `CONNECT` proxy, default port `80`)
- `socks5://host:port` (SOCKS5 proxy, default port `1080`)
- `tls+socks5://host:port` (SOCKS5 over TLS, default port `1080`)

Add `?sni=proxy.example.com` when connecting by IP to a TLS proxy whose certificate expects a hostname. Inline `user:pass@` credentials in a URL override `PROXY_AUTH_FILE` for that entry; otherwise `vpn-pool-proxy` reads default `user:pass` credentials from `PROXY_AUTH_FILE`. Logged upstream URLs and startup parse errors redact credentials.

## Quick start

1. Copy the environment file and edit at least `SERVERURL`, `LAN_SUBNET`, and `PROXY_UPSTREAMS`:

   ```sh
   cp .env.example .env
   ```

2. If your upstreams use shared credentials instead of inline URL auth, create `secrets/proxy-auth.txt` with `username:password` (readable by container UID `1000`; use `sudo chown` if your user is not UID `1000`):

   ```sh
   cp secrets/proxy-auth.txt.example secrets/proxy-auth.txt
   chmod 600 secrets/proxy-auth.txt
   chown 1000:1000 secrets/proxy-auth.txt
   ```

3. Start the stack (pulls the prebuilt multi-arch `ghcr.io/danilovsergei/wg-home-proxy:latest` image for `linux/amd64` and `linux/arm64`):

   ```sh
   docker compose up -d
   ```

   To build the proxy image locally from source instead, run `docker compose up -d --build`.

4. Check tunnel status, proxy health checks, and export a peer QR code:

   ```sh
   docker exec wireguard wg show
   docker logs --tail 30 wg-pool-proxy
   docker exec wireguard /app/show-peer phone
   ```

If your host only has standalone `docker-compose` installed, replace `docker compose` with `docker-compose`.

## Adding a new VPN client

Each phone or laptop needs its own name in `PEERS` (two devices sharing one key will keep disconnecting each other).

1. Add the new name to `PEERS=` in `.env` (for example, `PEERS=phone,laptop,phone2`).
2. Restart the stack so `wireguard` creates the new client config and `proxy` stays connected to it:

   ```sh
   docker compose up -d
   docker compose up -d --force-recreate proxy
   ```

3. Print the QR code and scan it in the WireGuard app on your new device:

   ```sh
   docker exec wireguard /app/show-peer phone2
   ```

   You can also grab the config file directly at `./config/peer_phone2/peer_phone2.conf`. On phones, add `PersistentKeepalive = 25` under `[Peer]` to keep the connection steady on mobile networks.

No proxy changes are needed by default. If you use `PROXY_PEERS` to proxy only certain devices, check the new device's IP with `docker exec wireguard wg show`, add it to `PROXY_PEERS` in `.env` if you want it proxied (for example, `10.13.13.4/32`), and run `docker compose up -d --force-recreate wireguard proxy`.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `PUID` / `PGID` | `1000` | UID/GID used by `linuxserver/wireguard` for files in `./config`. |
| `TZ` | `Etc/UTC` | Container timezone. |
| `SERVERURL` | `vpn.example.com` | Public hostname or IP written into generated peer configs. |
| `SERVERPORT` | `51820` | Host UDP port forwarded to `51820/udp` inside `wireguard`. |
| `PEERS` | `phone,laptop` | Comma-separated WireGuard peer names. |
| `PEERDNS` | `1.1.1.1` | DNS server written into generated peer configs. |
| `INTERNAL_SUBNET` | `10.13.13.0` | WireGuard tunnel subnet (bypassed via `RETURN` before DNS/proxy rules). |
| `WG_MTU` | `1420` | MTU for `wg0`. |
| `LAN_SUBNET` | `192.168.1.0/24` | Home subnet bypassed via `RETURN` before DNS/proxy rules. |
| `DNS_REDIRECT` | `true` | Redirect `wg0` port `53` (UDP/TCP) to local CoreDNS. |
| `PROXY_ENABLED` | `true` | Enable `:9999` TCP redirection and QUIC rejection (plus IPv6 reject when `PROXY_PEERS` is blank). |
| `PROXY_PEERS` | *(empty)* | Blank proxies all peers; comma-separated IPv4 CIDRs proxy only those peers. |
| `PROXY_UPSTREAMS` | *(empty in compose; example in `.env.example`)* | Comma-separated upstream proxy URLs. |
| `PROXY_AUTH_FILE` | `/etc/proxy/proxy-auth.txt` *(compose; `""` standalone)* | Optional file containing default `user:pass` credentials. |
| `PROXY_POOL_PER_IP` | `5` | Pre-warmed outer connections kept per healthy upstream (`0` disables pooling). |
| `PROXY_MAX_AGE` | `40s` | Maximum idle age before a pooled connection is closed and replaced. |
| `PROXY_CHECK_INTERVAL` | `30s` | Interval between upstream health probes. |
| `PROXY_CHECK_TARGET` | `1.1.1.1:443` | Destination `host:port` used for upstream health probes. |
| `PROXY_VERBOSE` | `false` | Log per-connection routing, pool hit/miss, and connect time. |

The `vpn-pool-proxy` binary also accepts matching CLI flags (`-listen`, `-upstreams`, `-auth-file`, `-pool-per-ip`, `-max-age`, `-check-interval`, `-check-target`, `-verbose`).

## Limitations and trade-offs

- HTTP/HTTPS `CONNECT` and SOCKS5 only proxy TCP. When `PROXY_ENABLED=true`, `scripts/iptables.sh` rejects non-LAN UDP `443` and `80` (QUIC) for proxied peers so clients fall back to TCP.
- When `PROXY_ENABLED=true` and `PROXY_PEERS` is empty, `ip6tables` rejects forwarded IPv6 traffic from `wg0` (skipped if `ip6tables` is missing in the container or fails to add the rule, such as when host IPv6 is disabled). When `PROXY_PEERS` is set, `ip6tables` rejection is skipped so direct peers keep IPv6.
- `coredns/Corefile` returns empty `NOERROR` responses for `AAAA` queries whenever `DNS_REDIRECT=true`, affecting all `wg0` peers even under selective `PROXY_PEERS` or `PROXY_ENABLED=false`. Set `DNS_REDIRECT=false` or edit `coredns/Corefile` if direct peers need IPv6 DNS.
- Leaving `PROXY_UPSTREAMS` empty while `PROXY_ENABLED=true` puts `vpn-pool-proxy` in standby while `iptables` still redirects TCP to `:9999`, which refuses proxied TCP traffic (nothing is listening on `:9999`).
- Transparent redirection is Linux-only and IPv4-only (`SO_ORIGINAL_DST` in `proxy/redir_linux.go` has `//go:build linux` with no non-Linux stub).
- `PROXY_POOL_PER_IP` pools per configured URL entry in `PROXY_UPSTREAMS`, not per resolved DNS A record, and TLS certificate verification always uses the container's system CAs.
- End-to-end encrypted HTTPS/HTTP2 connections cannot be split across multiple upstream proxies without breaking TLS. If an upstream proxy caps throughput per TCP socket, single multiplexed HTTP/2 transfers remain limited by that cap.
- Because `proxy` uses `network_mode: service:wireguard`, recreating or restarting `wireguard` alone orphans `wg-pool-proxy`'s network namespace. Run `docker compose up -d --force-recreate proxy` afterward.
- `coredns/Corefile` is mounted read-only over `/config/coredns/Corefile`, so editing it inside `./config/` will not take effect; edit `coredns/Corefile` and restart `wireguard`.
