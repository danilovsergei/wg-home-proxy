# wg-home-proxy

`wg-home-proxy` is a Docker Compose stack that pairs a WireGuard server (`linuxserver/wireguard`) with a small Go transparent proxy sidecar (`vpn-pool-proxy`). It gives remote devices access to your home LAN and optionally routes their internet TCP traffic through one or more upstream HTTP, HTTPS, or SOCKS5 proxies.

I built it because I needed two things from one home VPN: direct access to local services without bouncing regular internet traffic through a slow remote proxy, and a quick way to flip specific apps (or specific peers) through an upstream proxy when needed.

<p>
  <img src="docs/images/how-it-works.png" alt="How wg-home-proxy routes HomeLAN traffic to local services and Proxy Mode traffic through an HTTPS or SOCKS5 proxy" width="760" />
</p>

## Routing modes

The same server stack supports three setups without rebuilding containers:

- **Two phone profiles (`wg-tunnel` / WireGuard app):** Use one peer key with two profiles on the same phone (Android only keeps one VPN active at a time).
  - `HomeLAN`: set `AllowedIPs = 192.168.1.0/24, 10.13.13.0/24` (matching your `LAN_SUBNET` and `INTERNAL_SUBNET`), leave DNS blank, and set `PersistentKeepalive = 25`. Home LAN requests enter the tunnel while all other internet traffic goes straight over Wi-Fi or cellular.
  - `Proxy Mode`: set `AllowedIPs = 0.0.0.0/0, ::/0`, `DNS = 1.1.1.1`, and put only the apps you want proxied in split-tunneling. Home LAN requests still bypass the upstream proxy on the server.
- **Per-peer server routing (`PROXY_PEERS`):** Set `PROXY_PEERS=10.13.13.3/32` in `.env` so only listed peers have their internet TCP redirected through `:9999` (and non-LAN UDP `443`/`80` rejected so QUIC falls back to TCP). Other peers exit straight through your home ISP.
- **Direct-only VPN (`PROXY_ENABLED=false`):** Disables transparent proxying and QUIC/IPv6 rejection. The proxy sidecar enters standby mode and waits for a signal instead of restart-looping.

## How it works

1. `scripts/iptables.sh` is mounted into `wireguard` at `/etc/cont-init.d/99-rules.sh` and runs on container startup. In `nat PREROUTING`, traffic to `LAN_SUBNET`, `INTERNAL_SUBNET`, and TCP port `9999` matches `-j RETURN` first, so home LAN and internal tunnel traffic always bypass the proxy and cannot trigger self-redirect loops.
2. When `DNS_REDIRECT=true`, `wg0` UDP and TCP port `53` are redirected to the built-in CoreDNS instance inside `wireguard` using `coredns/Corefile` (`cache 300`, forwarding to `1.1.1.1` and `8.8.8.8`, returning empty `NOERROR` responses for `AAAA` queries).
3. When `PROXY_ENABLED=true`, remaining `wg0` TCP traffic (all peers, or only `PROXY_PEERS`) is redirected to `:9999`, where `vpn-pool-proxy` shares `wireguard`'s network namespace.
4. `vpn-pool-proxy` reads the original destination with Linux `SO_ORIGINAL_DST`, checks out a pre-warmed upstream connection, performs the HTTP `CONNECT` or SOCKS5 handshake, and relays traffic bidirectionally using 32 KB pooled buffers.
5. Each healthy upstream keeps `PROXY_POOL_PER_IP` pre-warmed outer connections (with a 128-entry LRU TLS session cache for burst dials) and prunes idle sockets older than `PROXY_MAX_AGE`. It probes `PROXY_CHECK_TARGET` every `PROXY_CHECK_INTERVAL`, and retries once via the next pooled socket or a fresh dial if a pooled connection goes stale before the handshake completes.

Pre-warming matters for high-RTT HTTPS proxies because it removes the outer TCP and TLS handshake from each new client connection.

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

3. Build and start the stack:

   ```sh
   docker compose up -d --build
   ```

4. Check tunnel status, proxy health checks, and export a peer QR code:

   ```sh
   docker exec wireguard wg show
   docker logs --tail 30 wg-pool-proxy
   docker exec wireguard /app/show-peer phone
   ```

If your host only has standalone `docker-compose` installed, replace `docker compose` with `docker-compose`.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `PUID` / `PGID` | `1000` | UID/GID used by `linuxserver/wireguard` for files in `./config`. |
| `TZ` | `Etc/UTC` | Container timezone. |
| `SERVERURL` | `vpn.example.com` | Public hostname or IP written into generated peer configs. |
| `SERVERPORT` | `51820` | Host UDP port forwarded to `51820/udp` inside `wireguard`. |
| `PEERS` | `phone,laptop` | Comma-separated WireGuard peer names. |
| `PEERDNS` | `1.1.1.1` | DNS server written into generated peer configs. |
| `INTERNAL_SUBNET` | `10.13.13.0` | WireGuard tunnel subnet (bypassed from `:9999` redirection). |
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

## Running tests

```sh
cd proxy
go vet ./...
go test -race -v ./...
```

The unit tests cover URL parsing and error redaction, HTTP/HTTPS `CONNECT` and SOCKS5 handshakes (including RFC 1929 auth, TLS, header limits, and CRLF checks), pool pre-warming/refill, idle expiration pruning, single retry on stale pooled sockets, and failover away from an unhealthy upstream.

## Limitations and trade-offs

- HTTP/HTTPS `CONNECT` and SOCKS5 only proxy TCP. When `PROXY_ENABLED=true`, `scripts/iptables.sh` rejects non-LAN UDP `443` and `80` (QUIC) for proxied peers so clients fall back to TCP.
- When `PROXY_ENABLED=true` and `PROXY_PEERS` is empty, `ip6tables` rejects forwarded IPv6 traffic from `wg0` (skipped if `ip6tables` is unavailable on the host). When `PROXY_PEERS` is set, `ip6tables` rejection is skipped so direct peers keep IPv6.
- `coredns/Corefile` returns empty `NOERROR` responses for `AAAA` queries whenever `DNS_REDIRECT=true`, affecting all `wg0` peers even under selective `PROXY_PEERS`. Set `DNS_REDIRECT=false` or edit `coredns/Corefile` if direct peers need IPv6 DNS.
- Leaving `PROXY_UPSTREAMS` empty while `PROXY_ENABLED=true` puts `vpn-pool-proxy` in standby while `iptables` still redirects TCP to `:9999`, which drops proxied TCP traffic.
- Transparent redirection is Linux-only because it relies on `iptables` `REDIRECT` and `SO_ORIGINAL_DST` (`proxy/redir_linux.go`).
- `PROXY_POOL_PER_IP` pools per configured URL entry in `PROXY_UPSTREAMS`, not per resolved DNS A record, and TLS certificate verification always uses the container's system CAs.
- End-to-end encrypted HTTPS/HTTP2 connections cannot be split across multiple upstream proxies without breaking TLS. If an upstream proxy caps throughput per TCP socket, single multiplexed HTTP/2 transfers remain limited by that cap.
- Because `proxy` uses `network_mode: service:wireguard`, recreating or restarting `wireguard` alone orphans `wg-pool-proxy`'s network namespace. Run `docker compose up -d --force-recreate proxy` afterward.
- `coredns/Corefile` is mounted read-only over `/config/coredns/Corefile`, so editing it inside `./config/` will not take effect; edit `coredns/Corefile` and restart `wireguard`.
