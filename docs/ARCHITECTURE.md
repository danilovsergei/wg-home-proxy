# Architecture and tests

This document covers how `wg-home-proxy` handles packets inside the `wireguard` container and how to verify changes locally.

## How it works

1. `scripts/iptables.sh` is mounted into `wireguard` at `/etc/cont-init.d/99-rules.sh` and runs on container startup. In `nat PREROUTING`, traffic to `LAN_SUBNET`, `INTERNAL_SUBNET`, and TCP port `9999` matches `-j RETURN` first, so home LAN and internal tunnel traffic bypass the proxy and cannot trigger self-redirect loops.
2. When `DNS_REDIRECT=true`, `wg0` UDP and TCP port `53` are redirected to the built-in CoreDNS instance inside `wireguard` using `coredns/Corefile` (`cache 300`, forwarding to `1.1.1.1` and `8.8.8.8`, returning empty `NOERROR` responses for `AAAA` queries).
3. When `PROXY_ENABLED=true`, remaining `wg0` TCP traffic (all peers, or only `PROXY_PEERS`) is redirected to `:9999`, where `vpn-pool-proxy` shares `wireguard`'s network namespace. For those same sources, non-LAN UDP `443` and `80` (QUIC) are rejected with `icmp-port-unreachable` so clients fall back to TCP.
4. `vpn-pool-proxy` reads the original destination with Linux `SO_ORIGINAL_DST` (`proxy/redir_linux.go`), checks out a pre-warmed upstream connection (or dials a fresh one on a pool miss), performs the HTTP `CONNECT` or SOCKS5 handshake, and relays traffic bidirectionally using 32 KB pooled buffers. Half-closed connections get a 30-second read drain deadline so stalled peers do not leak goroutines or file descriptors.
5. Each healthy upstream keeps `PROXY_POOL_PER_IP` pre-warmed outer connections and prunes idle sockets older than `PROXY_MAX_AGE`; burst dials share a 128-entry LRU TLS session cache. It probes `PROXY_CHECK_TARGET` every `PROXY_CHECK_INTERVAL`, and retries once via the next pooled socket or a fresh dial if a pooled connection goes stale before the handshake completes.

Pre-warming matters for high-RTT HTTPS proxies because it removes the outer TCP and TLS handshake from each new client connection.

## Running tests and checks

Run the Go checks and unit tests from `proxy/`:

```sh
cd proxy
go vet ./...
go test -race -v ./...
```

The unit tests cover URL parsing and error redaction, HTTP/HTTPS `CONNECT` and SOCKS5 handshakes (including RFC 1929 auth, TLS, header limits, and CRLF checks), pool pre-warming and refill, idle expiration pruning, single retry on stale pooled sockets, and failover away from an unhealthy upstream.

To validate the shell rules, image build, and Compose config from the repo root:

```sh
sh -n scripts/iptables.sh
docker build -t wg-home-proxy:test .
docker compose --env-file .env.example config
```
