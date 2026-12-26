FROM golang:1.22-alpine AS build
WORKDIR /src
COPY proxy/go.mod ./
COPY proxy/*.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/vpn-pool-proxy .

FROM alpine:3.20
LABEL org.opencontainers.image.source="https://github.com/danilovsergei/wg-home-proxy"
LABEL org.opencontainers.image.description="WireGuard home VPN sidecar proxy with pre-warmed HTTP/HTTPS/SOCKS5 connection pooling"
RUN apk add --no-cache ca-certificates
COPY --from=build /out/vpn-pool-proxy /usr/local/bin/vpn-pool-proxy
USER 1000:1000
ENTRYPOINT ["/usr/local/bin/vpn-pool-proxy"]
