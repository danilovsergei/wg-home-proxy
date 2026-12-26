#!/bin/sh
set -eu

LAN_SUBNET="${LAN_SUBNET:-192.168.1.0/24}"
INTERNAL_SUBNET="${INTERNAL_SUBNET:-10.13.13.0}"
DNS_REDIRECT="${DNS_REDIRECT:-true}"
PROXY_ENABLED="${PROXY_ENABLED:-true}"
PROXY_PEERS="${PROXY_PEERS:-}"

case "$INTERNAL_SUBNET" in
    */*) INTERNAL_CIDR="$INTERNAL_SUBNET" ;;
    *) INTERNAL_CIDR="${INTERNAL_SUBNET}/24" ;;
esac

is_ipv4_cidr() {
    case "$1" in
        *[!0-9./]*|"") return 1 ;;
    esac
    echo "$1" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$'
}

apply_proxy_rules_for_source() {
    if [ -n "${1:-}" ]; then
        set -- -s "$1"
    else
        set --
    fi
    # Reject QUIC (UDP 443 and 80) for non-LAN, non-tunnel destinations so clients fall back to TCP.
    iptables -A FORWARD -i wg0 "$@" ! -d "$LAN_SUBNET" -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable
    iptables -A FORWARD -i wg0 "$@" ! -d "$LAN_SUBNET" -p udp --dport 80 -j REJECT --reject-with icmp-port-unreachable
    # Redirect remaining TCP traffic to transparent pooling proxy (:9999).
    iptables -t nat -A PREROUTING -i wg0 "$@" -p tcp -j REDIRECT --to-port 9999
}

echo "Applying wg-home-proxy iptables rules (LAN=$LAN_SUBNET INTERNAL=$INTERNAL_CIDR DNS_REDIRECT=$DNS_REDIRECT PROXY_ENABLED=$PROXY_ENABLED PROXY_PEERS=${PROXY_PEERS:-all})..."
sysctl -w net.ipv4.ip_forward=1

# NAT PREROUTING bypasses (always before DNS/proxy redirects):
# 1. Home LAN bypasses the upstream proxy.
iptables -t nat -A PREROUTING -i wg0 -d "$LAN_SUBNET" -j RETURN
# 2. WireGuard internal subnet and proxy listen port bypass redirection to prevent self-redirect loops.
iptables -t nat -A PREROUTING -i wg0 -d "$INTERNAL_CIDR" -j RETURN
iptables -t nat -A PREROUTING -i wg0 -p tcp --dport 9999 -j RETURN

# Optional: redirect wg0 DNS to local caching CoreDNS (:53).
if [ "$DNS_REDIRECT" = "true" ]; then
    iptables -t nat -A PREROUTING -i wg0 -p udp --dport 53 -j REDIRECT --to-port 53
    iptables -t nat -A PREROUTING -i wg0 -p tcp --dport 53 -j REDIRECT --to-port 53
fi

if [ "$PROXY_ENABLED" = "true" ]; then
    if [ -n "$PROXY_PEERS" ]; then
        OLD_IFS="$IFS"
        IFS=","
        for raw_cidr in $PROXY_PEERS; do
            cidr="$(printf '%s\n' "$raw_cidr" | tr -d '[:space:]')"
            [ -z "$cidr" ] && continue
            if ! is_ipv4_cidr "$cidr"; then
                echo "ERROR: invalid IPv4 CIDR in PROXY_PEERS: $cidr" >&2
                exit 1
            fi
            apply_proxy_rules_for_source "$cidr"
        done
        IFS="$OLD_IFS"
    else
        apply_proxy_rules_for_source ""
        # Reject IPv6 forwarded traffic cleanly when proxying all peers (fail fast instead of blackholing).
        if command -v ip6tables >/dev/null 2>&1; then
            ip6tables -A FORWARD -i wg0 -j REJECT --reject-with icmp6-adm-prohibited || echo "Warning: ip6tables rule failed; skipping IPv6 reject" >&2
        fi
    fi
fi

# Allow DNS, ICMP, LAN, and forwarded traffic from wg0.
iptables -A FORWARD -i wg0 -j ACCEPT

# Clamp TCP MSS to PMTU to avoid fragmentation drops over WireGuard.
iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu

# Masquerade outbound traffic.
iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
