#!/usr/bin/env bash
# Default-deny outbound firewall for the blackbox dev container.
#
# Adapted from Anthropic's reference init-firewall.sh, made stricter:
#   - no outbound SSH (TCP 22) to arbitrary hosts; git uses HTTPS
#   - no blanket access to the host's /24 network
#   - allowlisted hosts are reachable on TCP 443/80 only
#   - DNS only to the container's configured resolver(s)
#   - IPv6 is default-deny too
#
# Usage:
#   init-firewall.sh            apply the full ruleset (run as root at start)
#   init-firewall.sh --refresh  re-resolve the allowlist and ADD new IPs only
#
# Known limitations: DNS-based allowlisting can't follow CDN IP changes in
# real time (hence --refresh every 10 min), and data could in principle be
# smuggled out through DNS queries to the resolver.

set -euo pipefail
IFS=$'\n\t'

ALLOWLIST=/etc/blackbox-firewall/allowlist.txt
SET=allowed-domains

log() { echo "[firewall] $*" >&2; }

domains() {
    grep -vE '^[[:space:]]*(#|$)' "$ALLOWLIST" | awk '{print $1}'
}

add_github_cidrs() {
    local meta
    if ! meta=$(curl -fsS --max-time 15 https://api.github.com/meta); then
        log "WARN: could not fetch GitHub meta; relying on DNS for GitHub hosts"
        return 0
    fi
    local cidr
    for cidr in $(echo "$meta" | jq -r '(.web + .api + .git)[] | select(contains(":") | not)' | aggregate -q); do
        ipset add -exist "$SET" "$cidr"
    done
}

resolve_allowlist() {
    local d ip ips
    for d in $(domains); do
        ips=$(dig +short +time=3 +tries=2 A "$d" | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' || true)
        if [ -z "$ips" ]; then
            log "WARN: could not resolve $d"
            continue
        fi
        for ip in $ips; do
            ipset add -exist "$SET" "$ip"
        done
    done
}

if [ "${1:-}" = "--refresh" ]; then
    resolve_allowlist
    add_github_cidrs
    exit 0
fi

[ "$(id -u)" -eq 0 ] || { log "must run as root"; exit 1; }
[ -r "$ALLOWLIST" ] || { log "allowlist missing: $ALLOWLIST"; exit 1; }

# Preserve Docker's embedded-DNS NAT rules before flushing.
DOCKER_DNS_RULES=$(iptables-save -t nat | grep "127\.0\.0\.11" || true)

iptables -F; iptables -X
iptables -t nat -F; iptables -t nat -X
iptables -t mangle -F; iptables -t mangle -X
ipset destroy "$SET" 2>/dev/null || true

if [ -n "$DOCKER_DNS_RULES" ]; then
    iptables -t nat -N DOCKER_OUTPUT 2>/dev/null || true
    iptables -t nat -N DOCKER_POSTROUTING 2>/dev/null || true
    echo "$DOCKER_DNS_RULES" | xargs -L 1 iptables -t nat
fi

# Loopback (includes Docker's embedded DNS at 127.0.0.11, and VS Code port
# forwarding, which tunnels in through the attached session).
iptables -A INPUT -i lo -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT

# DNS to the configured resolver(s) only.
for ns in $(awk '/^nameserver/ {print $2}' /etc/resolv.conf | grep -E '^[0-9.]+$' || true); do
    iptables -A OUTPUT -p udp -d "$ns" --dport 53 -j ACCEPT
    iptables -A OUTPUT -p tcp -d "$ns" --dport 53 -j ACCEPT
done

# Build the allowlist while DNS still works.
ipset create "$SET" hash:net
resolve_allowlist
add_github_cidrs

iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A OUTPUT -p tcp -m set --match-set "$SET" dst -m multiport --dports 443,80 -j ACCEPT

iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT DROP
iptables -A OUTPUT -j REJECT --reject-with icmp-admin-prohibited

# IPv6: default deny (loopback only), if the kernel supports it.
if ip6tables -L >/dev/null 2>&1; then
    ip6tables -F; ip6tables -X
    ip6tables -A INPUT -i lo -j ACCEPT
    ip6tables -A OUTPUT -o lo -j ACCEPT
    ip6tables -P INPUT DROP
    ip6tables -P FORWARD DROP
    ip6tables -P OUTPUT DROP
fi

# Verify: blocked must be blocked, required must be reachable. Fail closed.
if curl -sS --max-time 5 -o /dev/null https://example.com 2>/dev/null; then
    log "FAIL: https://example.com is reachable; firewall is not working"
    exit 1
fi
for url in https://api.github.com/zen https://index.crates.io/config.json \
           https://registry.npmjs.org/ https://api.anthropic.com/; do
    if ! curl -sS --max-time 10 -o /dev/null "$url"; then
        log "FAIL: required endpoint unreachable: $url"
        exit 1
    fi
done
log "active: default-deny, $(ipset list "$SET" | grep -cE '^[0-9]') allowed networks"
