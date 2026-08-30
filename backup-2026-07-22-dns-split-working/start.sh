#!/bin/bash

# https://github.com/guillon/socks-relay
#
# Host-side SOCKS5 relay. All config via env (CLI args would also work and
# override env; see socks-relay.py --help). See the DNS-split spec:
#   docker/devbox/docs/2026-07-22-socks-relay-dns-split.md

# Upstream SOCKS5 (the working VPN that bypasses the DPI block).
export SOCKS5_SERVER=UPSTREAM_HOST:10808

# Pin every outbound connection to the external interface (like curl --interface).
export BIND_INTERFACE=en0

# Corporate/internal subnets reached DIRECTLY via the host routing table
# (bypassing -I and the upstream) — so they go through the host VPN (the VPN client)
# when it is up. DNS answers resolving into these ranges are treated as internal.
export DIRECT_NETS=10.0.0.0/8

# Enable DNS-split: on port 53, query both the external DNS (from the SOCKS
# request, via -I) and the default DNS (host /etc/resolv.conf, without -I), then
# pick by the DIRECT_NETS mask. Empty value = default source = system resolv.conf.
export DNS_SPLIT=1

./socks-relay.py localhost:10808
