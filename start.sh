#!/bin/bash
# Host-side SOCKS5 relay launcher. All config lives in .env (see .env.example);
# socks-relay.py reads these as environment variables. CLI args would also work
# and take precedence — see ./socks-relay.py --help.
set -e

cd "$(dirname "$0")"
[ -f .env ] || { echo "no .env - copy .env.example and fill it in" >&2; exit 1; }
set -a; . ./.env; set +a

# The relay holds a few fds per live connection; lift the default soft limit
# (256 on macOS) so busy periods have headroom. Only ever raise it, never lower.
soft=$(ulimit -n)
if [ "$soft" != unlimited ] && [ "$soft" -lt 10240 ]; then
    ulimit -n 10240 2>/dev/null || true
fi

exec ./socks-relay.py "${LISTEN_ADDR:-localhost:1080}"
