# socks-relay

A small, dependency-light **SOCKS5 relay** written in Python. It listens for
SOCKS5 clients and forwards their traffic — either directly, or through an
**upstream SOCKS5 proxy** (proxy chaining). On top of the plain relay it adds
three optional routing features that are useful when the machine running the
relay sits between two networks (e.g. a laptop with both a normal internet
connection and a corporate VPN):

- **Interface pinning** (`-I`) — force every outbound connection out through a
  specific network interface, the way `curl --interface` does.
- **Direct-net** (`--direct-net`) — send traffic for chosen subnets *directly*
  via the host routing table, bypassing both the upstream proxy and `-I`.
- **DNS-split** (`--dns-split`) — answer DNS itself over two paths and pick the
  result by subnet, so internal names resolve against an internal resolver while
  everything else uses the external one.

It speaks standard SOCKS5: **TCP CONNECT** and **UDP ASSOCIATE** (RFC 1928),
optional username/password auth (RFC 1929), for clients and for the upstream.

---

## Why it exists

A common setup: your machine has a working outbound path for the public internet
(a VPN, a proxy, a specific NIC) **and** access to some internal network (a
corporate VPN that comes and goes). You want a single SOCKS5 endpoint that:

- sends normal internet traffic out through the "external" path;
- reaches internal resources (private subnets) directly, so they go through the
  host's own routing (and thus the internal VPN when it is up);
- resolves internal DNS names against the internal resolver and public names
  against a public resolver — **without** hard-coding which resolver is alive,
  because the internal one appears/disappears with the VPN.

The relay is the single source of truth for this routing, so any client pointed
at it (a container, a browser, a CLI tool) gets consistent behaviour.

---

## Requirements

- **Python 3.8+**
- [`PySocks`](https://pypi.org/project/PySocks/) (`import socks`) — required for
  upstream-proxy chaining.
- [`dnspython`](https://pypi.org/project/dnspython/) — **only** required if you
  use `--dns-split`. Both are pure-Python.

```sh
pip install pysocks dnspython
```

---

## Quick start

Plain relay, listening on localhost:

```sh
./socks-relay.py 127.0.0.1:1080
```

Relay through an upstream SOCKS5 proxy, pinned to a specific interface:

```sh
SOCKS5_SERVER=UPSTREAM_HOST:PORT ./socks-relay.py localhost:1080 -I eth0
```

Then point any SOCKS5 client at `localhost:1080`.

The **listen address** is positional: `HOST:PORT`. Use `''` for localhost
(`:1080`) and `'*'` for all interfaces (`*:1080`).

---

## Configuration

Every option can be set by **environment variable** or **command-line flag**.
**CLI arguments take precedence over environment variables.** Environment
variables are the recommended way to pass secrets (CLI arguments are visible in
`ps`).

| Purpose | Env var | CLI flag |
|---|---|---|
| Listen address | — | positional `[HOST]:PORT` |
| Pin outbound to interface | `BIND_INTERFACE` | `-I` / `--interface` |
| Upstream SOCKS5 proxy | `SOCKS5_SERVER` | `--socks5-server` |
| Upstream credentials | `SOCKS5_USER` / `SOCKS5_PASSWORD` | `--socks5-user` / `--socks5-password` |
| Require auth from clients | `SERVER_USER` / `SERVER_PASSWORD` | `--server-user` / `--server-password` |
| UDP relay bind address | `SOCKS5_UDP_BIND` | `--socks5-udp-bind` |
| Direct-connect subnets | `DIRECT_NETS` | `--direct-net` (repeatable) |
| DNS-split | `DNS_SPLIT` | `--dns-split [SOURCE]` |
| Internal-DNS allowlist | `INTERNAL_DOMAINS` | `--internal-domain` (repeatable) |
| Log level | `LOG_LEVEL` (`info`/`debug`) | `-v` / `--debug` |

Run `./socks-relay.py --help` for the authoritative, always-current list.

---

## The routing features

### Interface pinning — `-I` / `--interface`

Forces every outbound socket (to the target, or to the upstream when chaining)
out through a specific interface — by name (`eth0`, `en0`, `Ethernet`) or by an
IP assigned to it. Per-platform mechanism is chosen automatically:

| Platform | Mechanism |
|---|---|
| Linux | `SO_BINDTODEVICE` by name (needs root / `CAP_NET_RAW`) |
| macOS | `IP_BOUND_IF` by index |
| Windows | `IP_UNICAST_IF` by index |
| any | an **IP** argument binds the source address (most portable) |

If the interface can't be honoured, the relay **refuses the connection** rather
than silently leaking traffic onto the wrong path.

### Direct-net — `--direct-net CIDR`

Destinations inside a given CIDR are connected **directly via the host routing
table** — bypassing both the upstream proxy and `-I`. Use it to reach private
subnets that are reachable from the host itself (e.g. through a local VPN) while
everything else still goes through the upstream.

```sh
./socks-relay.py localhost:1080 -I eth0 \
  --socks5-server UPSTREAM_HOST:PORT \
  --direct-net 10.0.0.0/8 --direct-net 192.168.0.0/16
```

Repeatable, and also comma-separated (`--direct-net 10.0.0.0/8,192.168.0.0/16`).
Env `DIRECT_NETS` takes a comma-separated list; a CLI value **replaces** the env
list (it does not merge).

### DNS-split — `--dns-split [SOURCE]`

When enabled **and** `-I` is set, DNS queries (TCP port 53) are answered by the
relay itself. For each query it asks **two** resolvers in parallel:

- the **external** path — through `-I`, to the DNS server the client asked for;
- the **default** path — via the host routing table (no `-I`), to the resolver
  from `SOURCE`.

The answer is chosen by the `--direct-net` mask: if the default (internal)
resolver returns an address inside a direct-net, that answer is used (the name is
internal); otherwise the external answer is used. If one path is silent it falls
back to the other; if both are silent it returns SERVFAIL. Answers are cached
briefly (~2 min) and rebuilt per query id.

`SOURCE` selects where the **default/internal** resolver address comes from:

| Form | Meaning |
|---|---|
| `--dns-split` (no value) | default = system `/etc/resolv.conf` (read dynamically) |
| `--dns-split=/path/to/resolv.conf` | read the first `nameserver` from that file |
| `--dns-split=10.0.0.53` | use that DNS server address directly |
| `--dns-split=0` (or `false`/`no`/`off`) | disabled (overrides env `DNS_SPLIT`) |

Notes:
- Prefer the `--dns-split=SOURCE` form (with `=`): a separate argument could
  swallow the positional listen address.
- Reading `/etc/resolv.conf` **dynamically** means the internal resolver follows
  your VPN as it connects/disconnects, with no restart.
- `--dns-split` is a **no-op without `-I`** (there would be nothing to split
  against) and requires `dnspython`.

#### Restricting which names use the internal resolver — `--internal-domain`

By default DNS-split queries the internal (default-path) resolver for **every**
name. Use `--internal-domain` (env `INTERNAL_DOMAINS`) to restrict the internal
resolver to an **allowlist of regexp patterns** — names not matching any pattern
are resolved external-only:

```sh
./socks-relay.py localhost:1080 -I eth0 --direct-net 10.0.0.0/8 \
  --dns-split --internal-domain '.*\.corp\.example$' --internal-domain '.*\.internal\.test$'
```

- Each pattern is a Python regexp matched with `re.match` (anchored at the start,
  case-insensitive) against the **bare hostname** from the DNS query — no scheme,
  no port. `re.match` anchors only the start: add `$` for a strict end
  (`.*\.corp\.example$`), otherwise `.*\.corp\.example` also matches
  `x.corp.example.evil.com`. Anchoring is your responsibility.
- Lets one pattern cover a family of labels, e.g. `.*\.acme[^.]*\.ru` matches
  `acmebank.ru`, `acmedevices.ru`, `acmemarket.ru` subdomains — which a plain
  suffix list can't.
- Names **not** matching go external-only, so the internal resolver never sees
  them (privacy) and can't be picked for them.
- **CLI:** one `--internal-domain` occurrence = one whole pattern (commas are
  **not** split, so `{m,n}` quantifiers survive); repeat the flag for more.
  **env `INTERNAL_DOMAINS`:** comma-separated (so `{m,n}` is not expressible there
  — use CLI for those). A CLI value **replaces** the env list. Empty/unset = no
  restriction (both paths for every name — the default).
- IDN: hostnames arrive as punycode (`xn--...`); write patterns against the
  punycode form.
- Invalid regexps are **rejected at startup**. A pattern that matches everything
  (`.*`, `.`, …) is allowed but logs a warning (likely an accidental no-op).

---

## Full example

Chain to an upstream proxy over a chosen interface; reach `10.0.0.0/8` directly
via the host; split DNS so internal names use the system resolver and public
names use the one the client requested:

```sh
SOCKS5_SERVER=UPSTREAM_HOST:PORT \
BIND_INTERFACE=eth0 \
DIRECT_NETS=10.0.0.0/8 \
DNS_SPLIT=1 \
  ./socks-relay.py localhost:1080
```

Equivalent with flags:

```sh
./socks-relay.py localhost:1080 \
  --socks5-server UPSTREAM_HOST:PORT \
  -I eth0 --direct-net 10.0.0.0/8 --dns-split
```

---

## Logging

One line per event, on stderr. `INFO` by default; `-v`/`--debug` or
`LOG_LEVEL=debug` adds verbose diagnostics.

**Startup** — one line with the resolved config:
```
LISTEN localhost:1080 | iface=eth0 | upstream=... | direct-net=10.0.0.0/8 | dns-split=on(/etc/resolv.conf) | allowlist=.*\.example\.com$
```

**Each TCP CONNECT** — one line showing the route and the outcome:
```
[54024] CONNECT host:443 path=upstream → ok
[54030] CONNECT 10.0.0.5:443 path=direct → ok
[54040] CONNECT 10.0.0.9:80 path=direct → refused (errno 61)
```
`path=` is the route taken: `upstream` (via the chained proxy), `direct`
(direct-net, host routing table), `direct-if` (direct when no upstream is set).
The outcome after `→` is always shown (`ok`, or the error).

**Each DNS query** (with `--dns-split`) — one line showing where the answer came
from and why:
```
[54024] DNS host/A → internal 10.0.0.5 (default in 10.0.0.0/8)
[54052] DNS other/A → external 172.217.20.174 (default not in mask)
[54060] DNS x/A → SERVFAIL (both paths silent)
```
The word after `→` is the **source of the answer**: `internal` (from the
default-path resolver, because its address matched the `--direct-net` mask),
`external` (from the external resolver), or `SERVFAIL`. Note that a client asks
`A` (IPv4) and `AAAA` (IPv6) as **separate** queries for the same name, so you
will see two DNS lines per name — each is answered independently. Both paths are
queried in parallel; INFO shows only which one was chosen (the paths' raw
answers and timings are at `DEBUG`).

---

## Authentication

- **From clients:** set `SERVER_USER` + `SERVER_PASSWORD` to require
  username/password (RFC 1929) from connecting clients. If unset, no-auth is
  accepted.
- **To the upstream:** set `SOCKS5_USER` + `SOCKS5_PASSWORD` for the upstream
  proxy's credentials.

Keep passwords in environment variables, not on the command line.

---

## Testing

```sh
python3 test_socks_relay.py
```

The suite runs entirely locally (fake TCP listeners, mocked DNS) — no root and
no real network required.

---

## Notes & limitations

- DNS-split handles DNS over **TCP** on port 53 (which is what the intended
  clients send). Plain UDP DNS and DoH/DoT are out of scope.
- Direct-net and the DNS mask are matched by **IP**. Reaching a private subnet
  requires the host itself to have a route to it.
- The relay is multithreaded (one thread per connection). It is meant for a
  trusted local client, not as a hardened public-facing proxy.

## License

Derived from the toy socks server by rushter and Christophe Guillon's
socks-relay; MIT (see the header of `socks-relay.py`).
