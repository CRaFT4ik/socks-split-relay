#!/usr/bin/env python3
#
# Copyright (c) 2019 Christophe Guillon
# Copyright (c) 2018 Artem Golubin
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
#
# This work is a derivative work from the toy socks server published
# at https://github.com/rushter/socks5
# which is itself under the MIT license and copyright reproduced above.
#

#
# socks-relay implements a SOCK5 server which can optionally relay to
# a further SOCKS5 server.
# A typical use case is to expose a no-auth server in front of an authenticating
# server.
#
# For instance install a socks server bound to localhost:1080
# with auth user1/password1 which relays to another socks server
# socks.example.org:1080 with auth user2/password2:
#
#     SERVER_USER=user1 SERVER_PASSWORD=password1 SOCKS5_SERVER=socks.example.org:1080 \
#       SOCKS5_USER=user2 SOCKS5_PASSWORD=password2 ./socks-relay.py localhost:1080'
#
# Or the same with no password for the local server:
#
#     SOCKS5_SERVER=socks.example.org:1080 SOCKS5_USER=user2 SOCKS5_PASSWORD=password2 \
#       ./socks-relay.py localhost:1080
#
# ROUTING (how each TCP CONNECT is dispatched)
#
#   The relay routes by the DESTINATION of the SOCKS request, checked in this
#   order inside handle_connect:
#
#   1. DNS-split (--dns-split / env DNS_SPLIT): a TCP connection to port 53 is
#      recognised as DNS *by destination port* — but ONLY when all three hold:
#      dns-split is enabled, -I/--interface is set, and the destination is an
#      IP literal (ATYP=IPv4; a DOMAIN destination takes the normal path).
#      The relay then answers DNS itself (RFC 7766 length-prefixed messages,
#      pipelining supported): each query is resolved through TWO parallel
#      paths — the "external" path (raw TCP to the DNS server address from the
#      SOCKS request itself, pinned to -I) and the "default" path (raw TCP by
#      the host routing table, no -I, to the DNS server from the --dns-split
#      source: the system /etc/resolv.conf by default, a given resolv.conf
#      file, or a fixed IP). The answer is chosen by the --direct-net mask:
#      if the default path returned at least one address inside a direct-net,
#      its answer wins (internal name); otherwise the external answer wins.
#      Both silent -> SERVFAIL (never cached). Chosen answers are cached for a
#      short fixed TTL. Without -I, --dns-split is a no-op (logged at start).
#      Requires dnspython when enabled.
#      An optional allowlist (--internal-domain / env INTERNAL_DOMAINS,
#      REGEXP patterns) restricts which query names may use the default
#      (internal) path at all: each pattern is matched with re.match (anchored at
#      the start only; add '$' yourself for a strict end) against the bare
#      lowercase hostname from the DNS query (trailing dot removed, e.g.
#      'ws.acmebank.ru'; IDN names stay in punycode 'xn--...'). A name that
#      matches no pattern takes the external path only, and the default/internal
#      DNS server is never queried for it (privacy: the internal DNS does not see
#      every name resolved). List splitting differs by source: one CLI
#      --internal-domain occurrence = ONE whole pattern (commas are NOT
#      separators — they may be regexp syntax like '.{0,5}'; repeat the flag
#      for several patterns), while env INTERNAL_DOMAINS IS comma-separated
#      (so a comma inside a quantifier/class is inexpressible in env — use
#      the CLI for those). An invalid regexp is a startup error; a pattern
#      that matches everything ('.*', '.', '^', ...) only earns a startup
#      warning (canary check). Empty/unset allowlist = no restriction
#      (original behaviour, both paths for every name).
#
#   2. direct-net (--direct-net / env DIRECT_NETS, CIDR list): a destination
#      IP inside any listed network is connected DIRECTLY via the host routing
#      table — bypassing both the upstream SOCKS5 proxy and the -I pinning.
#      This is how internal subnets (e.g. 10.0.0.0/8) reach the host's own
#      VPN instead of the external proxy.
#
#   3. everything else: the original path — through the upstream SOCKS5 proxy
#      if SOCKS5_SERVER is set (direct otherwise), pinned to -I if given.
#
#   Configuration: environment variables are the primary mechanism; every
#   parameter also has a CLI argument which takes precedence over env.
#

import sys, os
import errno
import collections
import logging
import socket
import selectors
import struct
import socks
import time
from socketserver import ThreadingMixIn, TCPServer, BaseRequestHandler

logger = logging.getLogger("socks-relay")
logger_hdl = logging.StreamHandler()
logger_hdl.setFormatter(logging.Formatter('%(asctime)s %(name)s %(levelname)s %(message)s'))
logger.addHandler(logger_hdl)
logger.setLevel(logging.INFO)

SOCKS_VERSION = 5

SOCKS5_METHOD_NOAUTH = 0x00
SOCKS5_METHOD_GSSAPI = 0x01
SOCKS5_METHOD_USERPASS = 0x02
SOCKS5_METHOD_NONE_ACCEPTABLE = 0xFF
SOCKS5_METHODS = {
    SOCKS5_METHOD_NOAUTH: 'NO AUTHENTICATION REQUIRED',
    SOCKS5_METHOD_GSSAPI: 'GSSAPI',
    SOCKS5_METHOD_USERPASS: 'USERNAME/PASSWORD',
    SOCKS5_METHOD_NONE_ACCEPTABLE: 'NO ACCEPTABLE METHODS'
}

SOCKS5_ATYPE_IPV4 = 0x01
SOCKS5_ATYPE_DOMAIN = 0x03
SOCKS5_ATYPE_IPV6 = 0x04
SOCKS5_ATYPES = {
    SOCKS5_ATYPE_IPV4: 'IPV4',
    SOCKS5_ATYPE_DOMAIN: 'DOMAINNAME',
    SOCKS5_ATYPE_IPV6: 'IPV6',
}

SOCKS5_CMD_CONNECT = 0x01
SOCKS5_CMD_BIND = 0x02
SOCKS5_CMD_UDP_ASSOCIATE = 0x03
SOCKS5_CMDS = {
    SOCKS5_CMD_CONNECT: 'CONNECT',
    SOCKS5_CMD_BIND: 'BIND',
    SOCKS5_CMD_UDP_ASSOCIATE: 'UDP ASSOCIATE',
}

# UDP relay parameters.
UDP_BUFFER_SIZE = 65535   # max size of a single UDP datagram
DNS_CACHE_TTL = 60        # seconds a resolved destination host stays cached
UPSTREAM_HANDSHAKE_TIMEOUT = 15  # seconds for the upstream SOCKS5 negotiation

# Interface to pin every OUTBOUND socket to (like `curl --interface`). Set once
# from the command line; None means "let the OS pick the route" (default).
BIND_INTERFACE = None

# --- DNS-split / direct-net configuration (immutable, set once in main()) ---
# Networks connected directly via the host routing table (bypassing upstream
# and -I). List of ipaddress.IPv4Network/IPv6Network.
DIRECT_NETS = []
# DNS-split mode: None = disabled; otherwise ('ip', addr) or ('file', path) —
# the source of the default-path DNS server (see dns_split.py).
DNS_SPLIT_SOURCE = None
# Allowlist of compiled regexp patterns (--internal-domain /
# INTERNAL_DOMAINS): only query names matching one of these (re.match
# against the bare lowercase hostname) may use the default (internal) path;
# empty = no restriction (both paths for every name, spec 3.3.2a). Parsed
# once at startup via dns_split.parse_internal_domains (needs dnspython, so
# this stays empty until DNS-split's lazy import in main() has run).
INTERNAL_DOMAINS = []
# Destination port recognised as DNS (module constant so tests can override).
DNS_PORT = 53
# Timeout for the direct-net direct connect (never None: a dead internal
# route must not pin a handler thread).
DIRECT_CONNECT_TIMEOUT = 10
# Idle timeout for a pipelined DNS-split connection. handle() removes the
# handshake timeout before dispatch, so without this a client that keeps the
# connection open but stops sending queries would pin a handler thread
# forever. Hitting it between messages is treated as a clean close.
DNS_IDLE_TIMEOUT = 60

# The dns_split module, imported lazily in main() only when dns-split is
# enabled (dnspython is a precondition for that mode only).
dns_split = None


class ConnectionInterrupted(Exception):
    pass


# errno -> short human text for CONNECT outcome lines (spec 5.2b). Fallback:
# an error without errno (socks.ProxyError, ConnectionInterrupted from the
# interface bind) is printed as the full str(err) so no information is lost.
_ERRNO_TEXT = {
    errno.ECONNREFUSED: 'refused',
    errno.ECONNRESET: 'reset by peer',
    errno.ETIMEDOUT: 'timeout',
    errno.EHOSTUNREACH: 'unreachable',
    errno.ENETUNREACH: 'network unreachable',
}


def _err_text(err):
    """Human-readable outcome for a failed connect: 'refused (errno 61)' etc.,
    or the full str(err) when there is no (mapped) errno."""
    errno_val = getattr(err, 'errno', None)
    text = _ERRNO_TEXT.get(errno_val)
    if text is None:
        return str(err)
    return '%s (errno %d)' % (text, errno_val)



# macOS / BSD socket options for interface binding (not always exposed by the
# socket module, so we hardcode the numeric values from <netinet/in.h>).
# These have been stable on Apple platforms since OS X 10.9.
_IP_BOUND_IF = getattr(socket, 'IP_BOUND_IF', 25)        # netinet/in.h IP_BOUND_IF
_IPV6_BOUND_IF = getattr(socket, 'IPV6_BOUND_IF', 125)   # netinet6/in6.h IPV6_BOUND_IF
# Windows: IP_UNICAST_IF / IPV6_UNICAST_IF (from <ws2ipdef.h>). Same numeric
# value (31), but different setsockopt payload semantics — see bind fn.
_IP_UNICAST_IF = getattr(socket, 'IP_UNICAST_IF', 31)     # ws2ipdef.h IP_UNICAST_IF
_IPV6_UNICAST_IF = getattr(socket, 'IPV6_UNICAST_IF', 31)  # ws2ipdef.h IPV6_UNICAST_IF


def _iface_ipv4(spec):
    """Return the IPv4 address assigned to interface `spec` (name or IP).

    If `spec` already looks like an IP literal it is returned unchanged. Otherwise
    the interface's first IPv4 address is looked up. Returns None if it can't be
    resolved (caller then falls back or raises)."""
    try:
        socket.inet_aton(spec)
        return spec                      # already an IPv4 literal
    except OSError:
        pass
    # Name -> address. Prefer psutil when available (works on Windows too).
    try:
        import psutil
        for addr in psutil.net_if_addrs().get(spec, []):
            if addr.family == socket.AF_INET:
                return addr.address
    except Exception as e:
        logger.debug("interface IPv4 lookup for %r failed: %s" % (spec, e))
    return None


def bind_socket_to_interface(sock, spec):
    """Pin `sock` to a specific network interface for OUTBOUND traffic, the way
    `curl --interface` does. `spec` is an interface name (eth0/en0) or an IP
    literal. Best-effort per platform, with a portable bind-to-IP fallback.

    Raises ConnectionInterrupted if binding is requested but cannot be honoured,
    so traffic never silently leaks onto the wrong interface."""
    if not spec:
        return

    is_v6 = sock.family == socket.AF_INET6

    # If the caller passed an IP literal, binding the source address is the most
    # portable and unambiguous option and works on every platform.
    try:
        socket.inet_aton(spec)              # IPv4 literal?
        sock.bind((spec, 0))
        return
    except OSError:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, spec)   # IPv6 literal?
        sock.bind((spec, 0, 0, 0))          # AF_INET6 bind takes a 4-tuple
        return
    except OSError:
        pass

    plat = sys.platform
    try:
        if plat.startswith('linux'):
            # Strict device binding by name (needs CAP_NET_RAW / root).
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, spec.encode() + b'\0')
            return
        if plat == 'darwin':
            idx = socket.if_nametoindex(spec)
            if is_v6:
                sock.setsockopt(socket.IPPROTO_IPV6, _IPV6_BOUND_IF, idx)
            else:
                sock.setsockopt(socket.IPPROTO_IP, _IP_BOUND_IF, idx)
            return
        if plat.startswith('win'):
            idx = socket.if_nametoindex(spec)
            if is_v6:
                sock.setsockopt(socket.IPPROTO_IPV6, _IPV6_UNICAST_IF, idx)
            else:
                # IP_UNICAST_IF takes the index in NETWORK byte order (big-endian).
                sock.setsockopt(socket.IPPROTO_IP, _IP_UNICAST_IF, struct.pack('!I', idx))
            return
    except (OSError, AttributeError):
        pass  # fall through to the address-bind fallback

    # Portable fallback: resolve the interface's IPv4 and bind the source address.
    ip = _iface_ipv4(spec)
    if ip is None:
        raise ConnectionInterrupted(
            "cannot bind to interface %r on this platform (name not resolvable to an IP)" % spec)
    sock.bind((ip, 0))



def _as_ip(address):
    """Return an ipaddress object if `address` is an IP literal, else None
    (ATYP=DOMAIN destinations)."""
    import ipaddress
    try:
        return ipaddress.ip_address(address)
    except ValueError:
        return None


def parse_udp_datagram(data):
    """Parse a SOCKS5 UDP request datagram (RFC 1928 section 7).

    Layout:  RSV(2) FRAG(1) ATYP(1) DST.ADDR(var) DST.PORT(2) DATA(var)

    Returns (frag, dst_host, dst_port, payload) or None if malformed.
    dst_host is a printable IPv4/IPv6 literal or a domain name.
    """
    if len(data) < 4:
        return None
    frag = data[2]
    atyp = data[3]
    off = 4
    try:
        if atyp == SOCKS5_ATYPE_IPV4:
            if len(data) < off + 4 + 2:
                return None
            host = socket.inet_ntoa(data[off:off + 4]); off += 4
        elif atyp == SOCKS5_ATYPE_IPV6:
            if len(data) < off + 16 + 2:
                return None
            host = socket.inet_ntop(socket.AF_INET6, data[off:off + 16]); off += 16
        elif atyp == SOCKS5_ATYPE_DOMAIN:
            dlen = data[off]; off += 1
            if len(data) < off + dlen + 2:
                return None
            host = data[off:off + dlen].decode('ascii'); off += dlen
        else:
            return None
        port = struct.unpack('!H', data[off:off + 2])[0]; off += 2
    except (OSError, UnicodeDecodeError, struct.error):
        return None
    return frag, host, port, data[off:]


def build_udp_datagram_header(host, port):
    """Build the SOCKS5 UDP reply header for a relayed datagram.

    host must be a numeric IPv4/IPv6 literal (the source of the reply).
    Returns:  RSV(2)=0 FRAG(1)=0 ATYP(1) ADDR(var) PORT(2)
    """
    if ':' in host:
        atyp = SOCKS5_ATYPE_IPV6
        addr = socket.inet_pton(socket.AF_INET6, host)
    else:
        atyp = SOCKS5_ATYPE_IPV4
        addr = socket.inet_aton(host)
    return struct.pack('!HBB', 0, 0, atyp) + addr + struct.pack('!H', port)


class ThreadingTCPServer(ThreadingMixIn, TCPServer):
    daemon_threads = True
    allow_reuse_address = True


class SocksProxy(BaseRequestHandler):

    def setup(self):
        super(SocksProxy, self).setup()
        # Compact client id for log lines: the client's port ([51038]) is
        # unique for the connection's lifetime and links its lines (spec 4.1).
        try:
            self.cid = '[%s]' % self.client_address[1]
        except (IndexError, TypeError):
            self.cid = '[?]'
        self.username = os.environ.get('SERVER_USER', None)
        self.password = os.environ.get('SERVER_PASSWORD', None)
        proxy_server = os.environ.get('SOCKS5_SERVER', None)
        if proxy_server != None:
            # rsplit on the last colon so IPv6 literals (e.g. [::1]:1080) parse.
            host, port = proxy_server.rsplit(":", 1)
            self.proxy_host = host.strip("[]")
            self.proxy_port = int(port)
        else:
            self.proxy_host, self.proxy_port = (None, None)
        self.proxy_username = os.environ.get('SOCKS5_USER', None)
        self.proxy_password = os.environ.get('SOCKS5_PASSWORD', None)

    def finish(self):
        super(SocksProxy, self).finish()

    def recv(self, sock, n):
        # Exception texts here end up on INFO ("interrupted (...)"); they must
        # never embed the socket repr (<socket.socket fd=..>) — spec 5.2a.
        try:
            return sock.recv(n)
        except Exception as e:
            raise ConnectionInterrupted('recv failed: %s' % e)

    def recvall(self, sock, n):
        parts = []
        total = 0
        while total < n:
            try:
                part = sock.recv(n - total)
            except Exception as e:
                raise ConnectionInterrupted('recv failed: %s' % e)
            if len(part) == 0: break
            total += len(part)
            parts.append(part)
        if total < n:
            raise ConnectionInterrupted('unexpected end of stream')
        return b''.join(parts)

    def sendall(self, sock, msg):
        try:
            return sock.sendall(msg)
        except Exception as e:
            raise ConnectionInterrupted('send failed: %s' % e)

    def handle(self):
        logger.debug('%s accept raddr=%s:%s' % (self.cid,
                     self.client_address[0], self.client_address[1]))
        # Target of the CONNECT, filled once the request is parsed; used by the
        # interrupted-line so it can name the destination when known.
        self._target = None
        # Bound the handshake so a slow/hung client (Slowloris) cannot pin a
        # handler thread indefinitely. exchange_loop sets the socket non-blocking
        # afterwards, so this timeout only guards the preamble.
        try:
            self.request.settimeout(30)
        except OSError:
            pass
        try:
            # greeting header
            header = self.recvall(self.request, 2)
            version, nmethods = struct.unpack("!BB", header)

            # require SOCKS5 (explicit check, not assert: asserts vanish under -O)
            if version != SOCKS_VERSION:
                raise ConnectionInterrupted('unsupported SOCKS version: %d' % version)
            if nmethods <= 0:
                raise ConnectionInterrupted('no auth methods offered')

            # get available methods
            methods = set(self.recvall(self.request, nmethods))

            # accept only NOAUTH or USERPASS auth, matching the server's config
            if self.username and self.password:
                if SOCKS5_METHOD_USERPASS not in methods:
                    self.sendall(self.request, struct.pack("!BB", SOCKS_VERSION, SOCKS5_METHOD_NONE_ACCEPTABLE))
                    return
            else:
                if SOCKS5_METHOD_NOAUTH not in methods:
                    self.sendall(self.request, struct.pack("!BB", SOCKS_VERSION, SOCKS5_METHOD_NONE_ACCEPTABLE))
                    return

            # send welcome message
            if self.username and self.password:
                self.sendall(self.request, struct.pack("!BB", SOCKS_VERSION, SOCKS5_METHOD_USERPASS))
                if not self.verify_credentials():
                    return
            else:
                self.sendall(self.request, struct.pack("!BB", SOCKS_VERSION, SOCKS5_METHOD_NOAUTH))

            # request
            version, cmd, _, address_type = struct.unpack("!BBBB", self.recvall(self.request, 4))
            if version != SOCKS_VERSION:
                raise ConnectionInterrupted('unsupported SOCKS version in request: %d' % version)

            if address_type not in [SOCKS5_ATYPE_IPV4, SOCKS5_ATYPE_DOMAIN]:
                logger.error("%s CONNECT %s → unsupported address type"
                             % (self.cid, SOCKS5_ATYPES.get(address_type, address_type)))
                reply = self.generate_failed_reply(0x08) # Address type not supported
                self.sendall(self.request, reply)
                return

            if address_type == SOCKS5_ATYPE_IPV4:
                address = socket.inet_ntoa(self.recvall(self.request, 4))
            elif address_type == SOCKS5_ATYPE_DOMAIN:
                domain_length = self.recvall(self.request, 1)[0]
                address = self.recvall(self.request, domain_length).decode('ascii')
            port = struct.unpack('!H', self.recvall(self.request, 2))[0]

            self._target = '%s:%s' % (address, port)
            logger.debug("%s received command %d for %s" % (self.cid, cmd, self._target))

            # Handshake is done; drop the Slowloris timeout before entering the
            # relay loops (they manage their own readiness via selectors).
            try:
                self.request.settimeout(None)
            except OSError:
                pass

            # Dispatch on the requested command. CONNECT keeps the original
            # (unchanged) TCP relay path; UDP ASSOCIATE is the new UDP path.
            if cmd == SOCKS5_CMD_CONNECT:
                self.handle_connect(address, port)
            elif cmd == SOCKS5_CMD_UDP_ASSOCIATE:
                self.handle_udp_associate(address, port)
            else:
                logger.error("%s %s → unsupported command (for %s)"
                             % (self.cid, SOCKS5_CMDS.get(cmd, cmd), self._target))
                reply = self.generate_failed_reply(0x07) # Command not supported
                self.sendall(self.request, reply)
                return
        except ConnectionInterrupted as e:
            target = ' %s' % self._target if self._target else ''
            logger.info("%s CONNECT%s → interrupted (%s)" % (self.cid, target, e))
        finally:
            self.server.close_request(self.request)
            logger.debug('%s closed' % self.cid)

    def handle_connect(self, address, port):
        # --- DNS-split / direct-net dispatch (checked BEFORE any upstream
        # socket is created; see the ROUTING section in the file header) ---
        dest_ip = _as_ip(address)
        # The IP a DOMAIN destination resolved to, for the CONNECT log. Set by
        # _dest_in_direct_nets (the resolution it already does to pick the path);
        # stays None for IP-literal destinations, which already show the address.
        self._dest_ip = None

        # 1. DNS-split: enabled + -I set + IP-literal destination + port 53.
        if (DNS_SPLIT_SOURCE is not None and BIND_INTERFACE
                and dest_ip is not None and port == DNS_PORT):
            self.handle_dns_split(address)
            return

        # 2. direct-net: destination inside a --direct-net CIDR -> direct
        # connect via the host routing table (no upstream, no -I).
        if DIRECT_NETS and self._dest_in_direct_nets(address, dest_ip):
            self.handle_direct_connect(address, port)
            return

        # --- Original TCP relay logic, unchanged in behaviour ---
        if self.proxy_host and self.proxy_port:
            socket_class = socks.socksocket
            path = 'upstream'
        else:
            socket_class = socket.socket
            path = 'direct-if'

        with socket_class() as remote:
            try:
                # Pin the outbound socket to the configured interface (like
                # curl --interface) BEFORE connecting. For the upstream-proxy
                # case this binds the hop to the upstream — which is exactly the
                # link we want forced through the chosen interface.
                bind_socket_to_interface(remote, BIND_INTERFACE)
                if self.proxy_host and self.proxy_port:
                    remote.set_proxy(socks.SOCKS5, self.proxy_host, self.proxy_port, username=self.proxy_username, password=self.proxy_password)
                remote.connect((address, port))
            except Exception as err:
                logger.error("%s CONNECT %s:%s%s path=%s → %s"
                             % (self.cid, address, port, self._ipnote(), path, _err_text(err)))
                # Map the failure to a meaningful RFC 1928 reply code so the
                # client can distinguish "refused" from "unreachable" etc.
                errno_val = getattr(err, 'errno', None)
                rep = {
                    errno.ECONNREFUSED: 0x05,   # connection refused
                    errno.ENETUNREACH: 0x03,    # network unreachable
                    errno.EHOSTUNREACH: 0x04,   # host unreachable
                    errno.ETIMEDOUT: 0x06,      # TTL expired / timeout
                }.get(errno_val, 0x01)          # general failure otherwise
                self.sendall(self.request, self.generate_failed_reply(rep))
                return

            logger.info('%s CONNECT %s:%s%s path=%s → ok' % (self.cid, address, port, self._ipnote(), path))

            bind_address = remote.getsockname()
            # Use _pack_reply so an IPv6 bind address (possible now that the
            # outbound may be pinned to an IPv6 interface) is encoded correctly
            # instead of crashing inet_aton.
            reply = self._pack_reply(0x00, bind_address[0], bind_address[1])
            self.sendall(self.request, reply)

            self.exchange_loop(self.request, remote)

    # ------------------------------------------------------------------
    # DNS-split / direct-net (see the ROUTING section in the file header)
    # ------------------------------------------------------------------

    def _dest_in_direct_nets(self, address, dest_ip):
        """Is the CONNECT destination inside a --direct-net network?

        IP-literal destinations are checked directly (family-guarded).
        DOMAIN destinations are resolved via the host's getaddrinfo — only
        when DIRECT_NETS is non-empty (caller guarantees) and only as a
        narrow edge case (the hostproxy flow never sends domains)."""
        import ipaddress
        if dest_ip is not None:
            for net in DIRECT_NETS:
                if dest_ip.version == net.version and dest_ip in net:
                    return True
            return False
        # ATYP=DOMAIN: resolve on the host to test the mask. Remember the address
        # for the CONNECT log (self._dest_ip): the matched direct-net address when
        # there is one — it is why the path is direct — else the first resolved.
        try:
            infos = socket.getaddrinfo(address, None, 0, socket.SOCK_STREAM)
        except OSError:
            return False
        first = matched = None
        for family, _, _, _, sockaddr in infos:
            try:
                addr = ipaddress.ip_address(sockaddr[0])
            except ValueError:
                continue
            if first is None:
                first = addr
            for net in DIRECT_NETS:
                # Family-guard: `v6 in v4net` raises TypeError.
                if addr.version == net.version and addr in net:
                    matched = addr
                    break
            if matched is not None:
                break
        rep = matched if matched is not None else first
        self._dest_ip = str(rep) if rep is not None else None
        return matched is not None

    def _ipnote(self):
        """' [ip]' for a DOMAIN CONNECT whose address was resolved, else '' —
        so the log shows where the name pointed (IP-literal dests already do)."""
        ip = getattr(self, '_dest_ip', None)
        return ' [%s]' % ip if ip else ''

    def handle_direct_connect(self, address, port):
        """direct-net path: plain socket, host routing table, no upstream,
        no -I. Everything after connect matches the normal CONNECT path."""
        ip = _as_ip(address)
        family = socket.AF_INET6 if (ip is not None and ip.version == 6) else socket.AF_INET
        with socket.socket(family, socket.SOCK_STREAM) as remote:
            try:
                remote.settimeout(DIRECT_CONNECT_TIMEOUT)
                remote.connect((address, port))
                remote.settimeout(None)
            except Exception as err:
                logger.error("%s CONNECT %s:%s%s path=direct → %s"
                             % (self.cid, address, port, self._ipnote(), _err_text(err)))
                errno_val = getattr(err, 'errno', None)
                rep = {
                    errno.ECONNREFUSED: 0x05,
                    errno.ENETUNREACH: 0x03,
                    errno.EHOSTUNREACH: 0x04,
                    errno.ETIMEDOUT: 0x06,
                }.get(errno_val, 0x01)
                if isinstance(err, socket.timeout):
                    rep = 0x06
                self.sendall(self.request, self.generate_failed_reply(rep))
                return

            logger.info('%s CONNECT %s:%s%s path=direct → ok' % (self.cid, address, port, self._ipnote()))
            bind_address = remote.getsockname()
            reply = self._pack_reply(0x00, bind_address[0], bind_address[1])
            self.sendall(self.request, reply)
            self.exchange_loop(self.request, remote)

    def handle_dns_split(self, address):
        """DNS-split path: answer RFC 7766 TCP-DNS messages ourselves.

        `address` is the DNS server IP from the SOCKS request — it becomes the
        external-path server (pinned to -I). Supports pipelining: sequential
        request->response until the client closes the connection."""
        # Immediate SOCKS success so sing-box starts sending DNS data. The BND
        # address is a placeholder: there is no upstream socket on this path.
        self.sendall(self.request, self._pack_reply(0x00, '0.0.0.0', 0))

        # handle() removed the handshake timeout before dispatch; without a
        # limit an idle-but-open DNS connection would pin this handler thread
        # forever. The timeout persists across iterations, so every pipelined
        # message gets a fresh DNS_IDLE_TIMEOUT window.
        self.request.settimeout(DNS_IDLE_TIMEOUT)

        while True:
            # 3-step EOF discrimination (spec 5.3): (a) one byte of the length
            # prefix; b'' here = clean close between messages -> silent exit.
            # An idle timeout here (BETWEEN messages) is likewise a clean
            # close, not an anomaly. Raw recv: self.recv would wrap the
            # timeout into ConnectionInterrupted before we can tell it apart.
            try:
                first = self.request.recv(1)
            except socket.timeout:
                logger.debug('%s DNS connection idle for %ds, closing'
                             % (self.cid, DNS_IDLE_TIMEOUT))
                return
            except Exception as e:
                raise ConnectionInterrupted('recv failed: %s' % e)
            if first == b'':
                return
            # (b) rest of the prefix + body; a tear here is a real anomaly and
            # recvall raises ConnectionInterrupted.
            rest = self.recvall(self.request, 1)
            (msg_len,) = struct.unpack('!H', first + rest)
            query_wire = self.recvall(self.request, msg_len)

            response_wire = dns_split.resolve_split(
                query_wire,
                external_iface=BIND_INTERFACE,
                external_dns=address,
                direct_nets=DIRECT_NETS,
                default_dns_source=DNS_SPLIT_SOURCE,
                cache=self.server.dns_cache,
                internal_domains=INTERNAL_DOMAINS,
                client_id=self.cid)
            if response_wire is None:
                # Unparseable query / question count != 1: cannot even build
                # a SERVFAIL with the right ID — close the connection.
                logger.info("%s DNS unparseable, closing" % self.cid)
                return
            self.sendall(self.request,
                         struct.pack('!H', len(response_wire)) + response_wire)

    # ------------------------------------------------------------------
    # UDP ASSOCIATE support (RFC 1928)
    # ------------------------------------------------------------------

    def _pack_reply(self, rep, host, port):
        """Build a SOCKS5 command reply with an IPv4 or IPv6 BND address."""
        if ':' in host:
            atyp = SOCKS5_ATYPE_IPV6
            addr = socket.inet_pton(socket.AF_INET6, host)
        else:
            atyp = SOCKS5_ATYPE_IPV4
            addr = socket.inet_aton(host)
        return struct.pack('!BBBB', SOCKS_VERSION, rep, 0, atyp) + addr + struct.pack('!H', port)

    def handle_udp_associate(self, client_decl_addr, client_decl_port):
        # Per RFC 1928 the association lives for the lifetime of this TCP control
        # connection. We advertise a UDP relay endpoint the client can actually
        # reach: the local address of the control connection (127.0.0.1 for a
        # loopback client), NOT the machine's LAN/outbound IP. Advertising the LAN
        # IP breaks clients whose UDP socket is bound to loopback, especially on
        # macOS where a loopback-source -> LAN-dest send fails with EADDRNOTAVAIL.
        control = self.request

        # SOCKS5_UDP_BIND lets the operator force the address if ever needed; it
        # drives BOTH the bind and the advertised BND so the reply source matches
        # relayEndpoint (otherwise the client drops replies by its source check).
        bind_ip = os.environ.get('SOCKS5_UDP_BIND') or control.getsockname()[0]
        fam = socket.AF_INET6 if ':' in bind_ip else socket.AF_INET

        client_sock = socket.socket(fam, socket.SOCK_DGRAM)
        try:
            client_sock.bind((bind_ip, 0))
        except OSError as e:
            logger.error("%s UDP bind failed on %s: %s" % (self.cid, bind_ip, e))
            self.sendall(control, self.generate_failed_reply(0x01))  # general failure
            client_sock.close()
            return

        bnd_ip, bnd_port = client_sock.getsockname()[0], client_sock.getsockname()[1]
        # Never advertise a wildcard: a client that takes BND.ADDR literally would
        # try to send to 0.0.0.0/:: and get EADDRNOTAVAIL.
        if bnd_ip in ('0.0.0.0', '::'):
            bnd_ip = '127.0.0.1' if fam == socket.AF_INET else '::1'

        upstream_tcp = None
        upstream_udp = None
        up_ip = up_port = None
        try:
            if self.proxy_host and self.proxy_port:
                try:
                    upstream_tcp, upstream_udp, up_ip, up_port = self._upstream_udp_associate()
                except (ConnectionInterrupted, OSError) as e:
                    logger.error("%s UDP upstream associate failed: %s" % (self.cid, e))
                    self.sendall(control, self.generate_failed_reply(0x01))
                    client_sock.close()
                    return

            reply = self._pack_reply(0x00, bnd_ip, bnd_port)
            # This log line is the fastest way to confirm what the client receives
            # as relayEndpoint. If reply-bytes show 7f000001 but the client still
            # fails, the fault is client-side; if it shows a LAN IP, you're running
            # a stale process, not this code.
            logger.info("%s UDP ASSOCIATE → %s:%d (reply-bytes=%s)%s" % (
                self.cid, bnd_ip, bnd_port, reply.hex(),
                "" if upstream_tcp is None else " -> upstream %s:%d" % (up_ip, up_port)))
            self.sendall(control, reply)

            if upstream_tcp is not None:
                self._udp_relay_chained(control, client_sock, upstream_tcp, upstream_udp, up_ip, up_port)
            else:
                self._udp_relay_direct(control, client_sock)
        finally:
            for s in (client_sock, upstream_udp, upstream_tcp):
                if s is not None:
                    try: s.close()
                    except Exception: pass
            logger.debug("%s UDP closed" % self.cid)

    def _udp_relay_direct(self, control, client_sock):
        """Relay UDP datagrams directly between the client and target hosts."""
        sel = selectors.DefaultSelector()
        control.setblocking(False)
        client_sock.setblocking(False)
        try:
            control.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        except OSError:
            pass
        sel.register(control, selectors.EVENT_READ, 'control')
        sel.register(client_sock, selectors.EVENT_READ, 'client')

        remote_socks = {}      # address family -> outbound UDP socket
        contacted_ips = set()  # destination IPs contacted (unsolicited-reply guard)
        resolve_cache = {}     # host -> (family, sockaddr, expiry)
        client_addr = None     # learned from the first datagram

        def remote_for(family):
            s = remote_socks.get(family)
            if s is None:
                s = socket.socket(family, socket.SOCK_DGRAM)
                bind_socket_to_interface(s, BIND_INTERFACE)  # pin outbound UDP
                s.setblocking(False)
                remote_socks[family] = s
                sel.register(s, selectors.EVENT_READ, 'remote')
            return s

        def resolve(host, port):
            now = time.time()
            cached = resolve_cache.get((host, port))
            if cached and cached[2] > now:
                return cached[0], cached[1]
            family, _, _, _, sockaddr = socket.getaddrinfo(host, port, 0, socket.SOCK_DGRAM)[0]
            resolve_cache[(host, port)] = (family, sockaddr, now + DNS_CACHE_TTL)
            return family, sockaddr

        try:
            while True:
                for key, _ in sel.select():
                    tag = key.data
                    if tag == 'control':
                        # Any readable event on the control channel that yields
                        # no data (or errors) means the association is over.
                        try:
                            if not control.recv(UDP_BUFFER_SIZE):
                                return
                        except OSError:
                            return
                    elif tag == 'client':
                        try:
                            packet, addr = client_sock.recvfrom(UDP_BUFFER_SIZE)
                        except OSError:
                            continue
                        if client_addr is None:
                            client_addr = addr
                        elif addr != client_addr:
                            continue  # only the associated client may send
                        parsed = parse_udp_datagram(packet)
                        if parsed is None:
                            continue
                        frag, dst_host, dst_port, payload = parsed
                        if frag != 0:
                            continue  # fragmentation is optional; we drop fragments
                        try:
                            family, sockaddr = resolve(dst_host, dst_port)
                        except OSError:
                            continue
                        try:
                            remote_for(family).sendto(payload, sockaddr)
                            contacted_ips.add(sockaddr[0])
                        except OSError:
                            continue
                    else:  # 'remote' -> reply coming back from a target host
                        try:
                            data, src = key.fileobj.recvfrom(UDP_BUFFER_SIZE)
                        except OSError:
                            continue
                        if client_addr is None:
                            continue
                        src_ip, src_port = src[0], src[1]
                        if src_ip not in contacted_ips:
                            continue  # drop unsolicited datagrams
                        header = build_udp_datagram_header(src_ip, src_port)
                        try:
                            client_sock.sendto(header + data, client_addr)
                        except OSError:
                            continue
        finally:
            for s in remote_socks.values():
                try: s.close()
                except Exception: pass
            sel.close()

    def _udp_relay_chained(self, control, client_sock, upstream_tcp, upstream_udp, up_ip, up_port):
        """Relay UDP datagrams through an upstream SOCKS5 proxy.

        Both hops speak the identical RFC 1928 UDP datagram format, so the
        encapsulated datagrams are forwarded verbatim in each direction.
        """
        sel = selectors.DefaultSelector()
        for s in (control, upstream_tcp, client_sock, upstream_udp):
            s.setblocking(False)
        for s in (control, upstream_tcp):
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            except OSError:
                pass
        sel.register(control, selectors.EVENT_READ, 'control')
        sel.register(upstream_tcp, selectors.EVENT_READ, 'upstream_ctrl')
        sel.register(client_sock, selectors.EVENT_READ, 'client')
        sel.register(upstream_udp, selectors.EVENT_READ, 'upstream_udp')

        client_addr = None
        up_target = (up_ip, up_port)
        try:
            while True:
                for key, _ in sel.select():
                    tag = key.data
                    if tag == 'control':
                        try:
                            if not control.recv(UDP_BUFFER_SIZE):
                                return
                        except OSError:
                            return
                    elif tag == 'upstream_ctrl':
                        try:
                            if not upstream_tcp.recv(UDP_BUFFER_SIZE):
                                return  # upstream tore down the association
                        except OSError:
                            return
                    elif tag == 'client':
                        try:
                            packet, addr = client_sock.recvfrom(UDP_BUFFER_SIZE)
                        except OSError:
                            continue
                        if client_addr is None:
                            client_addr = addr
                        elif addr != client_addr:
                            continue
                        # Already RFC1928-encapsulated with the final destination:
                        # forward verbatim to the upstream relay.
                        try:
                            upstream_udp.sendto(packet, up_target)
                        except OSError:
                            continue
                    else:  # 'upstream_udp'
                        try:
                            data, src = upstream_udp.recvfrom(UDP_BUFFER_SIZE)
                        except OSError:
                            continue
                        if src[0] != up_ip:
                            continue  # only accept from the upstream relay
                        if client_addr is None:
                            continue
                        # Upstream reply is already encapsulated: pass through.
                        try:
                            client_sock.sendto(data, client_addr)
                        except OSError:
                            continue
        finally:
            sel.close()

    def _upstream_connect_tcp(self):
        """Open a TCP control connection to the upstream proxy and negotiate
        authentication (NOAUTH or USERNAME/PASSWORD, RFC 1929)."""
        # Resolve the upstream and connect through the configured interface.
        # We build the socket by hand (instead of create_connection) so the
        # interface pin is applied BEFORE connect().
        addrinfo = socket.getaddrinfo(self.proxy_host, self.proxy_port,
                                      0, socket.SOCK_STREAM)
        sock = None
        last_err = None
        for family, socktype, proto, _, sockaddr in addrinfo:
            try:
                sock = socket.socket(family, socktype, proto)
                sock.settimeout(UPSTREAM_HANDSHAKE_TIMEOUT)
                bind_socket_to_interface(sock, BIND_INTERFACE)
                sock.connect(sockaddr)
                break
            except (OSError, ConnectionInterrupted) as e:
                last_err = e
                if sock is not None:
                    sock.close()
                    sock = None
                # A failed interface bind is an absolute constraint, not a
                # per-address transient — don't try further addresses.
                if isinstance(e, ConnectionInterrupted):
                    raise
        if sock is None:
            raise ConnectionInterrupted('cannot reach upstream proxy: %s' % last_err)
        if self.proxy_username and self.proxy_password:
            methods = bytes([SOCKS5_METHOD_NOAUTH, SOCKS5_METHOD_USERPASS])
        else:
            methods = bytes([SOCKS5_METHOD_NOAUTH])
        self.sendall(sock, struct.pack('!BB', SOCKS_VERSION, len(methods)) + methods)

        ver, method = struct.unpack('!BB', self.recvall(sock, 2))
        if ver != SOCKS_VERSION:
            raise ConnectionInterrupted('upstream: bad version %d' % ver)

        if method == SOCKS5_METHOD_USERPASS:
            if not (self.proxy_username and self.proxy_password):
                raise ConnectionInterrupted('upstream requires user/pass but none configured')
            u = self.proxy_username.encode('utf-8')
            p = self.proxy_password.encode('utf-8')
            if len(u) > 255 or len(p) > 255:
                raise ConnectionInterrupted('upstream credentials exceed the RFC 1929 255-byte limit')
            self.sendall(sock, struct.pack('!B', 1) +
                         struct.pack('!B', len(u)) + u +
                         struct.pack('!B', len(p)) + p)
            _, status = struct.unpack('!BB', self.recvall(sock, 2))
            if status != 0:
                raise ConnectionInterrupted('upstream authentication rejected')
        elif method != SOCKS5_METHOD_NOAUTH:
            raise ConnectionInterrupted('upstream: no acceptable auth method (0x%02x)' % method)
        return sock

    def _upstream_udp_associate(self):
        """Perform UDP ASSOCIATE against the upstream proxy.

        Creates and binds the outbound UDP socket FIRST, then declares its real
        local IP:port in the ASSOCIATE request's DST field, and sends every
        datagram of the association from that same socket. This is required by
        Xray/v2rayNG socks inbounds, which associate the UDP session by the
        datagram source address and will not deliver return traffic to a source
        that differs from the one they saw / that was declared.

        Returns (control_socket, upstream_udp_socket, bnd_ip, bnd_port).
        """
        sock = self._upstream_connect_tcp()
        try:
            # The TCP control socket is already pinned to BIND_INTERFACE, so its
            # local IP is the chosen interface's address. Binding the UDP socket
            # to that same local_ip pins it to the same interface — no extra
            # device-bind needed (and avoids double-binding conflicts).
            local_ip = sock.getsockname()[0]

            ufam = socket.AF_INET6 if ':' in local_ip else socket.AF_INET
            upstream_udp = socket.socket(ufam, socket.SOCK_DGRAM)
        except Exception:
            try: sock.close()
            except Exception: pass
            raise
        try:
            upstream_udp.bind((local_ip, 0))
            src_ip, src_port = upstream_udp.getsockname()[0], upstream_udp.getsockname()[1]

            # Declare our real UDP source in DST.ADDR/DST.PORT (not 0.0.0.0:0).
            if ufam == socket.AF_INET6:
                atyp = SOCKS5_ATYPE_IPV6
                addr = socket.inet_pton(socket.AF_INET6, src_ip)
            else:
                atyp = SOCKS5_ATYPE_IPV4
                addr = socket.inet_aton(src_ip)
            request = struct.pack('!BBBB', SOCKS_VERSION, SOCKS5_CMD_UDP_ASSOCIATE, 0, atyp) \
                      + addr + struct.pack('!H', src_port)
            self.sendall(sock, request)

            ver, rep, _, atyp = struct.unpack('!BBBB', self.recvall(sock, 4))
            if ver != SOCKS_VERSION or rep != 0x00:
                raise ConnectionInterrupted('upstream UDP ASSOCIATE rejected (rep=0x%02x)' % rep)

            if atyp == SOCKS5_ATYPE_IPV4:
                ip = socket.inet_ntoa(self.recvall(sock, 4))
            elif atyp == SOCKS5_ATYPE_IPV6:
                ip = socket.inet_ntop(socket.AF_INET6, self.recvall(sock, 16))
            elif atyp == SOCKS5_ATYPE_DOMAIN:
                dlen = self.recvall(sock, 1)[0]
                host = self.recvall(sock, dlen).decode('ascii')
                ip = socket.getaddrinfo(host, None, 0, socket.SOCK_DGRAM)[0][4][0]
            else:
                raise ConnectionInterrupted('upstream returned unknown ATYP 0x%02x' % atyp)
            port = struct.unpack('!H', self.recvall(sock, 2))[0]

            # Zero BND.ADDR means "same host as the control connection".
            if ip in ('0.0.0.0', '::'):
                ip = sock.getpeername()[0]

            sock.settimeout(None)
            return sock, upstream_udp, ip, port
        except Exception:
            # Never leak either socket on a failed association.
            try: upstream_udp.close()
            except Exception: pass
            try: sock.close()
            except Exception: pass
            raise

    def verify_credentials(self):
        version = self.recvall(self.request, 1)[0]
        if version != 1:
            raise ConnectionInterrupted('unsupported auth subnegotiation version: %d' % version)

        username_len = self.recvall(self.request, 1)[0]
        username = self.recvall(self.request, username_len).decode('utf-8')

        password_len = self.recvall(self.request, 1)[0]
        password = self.recvall(self.request, password_len).decode('utf-8')

        if username == self.username and password == self.password:
            # success, status = 0
            response = struct.pack("!BB", version, 0)
            self.sendall(self.request, response)
            return True

        # failure, status != 0
        response = struct.pack("!BB", version, 0xFF)
        self.sendall(self.request, response)
        return False

    def generate_failed_reply(self, error_number):
        return struct.pack("!BBBBIH", SOCKS_VERSION, error_number, 0, SOCKS5_ATYPE_IPV4, 0, 0)

    def exchange_loop(self, client, remote):
        # Bidirectional non-blocking relay. Both sockets are non-blocking, so a
        # plain sock.sendall() is wrong: when a peer's send buffer fills (a slow
        # consumer / backpressure, e.g. a long streaming response) sendall raises
        # EWOULDBLOCK/EAGAIN and the connection would be torn down mid-stream.
        # Instead we buffer unsent bytes per direction and only write when the
        # destination socket reports itself writable.

        # Enable TCP keepalive so a silently-dead peer (the upstream/VPN dropped
        # the flow with no FIN/RST) is detected and its sockets reaped, instead
        # of this handler blocking in select() forever and leaking fds. Keepalive
        # only tears down genuinely unreachable peers: a live-but-idle connection
        # answers the probes and stays up, so quiet long-lived tunnels are not
        # affected. Best-effort — never fatal, and skipped for socket types that
        # do not support the options (e.g. AF_UNIX in tests).
        for s in (client, remote):
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                if hasattr(socket, 'TCP_KEEPALIVE'):        # macOS: idle secs before probing
                    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPALIVE, 120)
                elif hasattr(socket, 'TCP_KEEPIDLE'):       # Linux equivalent
                    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 120)
            except OSError:
                pass

        sel = selectors.DefaultSelector()
        client.setblocking(False)
        remote.setblocking(False)

        peer = {client: remote, remote: client}
        # Outbound queue per socket: a deque of chunks plus a byte counter and an
        # offset into the head chunk. This makes both append and partial-drain
        # O(1) (no bytes concatenation, no O(n) memmove on every write) — which
        # matters for many concurrent high-throughput streams.
        outq = {client: collections.deque(), remote: collections.deque()}
        qlen = {client: 0, remote: 0}          # total bytes queued FOR this socket
        head_off = {client: 0, remote: 0}      # consumed offset into the head chunk
        read_open = {client: True, remote: True}
        wr_shut = {client: False, remote: False}   # did we already FIN this socket?
        MAX_BUFFER = 1 << 20                   # 1 MiB backpressure cap per direction

        def reregister(sock):
            events = 0
            # Read from sock only while its own read side is open and the peer's
            # outbound queue is not already saturated (flow control).
            if read_open[sock] and qlen[peer[sock]] < MAX_BUFFER:
                events |= selectors.EVENT_READ
            if qlen[sock]:
                events |= selectors.EVENT_WRITE
            if events:
                if sock in sel.get_map():
                    sel.modify(sock, events)
                else:
                    sel.register(sock, events)
            elif sock in sel.get_map():
                sel.unregister(sock)

        def maybe_shutdown(dst):
            # Once the source (peer[dst]) has closed its read side and every
            # buffered byte has been written to dst, propagate the FIN so dst's
            # remote peer learns the stream ended (fixes EOF-terminated protocols
            # hanging: HTTP/1.0, raw TCP tunnels, etc.).
            if (not read_open[peer[dst]] and not qlen[dst] and not wr_shut[dst]):
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                wr_shut[dst] = True

        reregister(client)
        reregister(remote)

        try:
            while sel.get_map():
                for key, mask in sel.select():
                    sock = key.fileobj
                    dst = peer[sock]
                    if mask & selectors.EVENT_READ:
                        try:
                            data = sock.recv(65536)
                        except (BlockingIOError, InterruptedError):
                            data = None
                        except OSError:
                            data = b''            # error -> treat as EOF this side
                        if data:
                            outq[dst].append(data)
                            qlen[dst] += len(data)
                        elif data is not None:
                            read_open[sock] = False   # peer closed its send side
                    if mask & selectors.EVENT_WRITE and qlen[sock]:
                        chunk = outq[sock][0]
                        view = memoryview(chunk)[head_off[sock]:]
                        try:
                            sent = sock.send(view)
                        except (BlockingIOError, InterruptedError):
                            sent = 0              # retry on next EVENT_WRITE
                        except OSError:
                            return                # write side gone -> done
                        if sent:
                            qlen[sock] -= sent
                            if sent == len(view):
                                outq[sock].popleft()   # head fully written
                                head_off[sock] = 0
                            else:
                                head_off[sock] += sent  # partial: advance offset

                    # Propagate half-close in both directions where applicable.
                    maybe_shutdown(sock)
                    maybe_shutdown(dst)
                    reregister(sock)
                    reregister(dst)

                    # Done when both read sides are closed and both queues drained.
                    if (not read_open[client] and not read_open[remote]
                            and not qlen[client] and not qlen[remote]):
                        return
        finally:
            sel.close()


def _parse_listen(spec):
    """Parse a LISTEN spec 'host:port' (rsplit for IPv6 literals). '' -> localhost,
    '*' -> 0.0.0.0."""
    host, port = spec.rsplit(":", 1)
    host = host.strip("[]")
    if host == "":
        host = 'localhost'
    elif host == "*":
        host = '0.0.0.0'
    return host, int(port)


_BOOL_TRUE = ('1', 'true', 'yes', 'on')
_BOOL_FALSE = ('0', 'false', 'no', 'off')


def _parse_dns_split_value(value, from_cli):
    """Parse a non-None --dns-split / DNS_SPLIT value into a source tuple.

    Returns None (disabled), ('file', path) or ('ip', addr). Order matters
    (spec 3.3.2): boolean-likes are checked BEFORE ip_address ('1' is not a
    valid IP but is a valid — wrong — file name), then IP, then file path.
    The empty string means "enabled, system resolv.conf" for CLI (const='')
    but "not set, disabled" for env."""
    import ipaddress
    v = value.strip()
    if v == '':
        return ('file', '/etc/resolv.conf') if from_cli else None
    low = v.lower()
    if low in _BOOL_TRUE:
        return ('file', '/etc/resolv.conf')
    if low in _BOOL_FALSE:
        return None
    try:
        ipaddress.ip_address(v)
        return ('ip', v)
    except ValueError:
        return ('file', v)


def _parse_direct_nets(values):
    """Parse CIDR strings (each possibly comma-separated) into ip_network
    objects. An invalid CIDR is a startup error, not a silent skip."""
    import ipaddress
    nets = []
    for value in values:
        for part in value.split(','):
            part = part.strip()
            if not part:
                continue
            nets.append(ipaddress.ip_network(part, strict=False))
    return nets


def _parse_internal_domains(values, split_commas):
    """Parse --internal-domain / INTERNAL_DOMAINS values into compiled regexp
    patterns via dns_split.parse_internal_domains (spec 3.3.2a). An invalid
    regexp is a startup error, exactly like an invalid CIDR in
    _parse_direct_nets -- not a silent skip.

    split_commas: False for CLI values (one occurrence = ONE whole pattern —
    a comma may be regexp syntax like '.{0,5}' and splitting would silently
    break it), True for the env value (comma-separated list).

    dnspython is only imported here, lazily: resolve_config()/the relay must
    still start without it when no --internal-domain/INTERNAL_DOMAINS is
    given at all (the module-level `import dns_split` in main() stays
    conditional on --dns-split being enabled)."""
    if not any(v.strip() for v in values):
        return []
    try:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import dns_split as _dns_split
    except ImportError as e:
        raise ValueError("--internal-domain/INTERNAL_DOMAINS requires the "
                          "'dnspython' package (pip install dnspython): %s" % e)
    return _dns_split.parse_internal_domains(values, split_commas=split_commas)


def _build_parser():
    import argparse
    parser = argparse.ArgumentParser(
        prog='socks-relay.py',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description='A SOCKS5 server that optionally relays to an upstream SOCKS5 '
                    'proxy. Handles TCP CONNECT and UDP ASSOCIATE.',
        epilog="""\
interface pinning
  -I/--interface forces every OUTBOUND connection (to the target host, or to the
  upstream proxy when SOCKS5_SERVER is set) out through a specific network
  interface, the way `curl --interface` does. Accepts an interface NAME
  (eth0, en0, Ethernet) or an IP address assigned to it.

  Per-platform mechanism (chosen automatically):
    Linux    SO_BINDTODEVICE by name   (needs root / CAP_NET_RAW)
    macOS    IP_BOUND_IF by index
    Windows  IP_UNICAST_IF by index
    any OS   an IP argument binds the source address (most portable)
  If the name cannot be honoured, the relay refuses the connection rather than
  leaking traffic onto the wrong interface.

routing extensions
  --direct-net CIDR      destinations inside CIDR are connected DIRECTLY via
                         the host routing table (no upstream, no -I).
                         Repeatable; also comma-separated. Env: DIRECT_NETS.
  --dns-split[=SOURCE]   answer TCP:53 DNS itself, racing the external path
                         (-I, server from the request) against the default
                         path (host table, server from SOURCE); the answer is
                         chosen by the --direct-net mask. SOURCE: empty =
                         system /etc/resolv.conf, a path = that resolv.conf
                         file (read dynamically), an IP = that server.
                         0/false/no/off disables (overrides env DNS_SPLIT).
                         Requires -I (no-op without it) and dnspython.
                         Prefer the --dns-split=SOURCE form: a separate
                         argument would swallow the listen address.
  --internal-domain RE   allowlist of REGEXP patterns for query names allowed
                         to use the default (internal) path under --dns-split;
                         matched with re.match (start-anchored; add '$' for a
                         strict end) against the bare lowercase hostname
                         (no trailing dot; IDN stays punycode). A name
                         matching no pattern uses the external path only
                         (the default/internal DNS is not asked). Repeatable; one
                         occurrence = ONE pattern, commas are NOT separators
                         (they may be regexp syntax like '.{0,5}'). Env:
                         INTERNAL_DOMAINS *is* comma-separated (CLI replaces,
                         not merges). Invalid regexp = startup error; a
                         match-everything pattern ('.*') only warns.
                         Empty/unset = no restriction (both paths for every
                         name, the original behaviour).

environment variables (CLI arguments take precedence)
  SERVER_USER / SERVER_PASSWORD    require USERNAME/PASSWORD auth from clients
  SOCKS5_SERVER host:port          upstream SOCKS5 proxy to relay through
  SOCKS5_USER / SOCKS5_PASSWORD    credentials for the upstream proxy
  SOCKS5_UDP_BIND ip               force the advertised UDP relay bind address
  BIND_INTERFACE name|ip           like -I
  DIRECT_NETS cidr[,cidr...]       like --direct-net (CLI replaces, not merges)
  DNS_SPLIT [source]               like --dns-split (empty = disabled)
  INTERNAL_DOMAINS re[,re...]      like --internal-domain, but comma-separated
                                   (CLI replaces, not merges; a comma inside
                                   a regexp quantifier is CLI-only)
  LOG_LEVEL debug|info             logging level (CLI --debug/-v overrides;
                                   default info)
  (passwords are best kept in env: CLI arguments are visible in `ps`)

examples
  socks-relay.py 127.0.0.1:1080
  socks-relay.py '*:1080' --interface eth0
  SOCKS5_SERVER=proxy:1080 socks-relay.py localhost:1080 -I en0
  socks-relay.py localhost:1080 -I en0 --direct-net 10.0.0.0/8 --dns-split
""")
    parser.add_argument('listen', metavar='[HOST]:PORT',
                        help="address to listen on; HOST '' = localhost, '*' = all interfaces")
    parser.add_argument('-I', '--interface', metavar='NAME|IP', default=None,
                        help='pin all outbound connections to this interface (name or IP)')
    parser.add_argument('-v', '--debug', action='store_true', default=False,
                        help='enable DEBUG logging (overrides env LOG_LEVEL; default INFO)')
    parser.add_argument('--direct-net', metavar='CIDR', action='append', default=None,
                        help='connect destinations inside CIDR directly via the host '
                             'routing table (repeatable; env DIRECT_NETS)')
    parser.add_argument('--dns-split', metavar='SOURCE', nargs='?', const='', default=None,
                        help='enable DNS-split; SOURCE = resolv.conf path or DNS IP '
                             '(default: system /etc/resolv.conf; env DNS_SPLIT)')
    parser.add_argument('--internal-domain', metavar='REGEXP', action='append', default=None,
                        help='allowlist regexp for query names allowed to use the '
                             'default (internal) path under --dns-split; re.match '
                             'against the bare lowercase hostname; one occurrence '
                             '= one pattern, commas NOT split (repeatable; env '
                             'INTERNAL_DOMAINS is comma-separated)')
    parser.add_argument('--server-user', default=None, help='override env SERVER_USER')
    parser.add_argument('--server-password', default=None, help='override env SERVER_PASSWORD')
    parser.add_argument('--socks5-server', metavar='HOST:PORT', default=None,
                        help='override env SOCKS5_SERVER')
    parser.add_argument('--socks5-user', default=None, help='override env SOCKS5_USER')
    parser.add_argument('--socks5-password', default=None, help='override env SOCKS5_PASSWORD')
    parser.add_argument('--socks5-udp-bind', metavar='IP', default=None,
                        help='override env SOCKS5_UDP_BIND')
    return parser


def resolve_config(argv=None, environ=None):
    """Parse CLI + env into the effective configuration (CLI wins over env).

    Separated from main() so tests can exercise precedence rules without
    starting a server. Returns a dict:
      listen           raw listen spec string
      bind_interface   str | None
      direct_nets      list of ip_network (CLI list REPLACES env, no merge)
      dns_split_source None | ('file', path) | ('ip', addr)
      internal_domains list of compiled regexp patterns (CLI list REPLACES
                       env, no merge; CLI keeps commas, env splits on them);
                       empty = no restriction (spec 3.3.2a)
      env_overrides    {ENV_NAME: value} for CLI-overridden legacy params
                       (to be injected into os.environ before serve_forever)
    """
    if environ is None:
        environ = os.environ
    parser = _build_parser()
    args = parser.parse_args(argv)

    # Scalar: CLI if given, else env, else default.
    bind_interface = args.interface
    if bind_interface is None:
        bind_interface = environ.get('BIND_INTERFACE') or None

    # List: the CLI list REPLACES the env value entirely; empty env = empty list.
    if args.direct_net is not None:
        raw_nets = args.direct_net
    else:
        raw_nets = [environ.get('DIRECT_NETS', '')]
    try:
        direct_nets = _parse_direct_nets(raw_nets)
    except ValueError as e:
        parser.error("invalid --direct-net / DIRECT_NETS value: %s" % e)

    # DNS-split: CLI value (const='' when flag given bare) wins over env;
    # empty/unset env = disabled.
    if args.dns_split is not None:
        dns_split_source = _parse_dns_split_value(args.dns_split, from_cli=True)
    else:
        env_val = environ.get('DNS_SPLIT', '')
        if env_val == '':
            dns_split_source = None
        else:
            dns_split_source = _parse_dns_split_value(env_val, from_cli=False)

    # List: same replace-not-merge rule as direct_nets; empty env = no
    # restriction. Splitting differs by source (spec 3.3.2a): CLI = one
    # occurrence per pattern (commas kept intact — regexp syntax), env =
    # comma-separated.
    if args.internal_domain is not None:
        raw_domains, split_commas = args.internal_domain, False
    else:
        raw_domains, split_commas = [environ.get('INTERNAL_DOMAINS', '')], True
    try:
        internal_domains = _parse_internal_domains(raw_domains, split_commas)
    except ValueError as e:
        parser.error("invalid --internal-domain / INTERNAL_DOMAINS value: %s" % e)

    # Log level: CLI --debug/-v wins; else env LOG_LEVEL (debug/info,
    # case-insensitive); default INFO (spec section 3).
    if args.debug:
        debug = True
    else:
        debug = environ.get('LOG_LEVEL', '').strip().lower() == 'debug'

    env_overrides = {}
    for env_name, cli_val in (
            ('SERVER_USER', args.server_user),
            ('SERVER_PASSWORD', args.server_password),
            ('SOCKS5_SERVER', args.socks5_server),
            ('SOCKS5_USER', args.socks5_user),
            ('SOCKS5_PASSWORD', args.socks5_password),
            ('SOCKS5_UDP_BIND', args.socks5_udp_bind)):
        if cli_val is not None:
            env_overrides[env_name] = cli_val

    return {
        'listen': args.listen,
        'bind_interface': bind_interface,
        'direct_nets': direct_nets,
        'dns_split_source': dns_split_source,
        'internal_domains': internal_domains,
        'debug': debug,
        'env_overrides': env_overrides,
        '_parser': parser,
    }


def main(argv=None):
    config = resolve_config(argv)
    parser = config['_parser']

    global BIND_INTERFACE, DIRECT_NETS, DNS_SPLIT_SOURCE, INTERNAL_DOMAINS, dns_split
    BIND_INTERFACE = config['bind_interface']
    DIRECT_NETS = config['direct_nets']
    DNS_SPLIT_SOURCE = config['dns_split_source']
    INTERNAL_DOMAINS = config['internal_domains']

    logger.setLevel(logging.DEBUG if config['debug'] else logging.INFO)

    try:
        host, port = _parse_listen(config['listen'])
    except (ValueError, IndexError):
        parser.error("invalid listen address %r (expected [HOST]:PORT)" % config['listen'])

    # CLI overrides of the legacy env-read parameters are injected into
    # os.environ BEFORE serve_forever(): setup() keeps reading env per
    # connection but now sees the CLI values (least invasive approach).
    for env_name, value in config['env_overrides'].items():
        os.environ[env_name] = value

    if DNS_SPLIT_SOURCE is not None and not BIND_INTERFACE:
        # Without -I the external and default paths would be identical (same
        # host routing table) — nothing to split.
        logger.warning("--dns-split is enabled but -I/--interface is not set: "
                       "DNS-split is a no-op, DNS follows the normal relay path")
    if INTERNAL_DOMAINS and DNS_SPLIT_SOURCE is None:
        # The allowlist only matters inside resolve_split (spec: zero-cost
        # when dns-split is off); without dns-split it is parsed but unused.
        logger.warning("--internal-domain/INTERNAL_DOMAINS is set but --dns-split "
                       "is not enabled: the allowlist has no effect")
    if DNS_SPLIT_SOURCE is not None:
        # dnspython is a precondition only for this mode: import lazily.
        try:
            sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
            import dns_split as _dns_split
        except ImportError as e:
            logger.error("--dns-split requires the 'dnspython' package "
                         "(pip install dnspython): %s" % e)
            sys.exit(1)
        dns_split = _dns_split
        dns_split.bind_socket_to_interface = bind_socket_to_interface
        kind, value = DNS_SPLIT_SOURCE
        if kind == 'file':
            probe = dns_split.default_dns_for(DNS_SPLIT_SOURCE)
            if probe is None:
                logger.warning("DNS-split default source %r is currently unusable "
                               "(missing/empty/loopback nameserver); the default "
                               "path will be skipped until it changes" % value)

    # One compact startup line with the effective configuration (spec 4.5).
    upstream = os.environ.get('SOCKS5_SERVER') or None
    parts = ['LISTEN %s:%d' % (host, port)]
    if BIND_INTERFACE:
        parts.append('iface=%s' % BIND_INTERFACE)
    if upstream:
        parts.append('upstream=%s' % upstream)
    if DIRECT_NETS:
        parts.append('direct-net=%s' % ','.join(str(n) for n in DIRECT_NETS))
    if DNS_SPLIT_SOURCE is not None:
        kind, value = DNS_SPLIT_SOURCE
        parts.append('dns-split=on(%s)' % value)
        if INTERNAL_DOMAINS:
            parts.append('allowlist=%s'
                         % ','.join(p.pattern for p in INTERNAL_DOMAINS))
    logger.info(' | '.join(parts))
    try:
        server = ThreadingTCPServer((host, port), SocksProxy)
    except OSError as e:
        if e.errno == errno.EADDRINUSE:
            logger.error("cannot bind %s:%d: %s" % (host, port, e))
            sys.exit(1)
        raise
    if DNS_SPLIT_SOURCE is not None:
        # Shared mutable state lives on the server object (handlers are
        # created per connection), unlike the immutable config globals.
        server.dns_cache = dns_split.DnsSplitCache()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Shutting down")
    finally:
        server.server_close()


if __name__ == '__main__':
    main()