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


import sys, os
import logging
import select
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


class ConnectionInterrupted(Exception):
    pass

class SocksProxy(BaseRequestHandler):

    def setup(self):
        super(SocksProxy, self).setup()
        self.request.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.username = os.environ.get('SERVER_USER', None)
        self.password = os.environ.get('SERVER_PASSWORD', None)
        proxy_server = os.environ.get('SOCKS5_SERVER', None)
        if proxy_server != None:
            self.proxy_host, self.proxy_port = proxy_server.split(":")
            self.proxy_port = int(self.proxy_port)
        else:
            self.proxy_host, self.proxy_port = (None, None)
        self.proxy_username = os.environ.get('SOCKS5_USER', None)
        self.proxy_password = os.environ.get('SOCKS5_PASSWORD', None)

    def finish(self):
        super(SocksProxy, self).finish()

    def recv(self, sock, n):
        try:
            return sock.recv(n)
        except Exception as e:
            raise ConnectionInterrupted('in recv() %s: %s' % (sock, e))

    def recvall(self, sock, n):
        parts = []
        total = 0
        while total < n:
            try:
                part = sock.recv(n - total)
            except Exception as e:
                raise ConnectionInterrupted('in recvall() %s: %s' % (sock, e))
            if len(part) == 0: break
            total += len(part)
            parts.append(part)
        if total < n:
            raise ConnectionInterrupted('in recvall() %s: unexpected end of stream' % sock)
        return b''.join(parts)

    def sendall(self, sock, msg):
        try:
            return sock.sendall(msg)
        except Exception as e:
            raise ConnectionInterrupted('sock.sendall %s: %s' % (sock, e))

    def handle(self):
        logger.info('client %s: Accepting connection: %s' % (self.client_address, self.request))
        try:
            # greeting header
            header = self.recvall(self.request, 2)
            version, nmethods = struct.unpack("!BB", header)

            # asserts socks 5
            assert version == SOCKS_VERSION
            assert nmethods > 0

            # get available methods
            methods = set(self.recvall(self.request, nmethods))

            # accept only NOAUTH or USERPASS auth
            if ((self.username and self.password and not SOCKS5_METHOD_USERPASS in methods) or
                (not SOCKS5_METHOD_NOAUTH in methods)):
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
            assert version == SOCKS_VERSION

            if address_type not in [SOCKS5_ATYPE_IPV4, SOCKS5_ATYPE_DOMAIN]:
                logger.error("client %s: Address Type not supported: %d (%s)" % (self.client_address, address_type, SOCKS5_ATYPES.get(address_type, "unknown")))
                reply = self.generate_failed_reply(0x08) # Address type not supported
                self.sendall(self.request, reply)
                return

            if address_type == SOCKS5_ATYPE_IPV4:
                address = socket.inet_ntoa(self.recvall(self.request, 4))
            elif address_type == SOCKS5_ATYPE_DOMAIN:
                domain_length = self.recvall(self.request, 1)[0]
                address = self.recvall(self.request, domain_length).decode('ascii')
            port = struct.unpack('!H', self.recvall(self.request, 2))[0]

            logger.info("client %s: Received command %d for %s:%s" % (self.client_address, cmd, address, port))

            # Dispatch on the requested command. CONNECT keeps the original
            # (unchanged) TCP relay path; UDP ASSOCIATE is the new UDP path.
            if cmd == SOCKS5_CMD_CONNECT:
                self.handle_connect(address, port)
            elif cmd == SOCKS5_CMD_UDP_ASSOCIATE:
                self.handle_udp_associate(address, port)
            else:
                logger.error("client %s: Command not supported: %d (%s)" % (self.client_address, cmd, SOCKS5_CMDS.get(cmd, "unknown")))
                reply = self.generate_failed_reply(0x07) # Command not supported
                self.sendall(self.request, reply)
                return
        except ConnectionInterrupted as e:
            logger.info("client %s: Connection interrupted: %s" % (self.client_address, e))
        finally:
            self.server.close_request(self.request)
            logger.info('client %s: Closed connection' % (self.client_address,))

    def handle_connect(self, address, port):
        # --- Original TCP relay logic, unchanged in behaviour ---
        if self.proxy_host and self.proxy_port:
            socket_class = socks.socksocket
        else:
            socket_class = socket.socket

        with socket_class() as remote:
            try:
                if self.proxy_host and self.proxy_port:
                    remote.set_proxy(socks.SOCKS5, self.proxy_host, self.proxy_port, username=self.proxy_username, password=self.proxy_password)
                remote.connect((address, port))
            except Exception as err:
                logger.error("client %s: could not connect to remote: %s" % (self.client_address, err))
                reply = self.generate_failed_reply(0x05) # Connection refused
                self.sendall(self.request, reply)
                return

            logger.info('client %s: Connected to %s:%s: %s' % (self.client_address, address, port, remote))

            bind_address = remote.getsockname()
            addr = struct.unpack("!I", socket.inet_aton(bind_address[0]))[0]
            port = bind_address[1]
            reply = struct.pack("!BBBBIH", SOCKS_VERSION, 0, 0, SOCKS5_ATYPE_IPV4, addr, port)
            self.sendall(self.request, reply)

            self.exchange_loop(self.request, remote)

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
            logger.error("client %s: cannot bind UDP relay socket on %s: %s" % (self.client_address, bind_ip, e))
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
                    logger.error("client %s: upstream UDP associate failed: %s" % (self.client_address, e))
                    self.sendall(control, self.generate_failed_reply(0x01))
                    client_sock.close()
                    return

            reply = self._pack_reply(0x00, bnd_ip, bnd_port)
            # This log line is the fastest way to confirm what the client receives
            # as relayEndpoint. If reply-bytes show 7f000001 but the client still
            # fails, the fault is client-side; if it shows a LAN IP, you're running
            # a stale process, not this code.
            logger.info("client %s: UDP ASSOCIATE advertising relayEndpoint %s:%d (reply-bytes=%s)%s" % (
                self.client_address, bnd_ip, bnd_port, reply.hex(),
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
            logger.info("client %s: UDP association closed" % (self.client_address,))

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
                s.setblocking(False)
                remote_socks[family] = s
                sel.register(s, selectors.EVENT_READ, 'remote')
            return s

        def resolve(host, port):
            now = time.time()
            cached = resolve_cache.get(host)
            if cached and cached[2] > now:
                return cached[0], cached[1]
            family, _, _, _, sockaddr = socket.getaddrinfo(host, port, 0, socket.SOCK_DGRAM)[0]
            resolve_cache[host] = (family, sockaddr, now + DNS_CACHE_TTL)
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
        sock = socket.create_connection((self.proxy_host, self.proxy_port),
                                        timeout=UPSTREAM_HANDSHAKE_TIMEOUT)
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
        local_ip = sock.getsockname()[0]  # same interface as the TCP control

        ufam = socket.AF_INET6 if ':' in local_ip else socket.AF_INET
        upstream_udp = socket.socket(ufam, socket.SOCK_DGRAM)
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
            upstream_udp.close()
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
            upstream_udp.close()
            raise ConnectionInterrupted('upstream returned unknown ATYP 0x%02x' % atyp)
        port = struct.unpack('!H', self.recvall(sock, 2))[0]

        # Zero BND.ADDR means "same host as the control connection".
        if ip in ('0.0.0.0', '::'):
            ip = sock.getpeername()[0]

        sock.settimeout(None)
        return sock, upstream_udp, ip, port

    def verify_credentials(self):
        version = self.recvall(self.request, 1)[0]
        assert version == 1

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
        sel = selectors.DefaultSelector()
        client.setblocking(False)
        remote.setblocking(False)

        peer = {client: remote, remote: client}
        outbuf = {client: b'', remote: b''}   # bytes queued FOR this socket
        read_open = {client: True, remote: True}
        MAX_BUFFER = 1 << 20                   # 1 MiB backpressure cap per direction

        def reregister(sock):
            events = 0
            # Read from sock only while its own read side is open and the peer's
            # outbound queue is not already saturated (flow control).
            if read_open[sock] and len(outbuf[peer[sock]]) < MAX_BUFFER:
                events |= selectors.EVENT_READ
            if outbuf[sock]:
                events |= selectors.EVENT_WRITE
            if events:
                if sock in sel.get_map():
                    sel.modify(sock, events)
                else:
                    sel.register(sock, events)
            elif sock in sel.get_map():
                sel.unregister(sock)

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
                            outbuf[dst] += data
                        elif data is not None:
                            read_open[sock] = False   # peer closed its send side
                    if mask & selectors.EVENT_WRITE and outbuf[sock]:
                        try:
                            sent = sock.send(outbuf[sock])
                            outbuf[sock] = outbuf[sock][sent:]
                        except (BlockingIOError, InterruptedError):
                            pass                  # retry on next EVENT_WRITE
                        except OSError:
                            return                # write side gone -> done

                    reregister(sock)
                    reregister(dst)

                    # Done when both read sides are closed and both queues drained.
                    if (not read_open[client] and not read_open[remote]
                            and not outbuf[client] and not outbuf[remote]):
                        return
        finally:
            sel.close()


if __name__ == '__main__':
    host, port = sys.argv[1].split(":")
    if host == "": host = 'localhost'
    elif host == "*": host = '0.0.0.0'
    port = int(port)
    logger.info("Socks relay listening for %s:%d" % (host, port))
    try:
        server = ThreadingTCPServer((host, port), SocksProxy)
    except OSError as e:
        if e.errno == 98:
            logger.error("cannot bind %s:%d: %s" % (host, port, e))
            sys.exit(1)
        raise
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Shutting down")
    finally:
        server.server_close()