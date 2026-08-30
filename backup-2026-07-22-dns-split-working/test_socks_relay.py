#!/usr/bin/env python3
"""End-to-end tests for socks-relay.py (direct mode, no upstream proxy).

Loads socks-relay.py in-process, starts the SOCKS5 server on an ephemeral port,
and drives real TCP CONNECT sessions through it against local target servers.
Covers the regression that motivated the relay rewrite (non-blocking sendall /
backpressure), TCP half-close (FIN) propagation, sustained bidirectional
transfer, tiny request/response, and the USERPASS auth path.

Run:  python3 test_socks_relay.py
Exits non-zero if any test fails. No third-party deps (pysocks is stubbed:
these tests exercise DIRECT mode only, which never imports the real 'socks').
"""

import sys
import types
import socket
import struct
import threading
import time
import hashlib
import importlib.util

# ---------------------------------------------------------------------------
# Load socks-relay.py as a module. It does `import socks` (pysocks) at top level,
# but DIRECT mode never uses it, so a stub is enough to import the file.
# ---------------------------------------------------------------------------
sys.modules.setdefault('socks', types.SimpleNamespace(SOCKS5=5, socksocket=socket.socket))
_spec = importlib.util.spec_from_file_location("relay", "socks-relay.py")
relay = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(relay)
relay.logger.setLevel(60)   # silence the relay's own logging during tests

# dns_split is imported directly (dnspython must be installed on the host).
import dns_split
import dns.message
import dns.rcode
import dns.rrset
import dns.flags
relay.dns_split = dns_split


def _deterministic(n, seed):
    """A reproducible pseudo-random byte string of length n."""
    return bytes((i * seed) & 0xff for i in range(n))


def start_server(env=None):
    """Start a relay server on an ephemeral port; return its port."""
    import os
    if env:
        os.environ.update(env)
    srv = relay.ThreadingTCPServer(('127.0.0.1', 0), relay.SocksProxy)
    port = srv.socket.getsockname()[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.2)
    return srv, port


def start_target(handler):
    """Start a one-shot TCP target server; return its port. `handler(conn)` runs
    in a thread with the accepted socket."""
    t = socket.socket()
    t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    t.bind(('127.0.0.1', 0))
    t.listen(1)
    port = t.getsockname()[1]

    def serve():
        conn, _ = t.accept()
        handler(conn)
    threading.Thread(target=serve, daemon=True).start()
    return port


def socks_connect(proxy_port, target_port):
    """Open a SOCKS5 NOAUTH CONNECT session through the proxy to 127.0.0.1:target."""
    s = socket.create_connection(('127.0.0.1', proxy_port), timeout=10)
    s.sendall(b'\x05\x01\x00')                       # greeting: 1 method, NOAUTH
    assert s.recv(2) == b'\x05\x00', "server did not select NOAUTH"
    s.sendall(b'\x05\x01\x00\x01' + socket.inet_aton('127.0.0.1')
              + struct.pack('!H', target_port))       # CONNECT IPv4
    rep = s.recv(10)
    assert rep[1] == 0, "CONNECT failed, reply code %d" % rep[1]
    return s


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_half_close_and_integrity(pp):
    """Target sends 3 MB then shutdown(WR): client must receive every byte AND
    observe EOF (FIN propagated). Guards the half-close bug."""
    payload = _deterministic(3_000_000, 2654435761)

    def handler(c):
        c.sendall(payload)
        c.shutdown(socket.SHUT_WR)
        time.sleep(4)
        c.close()
    tp = start_target(handler)
    s = socks_connect(pp, tp)
    s.settimeout(8)
    got = bytearray()
    eof = False
    try:
        while True:
            d = s.recv(65536)
            if not d:
                eof = True
                break
            got.extend(d)
    except socket.timeout:
        pass
    assert eof, "client never saw EOF (FIN not propagated)"
    assert bytes(got) == payload, "data corrupted or truncated (%d/%d)" % (len(got), len(payload))


def test_backpressure_integrity(pp):
    """Push 8 MB to a deliberately slow reader: no mid-stream teardown, full
    integrity. Guards the non-blocking sendall / EAGAIN bug."""
    payload = _deterministic(8_000_000, 40503)
    digest = hashlib.sha256()
    total = {'n': 0}
    done = threading.Event()

    def handler(c):
        while True:
            d = c.recv(1 << 20)
            if not d:
                break
            digest.update(d)
            total['n'] += len(d)
            time.sleep(0.0005)      # slow consumer -> fills the relay send buffer
        done.set()
    tp = start_target(handler)
    s = socks_connect(pp, tp)
    s.settimeout(30)
    s.sendall(payload)
    s.shutdown(socket.SHUT_WR)
    done.wait(25)
    assert total['n'] == len(payload), "byte count mismatch %d/%d" % (total['n'], len(payload))
    assert digest.hexdigest() == hashlib.sha256(payload).hexdigest(), "sha256 mismatch"


def test_bidirectional_integrity(pp):
    """Sustained simultaneous both-way transfer (echo). Mirrors the streaming
    workload that broke the original relay."""
    payload = _deterministic(4_000_000, 2246822519)

    def handler(c):
        got = 0
        try:
            while got < len(payload):
                d = c.recv(65536)
                if not d:
                    break
                got += len(d)
                c.sendall(d)         # echo back -> traffic in both directions
        except OSError:
            pass
        c.close()
    tp = start_target(handler)
    s = socks_connect(pp, tp)
    s.settimeout(20)
    back = bytearray()

    def reader():
        while len(back) < len(payload):
            try:
                d = s.recv(65536)
            except OSError:
                break
            if not d:
                break
            back.extend(d)
    r = threading.Thread(target=reader, daemon=True)
    r.start()
    s.sendall(payload)
    r.join(20)
    assert bytes(back) == payload, "echoed data mismatch (%d/%d)" % (len(back), len(payload))


def test_tiny_request(pp):
    """A small request/response — the case that worked even before the fix
    (regression guard)."""
    def handler(c):
        c.recv(100)
        c.sendall(b'OK')
        c.close()
    tp = start_target(handler)
    s = socks_connect(pp, tp)
    s.sendall(b'GET /\r\n')
    s.settimeout(5)
    assert s.recv(100) == b'OK', "tiny request/response failed"


def test_interface_bind_source_address(pp):
    """With BIND_INTERFACE set to a specific loopback IP, the relay's outbound
    connection to the target must originate FROM that IP (verifies the
    curl --interface-style pinning end-to-end via the portable bind-to-IP path)."""
    seen = {}

    def handler(c):
        seen['peer'] = c.getpeername()   # source address the relay connected FROM
        c.sendall(b'X')
        c.close()
    tp = start_target(handler)
    relay.BIND_INTERFACE = '127.0.0.1'
    try:
        s = socks_connect(pp, tp)
        s.settimeout(5)
        s.recv(10)
        time.sleep(0.1)
    finally:
        relay.BIND_INTERFACE = None
    assert seen.get('peer', ('', 0))[0] == '127.0.0.1', \
        "outbound did not originate from the pinned interface IP: %r" % (seen.get('peer'),)


def test_interface_bind_unknown_refuses():
    """An unresolvable interface name must make bind_socket_to_interface raise,
    so traffic never silently leaks onto the default interface."""
    s = socket.socket()
    try:
        raised = False
        try:
            relay.bind_socket_to_interface(s, 'definitely-not-an-iface-xyz')
        except (relay.ConnectionInterrupted, OSError):
            raised = True
        assert raised, "binding to an unknown interface should raise, not pass silently"
    finally:
        s.close()


def test_interface_bind_ipv6_literal():
    """An IPv6 literal spec must bind the source address, not fall through to the
    name path and fail (guards the IPv6-literal support fix)."""
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    try:
        relay.bind_socket_to_interface(s, '::1')
        assert s.getsockname()[0] == '::1', "IPv6 literal not bound: %r" % (s.getsockname(),)
    finally:
        s.close()


def test_interface_bind_device_name():
    """Binding by interface NAME must succeed on the loopback device where the
    platform supports it (Linux SO_BINDTODEVICE / macOS IP_BOUND_IF). Skipped
    where the loopback name differs or privileges are missing."""
    import sys
    lo = 'lo' if sys.platform.startswith('linux') else 'lo0'
    s = socket.socket()
    try:
        try:
            relay.bind_socket_to_interface(s, lo)
        except (relay.ConnectionInterrupted, OSError, PermissionError) as e:
            print("      (skipped device-name bind: %s)" % e)
            return
        # If it did not raise, the pin was applied. Nothing else to assert
        # portably (the effect is only observable on real egress).
    finally:
        s.close()


def test_userpass_auth_accepts_userpass_only():
    """With creds configured, a client offering ONLY USERPASS (0x02) must be
    accepted (guards the auth method-selection bug)."""
    import os
    srv, pp2 = start_server(env={'SERVER_USER': 'u', 'SERVER_PASSWORD': 'p'})
    try:
        s = socket.create_connection(('127.0.0.1', pp2), timeout=5)
        s.sendall(b'\x05\x01\x02')   # 1 method: USERPASS only
        rep = s.recv(2)
        assert rep == b'\x05\x02', "server did not select USERPASS (got %r)" % rep
    finally:
        os.environ.pop('SERVER_USER', None)
        os.environ.pop('SERVER_PASSWORD', None)
        srv.shutdown()


# ---------------------------------------------------------------------------
# DNS-split / direct-net tests (spec section 6). The mocking point is
# dns_split._query_one (one DNS query to one server); no real DNS is used.
# ---------------------------------------------------------------------------

import os
import logging
import ipaddress
import tempfile
import dns.rdatatype

NETS = [ipaddress.ip_network('10.0.0.0/8')]


class _patch_attr:
    """Temporarily replace an attribute on a module/object."""
    def __init__(self, obj, name, value):
        self.obj, self.name, self.value = obj, name, value

    def __enter__(self):
        self.orig = getattr(self.obj, self.name)
        setattr(self.obj, self.name, self.value)
        return self

    def __exit__(self, *a):
        setattr(self.obj, self.name, self.orig)


class capture_logs:
    """Capture relay log messages (level INFO+) for assertions."""
    class _H(logging.Handler):
        def __init__(self):
            super().__init__()
            self.messages = []

        def emit(self, record):
            self.messages.append(record.getMessage())

    def __enter__(self):
        self.h = self._H()
        self.old_level = relay.logger.level
        relay.logger.setLevel(logging.INFO)
        relay.logger.addHandler(self.h)
        return self.h.messages

    def __exit__(self, *a):
        relay.logger.removeHandler(self.h)
        relay.logger.setLevel(self.old_level)


def mk_query(name='example.com.', rdtype='A', qid=0x1234):
    q = dns.message.make_query(name, rdtype)
    q.id = qid
    return q


def mk_response(query_wire, addrs=(), rcode=dns.rcode.NOERROR, rrsets=None):
    """Build a response for the query in query_wire with the given A/AAAA
    addresses (grouped per type) or explicit rrsets."""
    q = dns.message.from_wire(query_wire)
    r = dns.message.make_response(q)
    r.set_rcode(rcode)
    name = q.question[0].name
    if rrsets is not None:
        r.answer.extend(rrsets)
    else:
        v4 = [a for a in addrs if ':' not in a]
        v6 = [a for a in addrs if ':' in a]
        if v4:
            r.answer.append(dns.rrset.from_text(name, 60, 'IN', 'A', *v4))
        if v6:
            r.answer.append(dns.rrset.from_text(name, 60, 'IN', 'AAAA', *v6))
    return r


def resp_info(wire):
    """Parse a response wire -> (message, [addresses])."""
    m = dns.message.from_wire(wire)
    out = []
    for rr in m.answer:
        if rr.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
            out.extend(r.address for r in rr)
    return m, out


def make_fake_query_one(ext=None, dfl=None, ext_delay=0.0, dfl_delay=0.0,
                        servers=None, counter=None, counter_lock=None):
    """Build a _query_one stub. ext/dfl: callables (wire -> dns.message) or
    None = silent path (sleeps past the per-op timeout, then raises)."""
    def fake(server, iface, wire, timeout):
        tag = 'external' if iface else 'default'
        if servers is not None:
            servers.append((tag, server))
        if counter is not None:
            with counter_lock:
                counter[tag] = counter.get(tag, 0) + 1
        delay = ext_delay if tag == 'external' else dfl_delay
        if delay:
            time.sleep(delay)
        fn = ext if tag == 'external' else dfl
        if fn is None:
            time.sleep(timeout + 0.2)
            raise socket.timeout('silent path')
        return fn(wire)
    return fake


def run_split(query, ext=None, dfl=None, ext_delay=0.0, dfl_delay=0.0,
              direct_nets=NETS, source=('ip', '127.0.0.99'), cache=None,
              timeout=0.4, servers=None, counter=None, counter_lock=None,
              external_dns='8.8.8.8'):
    """Run one resolve_split call with a mocked _query_one."""
    if cache is None:
        cache = dns_split.DnsSplitCache()
    fake = make_fake_query_one(ext, dfl, ext_delay, dfl_delay,
                               servers, counter, counter_lock)
    with _patch_attr(dns_split, '_query_one', fake):
        out = dns_split.resolve_split(
            query.to_wire(), external_iface='ext0', external_dns=external_dns,
            direct_nets=direct_nets, default_dns_source=source, cache=cache,
            timeout=timeout)
    return out, cache


class split_server:
    """Context manager: relay server with DNS-split globals configured.

    DNS_PORT is overridden to an arbitrary test port (no root, no real :53)."""
    def __init__(self, source=('ip', '127.0.0.99'), iface='127.0.0.1',
                 nets=None, dns_port=5300):
        self.source, self.iface = source, iface
        self.nets = NETS if nets is None else nets
        self.dns_port = dns_port

    def __enter__(self):
        self.saved = (relay.DNS_SPLIT_SOURCE, relay.BIND_INTERFACE,
                      relay.DIRECT_NETS, relay.DNS_PORT)
        relay.DNS_SPLIT_SOURCE = self.source
        relay.BIND_INTERFACE = self.iface
        relay.DIRECT_NETS = self.nets
        relay.DNS_PORT = self.dns_port
        self.srv, self.pp = start_server()
        self.srv.dns_cache = dns_split.DnsSplitCache()
        return self

    def __exit__(self, *a):
        self.srv.shutdown()
        (relay.DNS_SPLIT_SOURCE, relay.BIND_INTERFACE,
         relay.DIRECT_NETS, relay.DNS_PORT) = self.saved


def dns_connect(pp, dst_ip='1.1.1.1', dst_port=5300):
    """SOCKS5 CONNECT to <dst_ip>:<dst_port> (the DNS-split trigger)."""
    s = socket.create_connection(('127.0.0.1', pp), timeout=10)
    s.sendall(b'\x05\x01\x00')
    assert s.recv(2) == b'\x05\x00'
    s.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(dst_ip)
              + struct.pack('!H', dst_port))
    rep = s.recv(10)
    assert rep[1] == 0, "CONNECT failed, reply code %d" % rep[1]
    return s


def _recvn(s, n):
    buf = b''
    while len(buf) < n:
        d = s.recv(n - len(buf))
        if not d:
            raise AssertionError('connection closed mid-read')
        buf += d
    return buf


def dns_exchange(s, query):
    """Send one length-prefixed DNS query, read one length-prefixed answer."""
    wire = query.to_wire()
    s.sendall(struct.pack('!H', len(wire)) + wire)
    (rlen,) = struct.unpack('!H', _recvn(s, 2))
    return _recvn(s, rlen)


# --- 1 ---
def test_split_internal_answer():
    """Default path answered with an in-mask address -> its answer wins; the
    external path queried the address from the SOCKS request (not hardcoded)."""
    servers = []
    fake = make_fake_query_one(
        ext=lambda w: mk_response(w, ['5.6.7.8']),
        dfl=lambda w: mk_response(w, ['10.20.30.40']),
        servers=servers)
    with split_server() as env, _patch_attr(dns_split, '_query_one', fake):
        s = dns_connect(env.pp, dst_ip='1.9.9.9', dst_port=env.dns_port)
        try:
            resp = dns_exchange(s, mk_query('app.corp.example.', qid=0x0AAA))
        finally:
            s.close()
    m, addrs = resp_info(resp)
    assert m.id == 0x0AAA, "query ID mismatch: %x" % m.id
    assert addrs == ['10.20.30.40'], "expected internal answer, got %r" % addrs
    assert ('external', '1.9.9.9') in servers, \
        "external path did not query the SOCKS request address: %r" % servers


# --- 2 ---
def test_split_external_answer():
    q = mk_query('www.example.com.', qid=0x0B0B)
    out, _ = run_split(q, ext=lambda w: mk_response(w, ['142.250.1.1']),
                       dfl=lambda w: mk_response(w, ['1.2.3.4']))
    m, addrs = resp_info(out)
    assert addrs == ['142.250.1.1'], "expected external answer, got %r" % addrs
    assert m.id == 0x0B0B


# --- 3a ---
def test_split_external_silent():
    q = mk_query('only-default.example.', qid=1)
    out, _ = run_split(q, ext=None, dfl=lambda w: mk_response(w, ['1.2.3.4']),
                       timeout=0.3)
    _, addrs = resp_info(out)
    assert addrs == ['1.2.3.4'], "expected default (only answerer), got %r" % addrs


# --- 3b ---
def test_split_default_silent():
    q = mk_query('only-external.example.', qid=2)
    out, _ = run_split(q, ext=lambda w: mk_response(w, ['5.6.7.8']), dfl=None,
                       timeout=0.3)
    _, addrs = resp_info(out)
    assert addrs == ['5.6.7.8'], "expected external (only answerer), got %r" % addrs


# --- 4 ---
def test_split_both_silent_servfail():
    q = mk_query('nobody-home.example.', qid=0x7E57)
    out, _ = run_split(q, ext=None, dfl=None, timeout=0.3)
    m, addrs = resp_info(out)
    assert m.rcode() == dns.rcode.SERVFAIL, "expected SERVFAIL, got %s" % m.rcode()
    assert m.id == 0x7E57, "SERVFAIL must reuse the query ID (got %x)" % m.id


# --- 5 ---
def test_split_early_exit():
    """In-mask default arrives first -> decision is immediate, the external
    answer is not awaited."""
    q = mk_query('fast-corp.example.', qid=3)
    t0 = time.monotonic()
    out, _ = run_split(q, ext=lambda w: mk_response(w, ['5.6.7.8']),
                       dfl=lambda w: mk_response(w, ['10.1.1.1']),
                       ext_delay=1.5, timeout=2.0)
    elapsed = time.monotonic() - t0
    _, addrs = resp_info(out)
    assert addrs == ['10.1.1.1'], "expected default answer, got %r" % addrs
    assert elapsed < 1.0, "no early exit: took %.2fs" % elapsed


# --- 6 ---
def test_cache_hit_fresh_qid():
    counter, lk = {}, threading.Lock()
    cache = dns_split.DnsSplitCache()
    kwargs = dict(ext=lambda w: mk_response(w, ['5.6.7.8']),
                  dfl=lambda w: mk_response(w, ['1.2.3.4']),
                  cache=cache, counter=counter, counter_lock=lk)
    run_split(mk_query('cached.example.', qid=0x1111), **kwargs)
    first = dict(counter)
    out, _ = run_split(mk_query('cached.example.', qid=0x2222), **kwargs)
    assert counter == first, "cache hit still issued DNS queries: %r" % counter
    m, addrs = resp_info(out)
    assert m.id == 0x2222, "cached answer must carry the NEW query ID (got %x)" % m.id
    assert addrs == ['5.6.7.8']


# --- 7 ---
def test_inflight_dedup():
    counter, lk = {}, threading.Lock()
    cache = dns_split.DnsSplitCache()
    fake = make_fake_query_one(ext=lambda w: mk_response(w, ['5.6.7.8']),
                               dfl=lambda w: mk_response(w, ['1.2.3.4']),
                               ext_delay=0.2, dfl_delay=0.2,
                               counter=counter, counter_lock=lk)
    results = []
    rlock = threading.Lock()

    def worker(qid):
        out = dns_split.resolve_split(
            mk_query('dedup.example.', qid=qid).to_wire(),
            external_iface='ext0', external_dns='8.8.8.8', direct_nets=NETS,
            default_dns_source=('ip', '127.0.0.99'), cache=cache, timeout=1.0)
        with rlock:
            results.append(out)

    with _patch_attr(dns_split, '_query_one', fake):
        threads = [threading.Thread(target=worker, args=(100 + i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(5)
    assert len(results) == 8, "not all threads returned"
    assert counter.get('external', 0) == 1 and counter.get('default', 0) == 1, \
        "expected exactly one pair of DNS queries, got %r" % counter
    for out in results:
        _, addrs = resp_info(out)
        assert addrs == ['5.6.7.8'], "waiter got wrong answer: %r" % addrs
    assert not cache._inflight, "_inflight not cleaned up"


# --- 8 / 33 ---
def test_owner_exception():
    """Resolver bug in the owner -> everyone (owner + waiters) gets SERVFAIL,
    nothing hangs, _inflight is cleaned up."""
    cache = dns_split.DnsSplitCache()

    def boom(*a, **k):
        raise RuntimeError('resolver bug')

    results = []
    rlock = threading.Lock()

    def worker(qid):
        out = dns_split.resolve_split(
            mk_query('crash.example.', qid=qid).to_wire(),
            external_iface='ext0', external_dns='8.8.8.8', direct_nets=NETS,
            default_dns_source=('ip', '127.0.0.99'), cache=cache, timeout=0.5)
        with rlock:
            results.append(out)

    with _patch_attr(dns_split, '_do_resolve', boom):
        threads = [threading.Thread(target=worker, args=(200 + i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(5)
    assert len(results) == 4, "a thread hung after owner exception"
    for out in results:
        m, _ = resp_info(out)
        assert m.rcode() == dns.rcode.SERVFAIL, "expected SERVFAIL, got %s" % m.rcode()
    assert not cache._inflight, "_inflight not cleaned after owner exception"
    assert not cache._entries, "SERVFAIL must not be cached"


# --- 9 ---
def test_pipelining_and_clean_eof():
    """Two DNS queries over ONE TCP connection with different query IDs; each
    gets its own answer; the clean EOF afterwards is not logged as an error."""
    fake = make_fake_query_one(ext=lambda w: mk_response(w, ['5.6.7.8']),
                               dfl=lambda w: mk_response(w, ['1.2.3.4']))
    with split_server() as env, _patch_attr(dns_split, '_query_one', fake):
        with capture_logs() as messages:
            s = dns_connect(env.pp, dst_port=env.dns_port)
            try:
                r1 = dns_exchange(s, mk_query('first.example.', qid=0x0101))
                r2 = dns_exchange(s, mk_query('second.example.', qid=0x0202))
            finally:
                s.close()
            time.sleep(0.3)   # let the handler observe the EOF and finish
    m1, _ = resp_info(r1)
    m2, _ = resp_info(r2)
    assert m1.id == 0x0101 and m2.id == 0x0202, \
        "pipelined answers carry wrong IDs: %x %x" % (m1.id, m2.id)
    bad = [m for m in messages if 'Connection interrupted' in m]
    assert not bad, "clean EOF was logged as an interruption: %r" % bad


# --- 10 ---
def test_direct_net_bypass(pp):
    """Destination inside --direct-net connects DIRECTLY: neither the (dead)
    upstream proxy nor the (invalid) -I pin is touched."""
    def handler(c):
        c.recv(100)
        c.sendall(b'DIRECT')
        c.close()
    tp = start_target(handler)
    saved = (relay.DIRECT_NETS, relay.BIND_INTERFACE)
    relay.DIRECT_NETS = [ipaddress.ip_network('127.0.0.0/8')]
    relay.BIND_INTERFACE = 'definitely-not-an-iface-xyz'   # chained path would die here
    os.environ['SOCKS5_SERVER'] = '127.0.0.1:1'            # dead upstream
    try:
        s = socks_connect(pp, tp)
        s.settimeout(5)
        s.sendall(b'hi')
        assert s.recv(100) == b'DIRECT', "direct-net path did not reach the target"
        s.close()
    finally:
        relay.DIRECT_NETS, relay.BIND_INTERFACE = saved
        os.environ.pop('SOCKS5_SERVER', None)


# --- 11 ---
def test_resolve_config_precedence():
    rc = relay.resolve_config
    # -I: CLI > env; env alone works.
    assert rc(['l:1', '-I', 'cli0'], {'BIND_INTERFACE': 'env0'})['bind_interface'] == 'cli0'
    assert rc(['l:1'], {'BIND_INTERFACE': 'env0'})['bind_interface'] == 'env0'
    assert rc(['l:1'], {})['bind_interface'] is None
    # DIRECT_NETS: env comma list; CLI REPLACES env; empty env = empty list.
    nets = rc(['l:1'], {'DIRECT_NETS': '10.0.0.0/8,192.168.0.0/16'})['direct_nets']
    assert [str(n) for n in nets] == ['10.0.0.0/8', '192.168.0.0/16'], nets
    nets = rc(['l:1', '--direct-net', '172.16.0.0/12'],
              {'DIRECT_NETS': '10.0.0.0/8'})['direct_nets']
    assert [str(n) for n in nets] == ['172.16.0.0/12'], "CLI must replace env: %r" % nets
    assert rc(['l:1'], {'DIRECT_NETS': ''})['direct_nets'] == []
    # DNS_SPLIT: CLI 0 overrides env 1; empty env = disabled.
    assert rc(['l:1', '--dns-split', '0'], {'DNS_SPLIT': '1'})['dns_split_source'] is None
    assert rc(['l:1'], {'DNS_SPLIT': ''})['dns_split_source'] is None
    assert rc(['l:1'], {'DNS_SPLIT': '1'})['dns_split_source'] == ('file', '/etc/resolv.conf')
    # CLI overrides of legacy env params are exported for injection.
    ov = rc(['l:1', '--server-user', 'u2'], {'SERVER_USER': 'u1'})['env_overrides']
    assert ov == {'SERVER_USER': 'u2'}, ov


# --- 12 ---
def test_split_disabled_normal_path(pp):
    """dns_split off: a connection to DNS_PORT takes the ordinary relay path."""
    def handler(c):
        c.recv(100)
        c.sendall(b'PLAIN')
        c.close()
    tp = start_target(handler)
    saved = (relay.DNS_SPLIT_SOURCE, relay.DNS_PORT)
    relay.DNS_SPLIT_SOURCE = None
    relay.DNS_PORT = tp
    try:
        s = socks_connect(pp, tp)
        s.settimeout(5)
        s.sendall(b'x')
        assert s.recv(100) == b'PLAIN', "normal path broken with dns-split off"
        s.close()
    finally:
        relay.DNS_SPLIT_SOURCE, relay.DNS_PORT = saved


# --- 13 ---
def test_cname_chain_internal():
    def dfl(w):
        q = dns.message.from_wire(w)
        name = q.question[0].name
        return mk_response(w, rrsets=[
            dns.rrset.from_text(name, 60, 'IN', 'CNAME', 'alias.corp.example.'),
            dns.rrset.from_text('alias.corp.example.', 60, 'IN', 'A', '10.1.2.3'),
        ])
    q = mk_query('cname.corp.example.', qid=4)
    out, _ = run_split(q, ext=lambda w: mk_response(w, ['5.6.7.8']), dfl=dfl)
    _, addrs = resp_info(out)
    assert '10.1.2.3' in addrs and '5.6.7.8' not in addrs, \
        "CNAME chain not classified as internal: %r" % addrs


# --- 14 ---
def test_multi_a_any_internal():
    q = mk_query('mixed.example.', qid=5)
    out, _ = run_split(q, ext=lambda w: mk_response(w, ['5.6.7.8']),
                       dfl=lambda w: mk_response(w, ['10.5.5.5', '8.8.8.8']))
    _, addrs = resp_info(out)
    assert '10.5.5.5' in addrs, "ANY rule failed (mixed answer must be internal): %r" % addrs


# --- 15 ---
def test_non_address_type_external():
    def dfl(w):
        q = dns.message.from_wire(w)
        name = q.question[0].name
        return mk_response(w, rrsets=[
            dns.rrset.from_text(name, 60, 'IN', 'MX', '10 mail.example.com.')])
    q = mk_query('mx.example.', rdtype='MX', qid=6)
    out, _ = run_split(q, ext=lambda w: mk_response(w, ['5.6.7.8']), dfl=dfl)
    _, addrs = resp_info(out)
    assert addrs == ['5.6.7.8'], "non-address answer must yield external: %r" % addrs


# --- 16 ---
def test_resolv_loopback_unusable():
    with tempfile.NamedTemporaryFile('w', suffix='.conf', delete=False) as f:
        f.write('nameserver 127.0.0.53\n')
        path = f.name
    try:
        servers = []
        q = mk_query('stub.example.', qid=7)
        out, _ = run_split(q, ext=lambda w: mk_response(w, ['5.6.7.8']),
                           dfl=lambda w: mk_response(w, ['1.2.3.4']),
                           source=('file', path), servers=servers)
        _, addrs = resp_info(out)
        assert addrs == ['5.6.7.8'], "expected external with loopback stub: %r" % addrs
        assert not [s for s in servers if s[0] == 'default'], \
            "default path was queried despite loopback stub: %r" % servers
    finally:
        os.unlink(path)


# --- 17 ---
def test_dns_split_source_parsing():
    rc = relay.resolve_config
    assert rc(['l:1', '--dns-split=10.50.50.50'], {})['dns_split_source'] == ('ip', '10.50.50.50')
    assert rc(['l:1', '--dns-split=/tmp/r.conf'], {})['dns_split_source'] == ('file', '/tmp/r.conf')
    assert rc(['l:1', '--dns-split'], {})['dns_split_source'] == ('file', '/etc/resolv.conf')
    assert rc(['l:1'], {'DNS_SPLIT': '1'})['dns_split_source'] == ('file', '/etc/resolv.conf')
    assert rc(['l:1'], {'DNS_SPLIT': 'true'})['dns_split_source'] == ('file', '/etc/resolv.conf')
    assert rc(['l:1'], {'DNS_SPLIT': 'yes'})['dns_split_source'] == ('file', '/etc/resolv.conf')
    assert rc(['l:1'], {'DNS_SPLIT': 'on'})['dns_split_source'] == ('file', '/etc/resolv.conf')
    assert rc(['l:1'], {'DNS_SPLIT': '10.50.50.50'})['dns_split_source'] == ('ip', '10.50.50.50')
    assert rc(['l:1'], {'DNS_SPLIT': '/etc/other.conf'})['dns_split_source'] == ('file', '/etc/other.conf')
    assert rc(['l:1'], {'DNS_SPLIT': ''})['dns_split_source'] is None
    assert rc(['l:1'], {'DNS_SPLIT': '0'})['dns_split_source'] is None
    assert rc(['l:1'], {'DNS_SPLIT': 'no'})['dns_split_source'] is None
    assert rc(['l:1'], {'DNS_SPLIT': 'false'})['dns_split_source'] is None
    assert rc(['l:1'], {'DNS_SPLIT': 'off'})['dns_split_source'] is None
    assert rc(['l:1', '--dns-split', 'off'], {'DNS_SPLIT': '1'})['dns_split_source'] is None
    # Functional: an IP source sends the default query to exactly that address.
    servers = []
    q = mk_query('ipsrc.example.', qid=8)
    run_split(q, ext=lambda w: mk_response(w, ['5.6.7.8']),
              dfl=lambda w: mk_response(w, ['1.2.3.4']),
              source=('ip', '192.0.2.55'), servers=servers)
    assert ('default', '192.0.2.55') in servers, servers
    # Functional: a file source reads the nameserver from the file.
    with tempfile.NamedTemporaryFile('w', suffix='.conf', delete=False) as f:
        f.write('# comment\nnameserver 192.0.2.77\nnameserver 192.0.2.78\n')
        path = f.name
    try:
        servers = []
        q = mk_query('filesrc.example.', qid=9)
        run_split(q, ext=lambda w: mk_response(w, ['5.6.7.8']),
                  dfl=lambda w: mk_response(w, ['1.2.3.4']),
                  source=('file', path), servers=servers)
        assert ('default', '192.0.2.77') in servers, servers
    finally:
        os.unlink(path)


# --- 18 ---
def test_split_without_interface(pp):
    """dns-split enabled but no -I: port-53 connections take the normal path."""
    def handler(c):
        c.recv(100)
        c.sendall(b'NOSPLIT')
        c.close()
    tp = start_target(handler)
    saved = (relay.DNS_SPLIT_SOURCE, relay.BIND_INTERFACE, relay.DNS_PORT)
    relay.DNS_SPLIT_SOURCE = ('ip', '127.0.0.99')
    relay.BIND_INTERFACE = None
    relay.DNS_PORT = tp
    try:
        s = socks_connect(pp, tp)
        s.settimeout(5)
        s.sendall(b'x')
        assert s.recv(100) == b'NOSPLIT', "split must be inactive without -I"
        s.close()
    finally:
        relay.DNS_SPLIT_SOURCE, relay.BIND_INTERFACE, relay.DNS_PORT = saved


# --- 19 ---
def test_aaaa_ipv4_mask_no_crash():
    # Unit level: family mismatch must not raise TypeError.
    q = mk_query('v6.example.', rdtype='AAAA', qid=10)
    msg = mk_response(q.to_wire(), ['fd00::1'])
    assert dns_split.has_addr_in(msg, NETS) is False
    # End to end: default answered AAAA, mask is IPv4-only -> external wins.
    out, _ = run_split(q, ext=lambda w: mk_response(w, ['2001:db8::5']),
                       dfl=lambda w: mk_response(w, ['fd00::1']))
    _, addrs = resp_info(out)
    assert addrs == ['2001:db8::5'], "AAAA vs IPv4 mask mishandled: %r" % addrs


# --- 20 ---
def test_resolv_conf_dynamic():
    """The resolv.conf source is re-read between resolves (the VPN client rewrites
    it while the relay runs)."""
    with tempfile.NamedTemporaryFile('w', suffix='.conf', delete=False) as f:
        f.write('nameserver 192.0.2.1\n')
        path = f.name
    try:
        servers = []
        kwargs = dict(ext=lambda w: mk_response(w, ['5.6.7.8']),
                      dfl=lambda w: mk_response(w, ['1.2.3.4']),
                      source=('file', path), servers=servers)
        run_split(mk_query('one.example.', qid=11), **kwargs)
        assert ('default', '192.0.2.1') in servers, servers
        with open(path, 'w') as f:
            f.write('nameserver 192.0.2.2\n')
        os.utime(path, (time.time() + 5, time.time() + 5))  # defeat mtime micro-cache
        servers.clear()
        run_split(mk_query('two.example.', qid=12), **kwargs)
        assert ('default', '192.0.2.2') in servers, \
            "resolv.conf change not picked up: %r" % servers
    finally:
        os.unlink(path)


# --- 21 ---
def test_cache_ttl_expiry():
    counter, lk = {}, threading.Lock()
    cache = dns_split.DnsSplitCache(ttl=0.15)
    kwargs = dict(ext=lambda w: mk_response(w, ['5.6.7.8']),
                  dfl=lambda w: mk_response(w, ['1.2.3.4']),
                  cache=cache, counter=counter, counter_lock=lk)
    run_split(mk_query('ttl.example.', qid=13), **kwargs)
    assert counter.get('external') == 1
    time.sleep(0.25)
    run_split(mk_query('ttl.example.', qid=14), **kwargs)
    assert counter.get('external') == 2, \
        "expired entry served from cache: %r" % counter


# --- 22 ---
def test_servfail_not_cached():
    counter, lk = {}, threading.Lock()
    cache = dns_split.DnsSplitCache()
    # Both silent -> synthesized SERVFAIL.
    out, _ = run_split(mk_query('flappy.example.', qid=15), ext=None, dfl=None,
                       cache=cache, timeout=0.3, counter=counter, counter_lock=lk)
    m, _ = resp_info(out)
    assert m.rcode() == dns.rcode.SERVFAIL
    assert not cache._entries, "synthesized SERVFAIL was cached"
    # Immediately after, the servers come back -> the very next query resolves.
    out, _ = run_split(mk_query('flappy.example.', qid=16),
                       ext=lambda w: mk_response(w, ['5.6.7.8']),
                       dfl=lambda w: mk_response(w, ['1.2.3.4']),
                       cache=cache, counter=counter, counter_lock=lk)
    m, addrs = resp_info(out)
    assert m.rcode() == dns.rcode.NOERROR and addrs == ['5.6.7.8'], \
        "SERVFAIL stuck: retry did not re-resolve"


# --- 23 ---
def test_semaphore_owners_only():
    """Only resolve owners acquire the semaphore; waiters never touch it."""
    cache = dns_split.DnsSplitCache()

    class RecSem:
        def __init__(self, sem):
            self.sem = sem
            self.acquires = 0
            self.lock = threading.Lock()

        def acquire(self, timeout=None):
            with self.lock:
                self.acquires += 1
            return self.sem.acquire(timeout=timeout)

        def release(self):
            self.sem.release()

    rec = RecSem(cache.semaphore)
    cache.semaphore = rec
    fake = make_fake_query_one(ext=lambda w: mk_response(w, ['5.6.7.8']),
                               dfl=lambda w: mk_response(w, ['1.2.3.4']),
                               ext_delay=0.2, dfl_delay=0.2)
    threads = []

    def worker(qid):
        dns_split.resolve_split(
            mk_query('semkey.example.', qid=qid).to_wire(),
            external_iface='ext0', external_dns='8.8.8.8', direct_nets=NETS,
            default_dns_source=('ip', '127.0.0.99'), cache=cache, timeout=1.0)

    with _patch_attr(dns_split, '_query_one', fake):
        for i in range(5):
            threads.append(threading.Thread(target=worker, args=(300 + i,)))
        for t in threads:
            t.start()
        for t in threads:
            t.join(5)
    assert rec.acquires == 1, \
        "semaphore must be acquired by the single owner only (got %d)" % rec.acquires


# --- 24 ---
def test_unusable_default_no_stall():
    """Loopback-stub source + fast external answer -> resolve returns at once
    (no waiting out the 2s deadline for a thread that was never started)."""
    with tempfile.NamedTemporaryFile('w', suffix='.conf', delete=False) as f:
        f.write('nameserver 127.0.0.1\n')
        path = f.name
    try:
        q = mk_query('fast.example.', qid=17)
        t0 = time.monotonic()
        out, _ = run_split(q, ext=lambda w: mk_response(w, ['5.6.7.8']),
                           dfl=lambda w: mk_response(w, ['1.2.3.4']),
                           source=('file', path), timeout=2.0)
        elapsed = time.monotonic() - t0
        _, addrs = resp_info(out)
        assert addrs == ['5.6.7.8']
        assert elapsed < 1.0, "stalled %.2fs despite unusable default path" % elapsed
    finally:
        os.unlink(path)


# --- 25 ---
def test_mid_message_tear():
    """A tear inside a DNS message (after the first prefix byte) is an anomaly
    (ConnectionInterrupted), distinct from a clean between-messages EOF."""
    fake = make_fake_query_one(ext=lambda w: mk_response(w, ['5.6.7.8']),
                               dfl=lambda w: mk_response(w, ['1.2.3.4']))
    with split_server() as env, _patch_attr(dns_split, '_query_one', fake):
        with capture_logs() as messages:
            s = dns_connect(env.pp, dst_port=env.dns_port)
            s.sendall(b'\x00')    # half of the length prefix
            s.close()             # tear mid-message
            time.sleep(0.4)
    bad = [m for m in messages if 'Connection interrupted' in m]
    assert bad, "mid-message tear was not treated as ConnectionInterrupted"


# --- 26 ---
def test_semaphore_timeout_servfail():
    cache = dns_split.DnsSplitCache(max_inflight=1)
    assert cache.semaphore.acquire(timeout=1)   # exhaust the only slot
    try:
        counter, lk = {}, threading.Lock()
        out, _ = run_split(mk_query('starved.example.', qid=18),
                           ext=lambda w: mk_response(w, ['5.6.7.8']),
                           dfl=lambda w: mk_response(w, ['1.2.3.4']),
                           cache=cache, timeout=0.2,
                           counter=counter, counter_lock=lk)
        m, _ = resp_info(out)
        assert m.rcode() == dns.rcode.SERVFAIL, "expected SERVFAIL on semaphore timeout"
        assert not counter, "queries must not be sent without a semaphore slot"
        assert not cache._entries, "semaphore-timeout SERVFAIL was cached"
    finally:
        cache.semaphore.release()
    # After the slot frees up, the same name resolves normally.
    out, _ = run_split(mk_query('starved.example.', qid=19),
                       ext=lambda w: mk_response(w, ['5.6.7.8']),
                       dfl=lambda w: mk_response(w, ['1.2.3.4']), cache=cache)
    m, addrs = resp_info(out)
    assert m.rcode() == dns.rcode.NOERROR and addrs == ['5.6.7.8']


# --- 27 ---
def test_prune_expired():
    cache = dns_split.DnsSplitCache(ttl=120, max_entries=2)
    msg = mk_response(mk_query('x.example.', qid=20).to_wire(), ['1.2.3.4'])
    past = time.monotonic() - 1
    cache._entries = {'k1': (msg, past), 'k2': (msg, past)}
    cache.finish_owner('k3', threading.Event(), msg)
    assert 'k1' not in cache._entries and 'k2' not in cache._entries, \
        "expired entries not pruned on overflow: %r" % list(cache._entries)
    assert 'k3' in cache._entries


# --- 28 ---
def test_direct_loopback_source():
    """A directly configured loopback IP (--dns-split 127.0.0.53) is allowed —
    the loopback check applies only to file sources."""
    assert dns_split.default_dns_for(('ip', '127.0.0.53')) == '127.0.0.53'
    servers = []
    out, _ = run_split(mk_query('lodns.example.', qid=21),
                       ext=lambda w: mk_response(w, ['5.6.7.8']),
                       dfl=lambda w: mk_response(w, ['10.3.3.3']),
                       source=('ip', '127.0.0.53'), servers=servers)
    assert ('default', '127.0.0.53') in servers, servers
    _, addrs = resp_info(out)
    assert addrs == ['10.3.3.3']


# --- 29 ---
def test_server_servfail_not_cached():
    counter, lk = {}, threading.Lock()
    cache = dns_split.DnsSplitCache()
    sf = lambda w: mk_response(w, rcode=dns.rcode.SERVFAIL)
    out, _ = run_split(mk_query('brokenzone.example.', qid=22), ext=sf, dfl=sf,
                       cache=cache, counter=counter, counter_lock=lk)
    m, _ = resp_info(out)
    assert m.rcode() == dns.rcode.SERVFAIL, "server SERVFAIL must reach the client"
    assert not cache._entries, "server-sent SERVFAIL was cached"
    run_split(mk_query('brokenzone.example.', qid=23), ext=sf, dfl=sf,
              cache=cache, counter=counter, counter_lock=lk)
    assert counter.get('external') == 2, \
        "second query did not re-resolve after server SERVFAIL: %r" % counter


# --- 30 ---
def test_unparseable_closes():
    cache = dns_split.DnsSplitCache()
    # Unparseable wire -> None.
    assert dns_split.resolve_split(
        b'\xff\x01', external_iface='ext0', external_dns='8.8.8.8',
        direct_nets=NETS, default_dns_source=('ip', '127.0.0.99'),
        cache=cache) is None
    # Zero question sections -> None.
    empty = dns.message.Message()
    assert len(empty.question) == 0
    assert dns_split.resolve_split(
        empty.to_wire(), external_iface='ext0', external_dns='8.8.8.8',
        direct_nets=NETS, default_dns_source=('ip', '127.0.0.99'),
        cache=cache) is None
    # Server level: the handler closes the connection instead of crashing.
    fake = make_fake_query_one(ext=lambda w: mk_response(w, ['5.6.7.8']),
                               dfl=lambda w: mk_response(w, ['1.2.3.4']))
    with split_server() as env, _patch_attr(dns_split, '_query_one', fake):
        s = dns_connect(env.pp, dst_port=env.dns_port)
        s.sendall(struct.pack('!H', 2) + b'\xff\x01')
        s.settimeout(5)
        assert s.recv(100) == b'', "connection not closed on unparseable query"
        s.close()


# --- 31 ---
def test_rcode_copied_on_hit():
    cache = dns_split.DnsSplitCache()
    nx = lambda w: mk_response(w, rcode=dns.rcode.NXDOMAIN)
    run_split(mk_query('nosuch.example.', qid=24), ext=nx, dfl=nx, cache=cache)
    counter, lk = {}, threading.Lock()
    out, _ = run_split(mk_query('nosuch.example.', qid=25), ext=nx, dfl=nx,
                       cache=cache, counter=counter, counter_lock=lk)
    assert not counter, "NXDOMAIN was not served from cache"
    m, _ = resp_info(out)
    assert m.rcode() == dns.rcode.NXDOMAIN, \
        "cache hit lost the rcode (got %s, want NXDOMAIN)" % m.rcode()
    assert m.id == 25


# --- review fix: QR=1 (a DNS *response* as input) must not raise FormError ---
def test_qr1_response_closes_cleanly():
    """A parseable message with QR=1 and one question passes the old guard but
    make_response()/servfail() raise dns.exception.FormError on it. It must be
    treated as unusable (None / clean close), never a traceback."""
    q = dns.message.make_query('example.com.', 'A')
    resp_wire = dns.message.make_response(q).to_wire()   # QR=1, questions==1
    cache = dns_split.DnsSplitCache()
    # Unit level: resolve_split returns None (unusable), does not raise.
    out = dns_split.resolve_split(
        resp_wire, external_iface='ext0', external_dns='8.8.8.8',
        direct_nets=NETS, default_dns_source=('ip', '127.0.0.99'), cache=cache)
    assert out is None, "QR=1 input must be classified unusable, got %r" % (out,)
    assert not cache._inflight, "_inflight leaked on QR=1 input"
    # Server level: the handler closes the connection cleanly, no traceback,
    # and the SAME server stays fully alive for a subsequent good query.
    fake = make_fake_query_one(ext=lambda w: mk_response(w, ['5.6.7.8']),
                               dfl=lambda w: mk_response(w, ['1.2.3.4']))
    with split_server() as env, _patch_attr(dns_split, '_query_one', fake):
        s = dns_connect(env.pp, dst_port=env.dns_port)
        s.sendall(struct.pack('!H', len(resp_wire)) + resp_wire)
        s.settimeout(5)
        assert s.recv(100) == b'', "connection not closed on QR=1 input"
        s.close()
        # The server must still serve normal queries (handler didn't crash it).
        s2 = dns_connect(env.pp, dst_port=env.dns_port)
        try:
            r = dns_exchange(s2, mk_query('alive.example.', qid=0x0AB1))
        finally:
            s2.close()
    m, addrs = resp_info(r)
    assert m.id == 0x0AB1 and addrs == ['5.6.7.8'], \
        "server unhealthy after QR=1 input: %r" % addrs


# --- review round 2: external answers FIRST but default (in-mask) must win ---
def test_external_first_default_wins():
    """The subtlest _do_resolve branch: the external path answers FIRST with an
    out-of-mask address; the default path answers LATER with an in-mask one.
    After the early external answer the loop must keep waiting (default not
    done yet) and then pick the internal (default) answer, not the external.
    Ordering is enforced by an event: the default fake does not return until
    the external fake has already returned (so its result is queued first —
    the result queue is FIFO), plus a margin for the external worker's put."""
    ext_returned = threading.Event()
    order = []

    def fake(server, iface, wire, timeout):
        if iface:                       # external path: instant answer
            order.append('external')
            resp = mk_response(wire, ['142.250.1.1'])     # NOT in NETS
            ext_returned.set()
            return resp
        # default path: answer only after external has answered
        assert ext_returned.wait(5), 'external fake never ran'
        time.sleep(0.3)                 # let the external worker put() first
        order.append('default')
        return mk_response(wire, ['10.99.99.99'])         # in NETS (10/8)

    q = mk_query('late-internal.corp.example.', qid=0x0F1D)
    cache = dns_split.DnsSplitCache()
    with _patch_attr(dns_split, '_query_one', fake):
        out = dns_split.resolve_split(
            q.to_wire(), external_iface='ext0', external_dns='8.8.8.8',
            direct_nets=NETS, default_dns_source=('ip', '127.0.0.99'),
            cache=cache, timeout=5)
    assert order == ['external', 'default'], \
        "ordering not as intended (test harness bug): %r" % order
    m, addrs = resp_info(out)
    assert m.id == 0x0F1D
    assert addrs == ['10.99.99.99'], \
        "late in-mask default must beat early external, got %r" % addrs


# --- review round 2: idle DNS connection must not pin a handler thread ---
def test_dns_idle_timeout():
    """An idle pipelined DNS connection is closed after DNS_IDLE_TIMEOUT
    (clean close, no traceback), while pipelined queries WITHIN the timeout
    keep working — including a second query sent after a pause shorter than
    the timeout (the window resets per message)."""
    fake = make_fake_query_one(ext=lambda w: mk_response(w, ['5.6.7.8']),
                               dfl=lambda w: mk_response(w, ['1.2.3.4']))
    with split_server() as env, _patch_attr(dns_split, '_query_one', fake), \
         _patch_attr(relay, 'DNS_IDLE_TIMEOUT', 1):
        s = dns_connect(env.pp, dst_port=env.dns_port)
        try:
            # Query 1: immediate.
            r1 = resp_info(dns_exchange(s, mk_query('one.example.', qid=1)))
            assert r1[1] == ['5.6.7.8'], r1
            # Query 2: after an idle pause SHORTER than the timeout — the
            # pipelined connection must still be alive and serve it.
            time.sleep(0.5)
            r2 = resp_info(dns_exchange(s, mk_query('two.example.', qid=2)))
            assert r2[1] == ['5.6.7.8'], "pipelining broken by idle timeout: %r" % (r2,)
            # Now go idle LONGER than the timeout: server closes cleanly.
            s.settimeout(5)
            t0 = time.monotonic()
            assert s.recv(100) == b'', "idle connection was not closed"
            assert time.monotonic() - t0 >= 0.9, \
                "connection closed before the idle timeout elapsed"
        finally:
            s.close()


# --- review round 3: RA/AA flags must survive build_wire ---
def test_build_wire_carries_ra_aa():
    """The corp DNS answers with RA (and often AA); make_response() only sets
    QR|RD, so without an explicit carry-over the client sees RA=0 and nslookup
    complains "recursion not available". build_wire must copy RA and AA from
    the chosen/cached answer — and ONLY those (TC/AD/CD stay off)."""
    q1 = mk_query('flags.corp.example.', qid=0x0AA1)
    src = mk_response(q1.to_wire(), ['10.1.2.3'])
    src.flags |= (dns.flags.RA | dns.flags.AA
                  | dns.flags.TC | dns.flags.AD | dns.flags.CD)
    # Rebuild against a DIFFERENT current query (the cache-hit scenario).
    q2 = mk_query('flags.corp.example.', qid=0x0AA2)
    out = dns.message.from_wire(dns_split.build_wire(src, q2))
    assert out.id == 0x0AA2
    assert out.flags & dns.flags.RA, "RA not carried over"
    assert out.flags & dns.flags.AA, "AA not carried over"
    assert out.flags & dns.flags.QR and out.flags & dns.flags.RD, \
        "make_response's own QR/RD flags lost"
    assert not (out.flags & (dns.flags.TC | dns.flags.AD | dns.flags.CD)), \
        "TC/AD/CD must NOT be copied (flags=%s)" % dns.flags.to_text(out.flags)
    # Source without RA/AA: nothing gets invented.
    src2 = mk_response(q1.to_wire(), ['10.1.2.3'])
    src2.flags &= ~(dns.flags.RA | dns.flags.AA)
    out2 = dns.message.from_wire(dns_split.build_wire(src2, q2))
    assert not (out2.flags & (dns.flags.RA | dns.flags.AA)), \
        "RA/AA appeared out of nowhere"
    # End-to-end: an RA answer chosen by resolve_split reaches the client
    # with RA set.
    def dfl(w):
        r = mk_response(w, ['10.20.30.40'])
        r.flags |= dns.flags.RA
        return r
    q3 = mk_query('ra.corp.example.', qid=0x0AA3)
    out3, _ = run_split(q3, ext=lambda w: mk_response(w, ['5.6.7.8']), dfl=dfl)
    m3, addrs3 = resp_info(out3)
    assert addrs3 == ['10.20.30.40'], addrs3
    assert m3.flags & dns.flags.RA, "RA lost on the resolve_split path"


# --- review fix: exercise the REAL _query_one over TCP ---
def test_query_one_real_tcp():
    """Run the actual _query_one (unmocked) against a local fake TCP-DNS
    server: length-prefixed request in, length-prefixed valid answer out."""
    seen = {}

    def dns_server(c):
        try:
            (qlen,) = struct.unpack('!H', _recvn(c, 2))
            qwire = _recvn(c, qlen)
            seen['query'] = dns.message.from_wire(qwire)
            rwire = mk_response(qwire, ['203.0.113.7']).to_wire()
            c.sendall(struct.pack('!H', len(rwire)) + rwire)
        finally:
            c.close()

    port = start_target(dns_server)
    q = mk_query('realtcp.example.', qid=0x5151)
    with _patch_attr(dns_split, 'DNS_SERVER_PORT', port):
        msg = dns_split._query_one('127.0.0.1', None, q.to_wire(), timeout=5)
    assert seen['query'].question[0].name.to_text() == 'realtcp.example.', \
        "server did not receive the query: %r" % (seen,)
    assert msg.id == 0x5151, "response ID mismatch: %x" % msg.id
    addrs = [r.address for rr in msg.answer
             if rr.rdtype == dns.rdatatype.A for r in rr]
    assert addrs == ['203.0.113.7'], "real _query_one returned %r" % addrs


# --- 32 ---
def test_domain_on_53_normal_path(pp):
    """ATYP=DOMAIN destination on the DNS port must NOT enter the DNS fork."""
    def handler(c):
        c.recv(100)
        c.sendall(b'VIADOMAIN')
        c.close()
    tp = start_target(handler)
    saved = (relay.DNS_SPLIT_SOURCE, relay.BIND_INTERFACE, relay.DNS_PORT)
    relay.DNS_SPLIT_SOURCE = ('ip', '127.0.0.99')
    relay.BIND_INTERFACE = '127.0.0.1'   # split is otherwise fully armed
    relay.DNS_PORT = tp
    try:
        s = socket.create_connection(('127.0.0.1', pp), timeout=10)
        s.sendall(b'\x05\x01\x00')
        assert s.recv(2) == b'\x05\x00'
        host = b'localhost'
        s.sendall(b'\x05\x01\x00\x03' + bytes([len(host)]) + host
                  + struct.pack('!H', tp))
        rep = s.recv(10)
        assert rep[1] == 0, "DOMAIN CONNECT failed, reply %d" % rep[1]
        s.settimeout(5)
        s.sendall(b'x')
        assert s.recv(100) == b'VIADOMAIN', "DOMAIN dest wrongly entered DNS fork"
        s.close()
    finally:
        relay.DNS_SPLIT_SOURCE, relay.BIND_INTERFACE, relay.DNS_PORT = saved


def main():
    srv, pp = start_server()
    tests = [
        ("half-close + 3MB integrity", lambda: test_half_close_and_integrity(pp)),
        ("backpressure 8MB + sha256", lambda: test_backpressure_integrity(pp)),
        ("bidirectional 4MB integrity", lambda: test_bidirectional_integrity(pp)),
        ("tiny request/response", lambda: test_tiny_request(pp)),
        ("interface pin: source address", lambda: test_interface_bind_source_address(pp)),
        ("interface pin: IPv6 literal", test_interface_bind_ipv6_literal),
        ("interface pin: device name", test_interface_bind_device_name),
        ("interface pin: unknown refuses", test_interface_bind_unknown_refuses),
        ("USERPASS-only auth accepted", test_userpass_auth_accepts_userpass_only),
        # --- DNS-split / direct-net (spec section 6) ---
        ("1. split: internal answer wins + external uses request addr", test_split_internal_answer),
        ("2. split: external answer wins", test_split_external_answer),
        ("3a. split: external silent -> default", test_split_external_silent),
        ("3b. split: default silent -> external", test_split_default_silent),
        ("4. split: both silent -> SERVFAIL same qid", test_split_both_silent_servfail),
        ("5. split: early exit on in-mask default", test_split_early_exit),
        ("6. cache: no new pair, fresh qid", test_cache_hit_fresh_qid),
        ("7. cache: inflight dedup", test_inflight_dedup),
        ("8/33. owner exception -> SERVFAIL, no deadlock", test_owner_exception),
        ("9. pipelining + clean EOF", lambda: test_pipelining_and_clean_eof()),
        ("10. direct-net bypass (no upstream, no -I)", lambda: test_direct_net_bypass(pp)),
        ("11. resolve_config: CLI > env", test_resolve_config_precedence),
        ("12. flag off: port 53 normal path", lambda: test_split_disabled_normal_path(pp)),
        ("13. CNAME chain -> internal", test_cname_chain_internal),
        ("14. multi-A ANY -> internal", test_multi_a_any_internal),
        ("15. non-address type -> external", test_non_address_type_external),
        ("16. resolv.conf loopback -> external", test_resolv_loopback_unusable),
        ("17. --dns-split source parsing", test_dns_split_source_parsing),
        ("18. no -I: split inactive", lambda: test_split_without_interface(pp)),
        ("19. AAAA vs IPv4 mask: no TypeError", test_aaaa_ipv4_mask_no_crash),
        ("20. resolv.conf re-read dynamically", test_resolv_conf_dynamic),
        ("21. cache TTL expiry", test_cache_ttl_expiry),
        ("22. synthesized SERVFAIL not cached", test_servfail_not_cached),
        ("23. semaphore: owners only", test_semaphore_owners_only),
        ("24. unusable default does not stall", test_unusable_default_no_stall),
        ("25. mid-message tear -> ConnectionInterrupted", lambda: test_mid_message_tear()),
        ("26. semaphore timeout -> SERVFAIL, not cached", test_semaphore_timeout_servfail),
        ("27. prune_expired on overflow", test_prune_expired),
        ("28. direct loopback IP source allowed", test_direct_loopback_source),
        ("29. server SERVFAIL not cached", test_server_servfail_not_cached),
        ("30. unparseable / !=1 question -> close", test_unparseable_closes),
        ("31. rcode copied on cache hit", test_rcode_copied_on_hit),
        ("32. DOMAIN on port 53 -> normal path", lambda: test_domain_on_53_normal_path(pp)),
        ("33. QR=1 input -> clean close, no traceback", test_qr1_response_closes_cleanly),
        ("34. real _query_one over TCP", test_query_one_real_tcp),
        ("35. external-first, late in-mask default wins", test_external_first_default_wins),
        ("36. DNS idle timeout closes, pipelining intact", test_dns_idle_timeout),
        ("37. build_wire carries RA/AA flags", test_build_wire_carries_ra_aa),
    ]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print("PASS  %s" % name)
        except Exception as e:
            failed += 1
            print("FAIL  %s -> %r" % (name, e))
    srv.shutdown()
    print("\n%d/%d passed" % (len(tests) - failed, len(tests)))
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
