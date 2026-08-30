#!/usr/bin/env python3
"""DNS-split logic for socks-relay.py.

Implements the "special DNS mode" (--dns-split) described in
docs/2026-07-22-socks-relay-dns-split.md:

- Each DNS query received by the relay over TCP:53 is resolved through TWO
  parallel paths:
    * the "external" path: raw TCP to the DNS server address taken from the
      SOCKS request itself, pinned to the external interface (-I);
    * the "default" path: raw TCP, no interface pinning (host routing table),
      to the DNS server taken from the --dns-split source (a resolv.conf-style
      file read dynamically on every resolve, or a fixed IP address).
- The answer is chosen by the --direct-net mask, not by speed:
    * default path returned at least one address inside direct-net -> default;
    * otherwise, external if it answered; otherwise whichever answered;
    * both silent -> synthesized SERVFAIL (same query ID), never cached.
- An optional name allowlist (--internal-domain / INTERNAL_DOMAINS, spec
  3.3.2a) restricts which query names are even allowed to ask the default
  (internal) path. The allowlist is a list of REGEXP patterns, matched with
  re.match (anchored at the start only) against the bare lowercase hostname
  (qname.to_text(omit_final_dot=True).lower(), e.g. 'ws.acmebank.ru').
  A name that matches no pattern takes the external path only (the
  default/internal DNS server is not queried at all). Empty/unset allowlist =
  no restriction (both paths for every name, the original behaviour).
- Responses are cached (parsed dns.message objects, fixed short TTL); the wire
  handed back to the client is always rebuilt with make_response(current_query)
  so it carries the current query's ID.

This module never touches the client socket: the caller passes in a single DNS
message (query_wire) and receives back a response wire (without the 2-byte TCP
length prefix), or None when the query is unusable (unparseable / question
count != 1 / QR=1 response) and the connection should be closed.

Requires dnspython (pure Python).
"""

import ipaddress
import logging
import os
import queue
import re
import socket
import struct
import threading
import time

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype

# End-to-end deadline for one resolve (both paths), seconds.
REQUEST_TIMEOUT = 2.0
# Cache TTL, seconds (deliberately short; per-record DNS TTLs are ignored so
# the relay reacts quickly to VPN up/down transitions).
CACHE_TTL = 120
# Cap on concurrent *real* resolves (owner threads only; waiters do not take
# semaphore slots).
MAX_INFLIGHT_RESOLVES = 32
# Soft cap on cache entries; expired entries are pruned when it is exceeded.
MAX_CACHE_ENTRIES = 4096
# Outgoing DNS-over-TCP port.
DNS_SERVER_PORT = 53

# Startup canary for "matches everything" allowlist patterns (spec 3.3.2a):
# any pattern that matches this string almost certainly matches ANY hostname,
# i.e. it is equivalent to having no allowlist at all (accidental fail-open).
CANARY_HOSTNAME = 'zz-canary.invalid'

# Same logger name as socks-relay.py, so allowlist warnings emitted here show
# up through the relay's configured handler.
logger = logging.getLogger("socks-relay")

# Injected by socks-relay.py at startup (its bind_socket_to_interface).
# Kept as a module attribute so tests can substitute it.
bind_socket_to_interface = None

_ADDR_RDTYPES = (dns.rdatatype.A, dns.rdatatype.AAAA)

# Micro-cache for resolv.conf-style source files: path -> (mtime, nameserver).
# The race here is benign (worst case: the file is read twice with the same
# result), so no lock is needed (spec section 3.3.1).
_resolv_cache = {}


def _read_first_nameserver(path):
    """Return the first `nameserver` value from a resolv.conf-style file, or
    None if the file is missing/empty/unreadable. mtime-based micro-cache."""
    try:
        mtime = os.stat(path).st_mtime
    except OSError:
        return None
    cached = _resolv_cache.get(path)
    if cached is not None and cached[0] == mtime:
        return cached[1]
    ns = None
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if line.startswith('#') or line.startswith(';'):
                    continue
                parts = line.split()
                if len(parts) >= 2 and parts[0] == 'nameserver':
                    ns = parts[1]
                    break
    except OSError:
        ns = None
    _resolv_cache[path] = (mtime, ns)
    return ns


def default_dns_for(source):
    """Resolve the default-path DNS server address from a --dns-split source.

    source is ('ip', addr) or ('file', path). Returns an IP string, or None
    when the default path is unusable (file missing/empty, or its first
    nameserver is a loopback stub — 127.0.0.0/8 or ::1).

    The loopback check applies ONLY to file sources: a directly configured
    loopback IP (--dns-split 127.0.0.53) is deliberate and allowed.
    Files are read dynamically on every call (spec: the VPN client rewrites
    resolv.conf while the relay is running)."""
    kind, value = source
    if kind == 'ip':
        return value
    ns = _read_first_nameserver(value)
    if ns is None:
        return None
    try:
        addr = ipaddress.ip_address(ns)
    except ValueError:
        return None
    if addr.is_loopback:
        return None
    return ns


def parse_internal_domains(values, split_commas=False):
    """Parse --internal-domain / INTERNAL_DOMAINS values into a list of
    COMPILED REGEXP patterns for name_allowed() (spec 3.3.2a).

    values: iterable of raw strings.
    split_commas selects the list-splitting rule (spec 3.3.2a):
      * False — CLI --internal-domain: one occurrence = ONE whole pattern,
        commas are NOT separators. Splitting would silently break a
        quantifier: '.{0,5}' -> '.{0' + '5}', BOTH of which compile as
        harmless literals (no re.error) and the pattern just stops matching.
        Multiple patterns via CLI = repeat the flag.
      * True — env INTERNAL_DOMAINS: comma-separated (otherwise several
        patterns cannot be expressed in one variable). Consequence: a comma
        inside {m,n} / [a,b] is inexpressible in env — use the CLI for such
        patterns, or rewrite without the comma.

    Per element, in this order:
      1. strip whitespace;
      2. DROP empty elements BEFORE re.compile — re.compile('') matches
         EVERYTHING (fail-open), so an empty element must never reach it;
      3. re.compile(pattern, re.IGNORECASE); an invalid regexp (re.error,
         e.g. '(') is a startup ValueError, exactly like an invalid CIDR
         in _parse_direct_nets — never a silent skip;
      4. canary check: if the compiled pattern matches CANARY_HOSTNAME
         ('zz-canary.invalid') it almost certainly matches ANY name ('.*',
         '.', '^', '\\w*', ...), which is equivalent to no allowlist at all.
         That earns a logging.warning but the pattern is KEPT (the user may
         have configured it deliberately)."""
    patterns = []
    for value in values:
        parts = value.split(',') if split_commas else [value]
        for raw in parts:
            part = raw.strip()
            if not part:
                continue   # dropped BEFORE compile (re.compile('') matches all)
            try:
                compiled = re.compile(part, re.IGNORECASE)
            except re.error as e:
                raise ValueError(
                    "invalid --internal-domain/INTERNAL_DOMAINS regexp %r: %s"
                    % (part, e))
            if compiled.match(CANARY_HOSTNAME):
                logger.warning(
                    "--internal-domain/INTERNAL_DOMAINS pattern %r matches "
                    "the canary hostname %r, i.e. it likely matches EVERY "
                    "name — equivalent to no allowlist at all (accidental "
                    "fail-open?)" % (part, CANARY_HOSTNAME))
            patterns.append(compiled)
    return patterns


def name_allowed(qname, internal_domains):
    """True if the allowlist is empty (not configured -> both paths for every
    name, backward compatible) or the query name matches at least one
    compiled regexp pattern.

    The matched string is the BARE hostname: qname is an absolute
    dns.name.Name ('ws.acmebank.ru.', trailing dot); it is converted with
    qname.to_text(omit_final_dot=True).lower() -> 'ws.acmebank.ru' before
    matching. IDN names stay in punycode ('xn--...'): to_text does not
    decode back to Unicode, so patterns must be written against the
    punycode form.

    Matching is re.match — anchored at the START only. The end anchor is
    the pattern author's responsibility: '.*\\.acmebank\\.ru' (no '$') also
    matches 'x.acmebank.ru.evil.com'; use '...\\.ru$' for a strict match.
    The relay never adds anchors itself (that would change the pattern's
    meaning). No network operations here — pure in-memory string match."""
    if not internal_domains:
        return True
    hostname = qname.to_text(omit_final_dot=True).lower()
    return any(p.match(hostname) for p in internal_domains)


def has_addr_in(msg, direct_nets):
    """Return the FIRST direct-net network that contains an A/AAAA address from
    msg's Answer section, or None (falsy) when there is no match. Callers that
    only need a yes/no keep working (truthiness); the network itself is used
    for the DNS log reason 'default in <cidr>' (logging spec 5.3).
    Family-guarded: an address is only tested against networks of the same IP
    version (`ip_address(v6) in ip_network(v4)` raises TypeError, which would
    kill the resolving thread on any AAAA answer otherwise)."""
    if not direct_nets:
        return None
    for rrset in msg.answer:
        if rrset.rdtype not in _ADDR_RDTYPES:
            continue
        for rdata in rrset:
            try:
                addr = ipaddress.ip_address(rdata.address)
            except ValueError:
                continue
            for net in direct_nets:
                if addr.version == net.version and addr in net:
                    return net
    return None


def servfail(query):
    """Synthesize a SERVFAIL response for `query` (same query ID)."""
    resp = dns.message.make_response(query)
    resp.set_rcode(dns.rcode.SERVFAIL)
    return resp


def build_wire(cached_msg, current_query):
    """Rebuild a response wire for current_query from a (possibly cached)
    dns.message. make_response() takes the ID/question from current_query, so
    a cached answer never leaks a stale query ID. Answer/Authority/Additional
    sections and the rcode are copied; EDNS/OPT is not (spec 3.4).

    RA/AA flags are carried over from the source answer: make_response() only
    sets QR|RD, and an RA=0 reply makes clients (nslookup) complain "recursion
    not available" even when the address is correct. Other flags (TC/AD/CD)
    are deliberately NOT copied.

    Must be called OUTSIDE the cache lock (CPU work)."""
    resp = dns.message.make_response(current_query)
    resp.set_rcode(cached_msg.rcode())
    resp.flags |= (cached_msg.flags & (dns.flags.RA | dns.flags.AA))
    resp.answer = list(cached_msg.answer)
    resp.authority = list(cached_msg.authority)
    resp.additional = list(cached_msg.additional)
    return resp.to_wire()


def _recvall(sock, n):
    parts = []
    total = 0
    while total < n:
        part = sock.recv(n - total)
        if not part:
            raise ConnectionError('unexpected end of stream from DNS server')
        parts.append(part)
        total += len(part)
    return b''.join(parts)


def _query_one(server, iface, wire, timeout):
    """Send one DNS query over TCP (RFC 7766 length-prefixed) to `server`:53.

    iface: interface to pin the socket to (external path) or None (default
    path, host routing table). Returns a parsed dns.message. Raises on any
    failure (caller's worker thread converts that to a None result).

    This is the designated mocking point for the unit tests."""
    addr = ipaddress.ip_address(server)
    family = socket.AF_INET6 if addr.version == 6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        if iface:
            if bind_socket_to_interface is None:
                raise RuntimeError('bind_socket_to_interface not injected into dns_split')
            bind_socket_to_interface(sock, iface)
        sock.connect((server, DNS_SERVER_PORT))
        sock.sendall(struct.pack('!H', len(wire)) + wire)
        (rlen,) = struct.unpack('!H', _recvall(sock, 2))
        return dns.message.from_wire(_recvall(sock, rlen))
    finally:
        try:
            sock.close()
        except OSError:
            pass


class DnsSplitCache:
    """Shared, thread-safe DNS answer cache + inflight deduplication.

    Lives on the server object (server.dns_cache) — SocksProxy handlers are
    created per connection and must share this state. Stores parsed
    dns.message objects, never raw wire (wire is rebuilt per query ID)."""

    def __init__(self, ttl=CACHE_TTL, max_entries=MAX_CACHE_ENTRIES,
                 max_inflight=MAX_INFLIGHT_RESOLVES):
        self.ttl = ttl
        self.max_entries = max_entries
        self._lock = threading.Lock()
        self._entries = {}    # key -> (dns.message.Message, expiry_monotonic)
        self._inflight = {}   # key -> threading.Event
        self.semaphore = threading.BoundedSemaphore(max_inflight)

    def lookup_or_register(self, key):
        """Single critical section: cache check + inflight registration.

        Returns ('hit', msg) | ('owner', event) | ('waiter', event)."""
        now = time.monotonic()
        with self._lock:
            hit = self._entries.get(key)
            if hit is not None:
                if hit[1] > now:
                    return ('hit', hit[0])
                del self._entries[key]   # expired: drop eagerly
            ev = self._inflight.get(key)
            if ev is None:
                ev = threading.Event()
                self._inflight[key] = ev
                return ('owner', ev)
            return ('waiter', ev)

    def finish_owner(self, key, ev, msg):
        """Owner epilogue: cache msg (msg=None means "do not cache" —
        SERVFAIL, synthesized or server-sent, or an error), clear the inflight
        entry, and unconditionally wake the waiters."""
        try:
            with self._lock:
                if msg is not None:
                    if len(self._entries) >= self.max_entries:
                        self._prune_expired_locked()
                    self._entries[key] = (msg, time.monotonic() + self.ttl)
                self._inflight.pop(key, None)
        finally:
            ev.set()

    def get_cached(self, key):
        """Fetch a live cached message (or None). Used by waiters after wait."""
        now = time.monotonic()
        with self._lock:
            hit = self._entries.get(key)
            if hit is not None:
                if hit[1] > now:
                    return hit[0]
                del self._entries[key]   # expired: drop eagerly
        return None

    def _prune_expired_locked(self):
        now = time.monotonic()
        dead = [k for k, (_, expiry) in self._entries.items() if expiry <= now]
        for k in dead:
            del self._entries[k]


def _do_resolve(query, query_wire, external_iface, external_dns, direct_nets,
                default_dns_source, internal_domains, timeout):
    """Run the two parallel DNS queries and pick the answer by the direct-net
    mask. Returns (chosen_msg, verdict, reason) — chosen_msg is never None
    (both-silent -> SERVFAIL); verdict is 'internal' / 'external' / 'servfail';
    reason is the short human-readable cause for the DNS log line (logging
    spec 5.3).

    Exact algorithm from spec section 5.2: the only exit is assigning
    chosen_msg (no bare returns mid-loop), so the owner's finally always runs
    the cache/inflight epilogue."""
    resq = queue.Queue()
    deadline = time.monotonic() + timeout

    def worker(tag, server, iface):
        # Catch ANY exception: a silently dead worker would leave the queue
        # empty and make the owner sit out the full deadline.
        try:
            resp = _query_one(server, iface, query_wire, timeout)
        except Exception:
            resp = None
        resq.put((tag, resp))

    chosen_msg = None
    chosen_net = None            # matched direct-net (internal verdict)
    default_done = external_done = False
    default_resp = external_resp = None
    # Why the default path never started (None = it did start); needed to
    # distinguish log reasons (logging spec 5.3): the DNS-split spec merged
    # both cases into one default_done branch.
    default_skip = None          # 'allowlist' | 'unusable' | None

    threading.Thread(target=worker,
                     args=('external', external_dns, external_iface),
                     daemon=True).start()

    qname = query.question[0].name
    # The default (internal) path is not started when either:
    #   - an allowlist is configured and the query name does not match it
    #     (spec 3.3.2a: privacy/trust -- the internal DNS is not even asked), OR
    #   - the default DNS source is unusable (loopback/empty resolv.conf).
    # The allowlist is checked FIRST: it is a pure in-memory string match,
    # while default_dns_for stats/reads resolv.conf — for a name outside the
    # allowlist the default source is irrelevant and the file is not touched.
    # Either way the path counts as "answered with nothing" (default_done) so
    # an external answer completes the resolve immediately.
    if not name_allowed(qname, internal_domains):
        default_done = True
        default_skip = 'allowlist'
    else:
        default_dns = default_dns_for(default_dns_source)
        if default_dns is None:
            # Known-unusable default source (loopback stub / empty
            # resolv.conf): do not start the thread.
            default_done = True
            default_skip = 'unusable'
        else:
            threading.Thread(target=worker,
                             args=('default', default_dns, None),
                             daemon=True).start()

    while not (default_done and external_done):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            tag, resp = resq.get(timeout=max(0, remaining))
        except queue.Empty:
            break
        if tag == 'default':
            default_done, default_resp = True, resp
            # Early exit: default answered with a direct-net address ->
            # internal name, the external answer no longer matters.
            if resp is not None:
                net = has_addr_in(resp, direct_nets)
                if net:
                    chosen_msg, chosen_net = default_resp, net
                    break
        else:  # 'external'
            external_done, external_resp = True, resp
            # External NEVER causes an early exit on its own, EXCEPT when the
            # default path is already done/unusable — nothing left to wait for.
            if default_done:
                break

    if chosen_msg is None and default_resp is not None:
        chosen_net = has_addr_in(default_resp, direct_nets)
        if chosen_net:
            chosen_msg = default_resp                # internal name

    if chosen_msg is not None:
        verdict, reason = 'internal', 'default in %s' % chosen_net
    elif external_resp is not None:
        chosen_msg = external_resp                   # external wins for non-internal
        verdict = 'external'
        if default_skip == 'allowlist':
            reason = 'name not in allowlist; internal DNS not queried'
        elif default_skip == 'unusable':
            reason = 'default source unusable'
        elif default_resp is not None:
            reason = 'default not in mask'
        else:
            reason = 'default timeout; external answered'
    elif default_resp is not None:
        chosen_msg = default_resp                    # only default answered
        verdict, reason = 'external', 'only default answered (not in mask)'
    else:
        chosen_msg = servfail(query)                 # both silent (not cached)
        verdict, reason = 'servfail', 'both paths silent'

    # A SERVFAIL sent by a real server is still an external answer (it came
    # from the wire), but the reason must say so (logging spec 5.3).
    if verdict != 'servfail' and chosen_msg.rcode() == dns.rcode.SERVFAIL:
        verdict, reason = 'external', 'server returned SERVFAIL'
    return chosen_msg, verdict, reason


def _first_addr(msg):
    """First A/AAAA address in msg's Answer section, or None (logging spec
    4.4: the DNS log line shows the first address of the chosen answer)."""
    for rrset in msg.answer:
        if rrset.rdtype in _ADDR_RDTYPES:
            for rdata in rrset:
                return rdata.address
    return None


def _qdesc(query):
    """'name/TYPE' fragment for the DNS log line."""
    q = query.question[0]
    return '%s/%s' % (q.name.to_text(omit_final_dot=True),
                      dns.rdatatype.to_text(q.rdtype))


def _log_verdict(level, client_id, query, msg, verdict, reason):
    """Emit the '[port] DNS name/type → verdict [ip] (reason)' line."""
    label = 'SERVFAIL' if verdict == 'servfail' else verdict
    addr = None if msg is None else _first_addr(msg)
    logger.log(level, '%s DNS %s → %s%s (%s)'
               % (client_id or '[?]', _qdesc(query), label,
                  ' %s' % addr if addr else '', reason))


def resolve_split(query_wire, external_iface, external_dns, direct_nets,
                  default_dns_source, cache, internal_domains=(),
                  timeout=REQUEST_TIMEOUT, client_id=None):
    """Resolve one DNS query through the split logic.

    query_wire: one DNS message (no TCP length prefix).
    external_iface: the -I interface (external path pinning).
    external_dns: DNS server address from the SOCKS request itself.
    direct_nets: list of ipaddress.ip_network objects (--direct-net).
    default_dns_source: ('ip', addr) or ('file', path) from --dns-split.
    cache: shared DnsSplitCache (server.dns_cache).
    internal_domains: allowlist of COMPILED regexp patterns
    (--internal-domain, parse_internal_domains()); empty = no restriction,
    both paths for every name (spec 3.3.2a). Matched with re.match against
    the bare lowercase hostname. Checked BEFORE deciding "one path or two".
    client_id: '[port]' prefix for the DNS log line (logging spec 5.3);
    None (default, direct callers/tests) logs with a '[?]' prefix.

    Logging (logging spec 4.4/5.3): the resolve OWNER writes one INFO line
    'DNS name/type → verdict [ip] (reason)'; cache hits and dedup waiters
    log on DEBUG only.

    Returns response wire bytes (no length prefix), or None when the query is
    unusable (unparseable, question count != 1, or a QR=1 response) and the
    caller should close the connection."""
    try:
        query = dns.message.from_wire(query_wire)
    except Exception:
        return None
    if len(query.question) != 1:
        return None
    if query.flags & dns.flags.QR:
        # A DNS *response* (QR=1) is not a query: dns.message.make_response()
        # raises FormError on it ("specified query message is not a query"),
        # and so would servfail() in the owner's except path — the exception
        # would escape every handler and tear down the connection with a
        # traceback. Treat it as unusable: return None so the caller closes
        # the connection cleanly (same as unparseable / question != 1).
        return None
    q = query.question[0]
    key = (q.name, q.rdtype, q.rdclass)

    state, obj = cache.lookup_or_register(key)

    if state == 'hit':
        # obj was fetched under the lock; the wire is built OUTSIDE the lock.
        if logger.isEnabledFor(logging.DEBUG):
            verdict = ('internal' if has_addr_in(obj, direct_nets)
                       else 'external')
            _log_verdict(logging.DEBUG, client_id, query, obj, verdict,
                         'cache hit')
        return build_wire(obj, query)

    if state == 'waiter':
        # The owner finishes within ~2*timeout (semaphore acquire + deadline);
        # wait a bit longer, never forever. Waiters do NOT touch the semaphore.
        obj.wait(timeout=2 * timeout + 1)
        msg = cache.get_cached(key)
        if msg is None:
            # Owner did not cache (SERVFAIL / error) or we woke up early.
            msg = servfail(query)
        if logger.isEnabledFor(logging.DEBUG):
            verdict = ('servfail' if msg.rcode() == dns.rcode.SERVFAIL
                       else 'internal' if has_addr_in(msg, direct_nets)
                       else 'external')
            _log_verdict(logging.DEBUG, client_id, query, msg, verdict,
                         'dedup wait')
        return build_wire(msg, query)

    # Owner.
    ev = obj
    chosen_msg = None
    verdict, reason = 'servfail', 'resolve error'
    sem_acquired = False
    try:
        sem_acquired = cache.semaphore.acquire(timeout=timeout)
        if not sem_acquired:
            # Burst of unique names exhausted the resolve slots: fail fast
            # with a (non-cached) SERVFAIL instead of queueing up forever.
            chosen_msg = servfail(query)
            verdict, reason = 'servfail', 'resolve slot timeout'
        else:
            chosen_msg, verdict, reason = _do_resolve(
                query, query_wire, external_iface, external_dns, direct_nets,
                default_dns_source, internal_domains, timeout)
    except Exception:
        # Never let a resolver bug tear down the client connection.
        chosen_msg = servfail(query)
        verdict, reason = 'servfail', 'resolve error'
    finally:
        if sem_acquired:
            cache.semaphore.release()
        # SERVFAIL — synthesized OR sent by a server — is never cached.
        cacheable = (chosen_msg is not None
                     and chosen_msg.rcode() != dns.rcode.SERVFAIL)
        cache.finish_owner(key, ev, chosen_msg if cacheable else None)
    if chosen_msg is None:   # defensive; cannot normally happen
        chosen_msg = servfail(query)
        verdict, reason = 'servfail', 'resolve error'
    _log_verdict(logging.INFO, client_id, query, chosen_msg, verdict, reason)
    return build_wire(chosen_msg, query)
