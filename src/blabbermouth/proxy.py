"""The intercepting proxy.

A child process is pointed here through HTTP(S)_PROXY. Plain HTTP requests
are forwarded and inspected directly. For CONNECT tunnels we look at the
first bytes: TLS is terminated with a certificate minted by the ephemeral
CA, the decrypted HTTP/1.1 or HTTP/2 requests are inspected, and each one is
re-issued to the real server over a normally verified TLS connection.
Anything we cannot or should not open (non-TLS protocols, clients that
refuse our certificate) is tunnelled untouched and reported as opaque.

Every client connection gets a thread of its own; HTTP/2 streams get one
each as well.
"""

from __future__ import annotations

import concurrent.futures
import errno
import ipaddress
import re
import socket
import ssl
import threading
import time
from collections import OrderedDict, defaultdict
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from . import h1
from .h1 import Headers, get_header, set_header
from .h2conn import H2Conn, H2Stream, StreamReset
from .hosts import categorize, is_ip, is_ipv6
from .tlsstream import TlsStream
from .upstream import UpstreamProxyError, connect_through, proxy_for
from .ws import WsFrameReader

HOP_BY_HOP = {
    "connection", "proxy-connection", "proxy-authorization", "proxy-authenticate", "keep-alive", "te", "trailer",
    "transfer-encoding", "upgrade",
}
H2_FORBIDDEN = {"connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade", "host", "http2-settings"}

MAX_HOST_ENTRIES = 2000
KEEPALIVE_SECONDS = 120
CONNECT_TIMEOUT = 30
HTTP_TOKEN = re.compile(r"^[A-Z]{3,8} \S")


def error_text(err: Optional[BaseException]) -> str:
    """What an error is called in the report: the code for ordinary network
    errors (ECONNREFUSED), the sentence for ones blabbermouth made itself."""
    if err is None:
        return "error"
    if getattr(err, "blab_message", False):
        return str(err)
    if isinstance(err, ssl.SSLCertVerificationError):
        return f"certificate verification failed ({err.verify_message})" if err.verify_message else "certificate verification failed"
    if isinstance(err, ssl.SSLError):
        return getattr(err, "reason", None) or str(err)
    if isinstance(err, socket.gaierror):
        return "ENOTFOUND"
    if isinstance(err, (socket.timeout, TimeoutError)):
        return "ETIMEDOUT"
    if isinstance(err, StreamReset):
        return "ERR_HTTP2_STREAM_ERROR"
    if isinstance(err, OSError) and err.errno and err.errno in errno.errorcode:
        return errno.errorcode[err.errno]
    if isinstance(err, ConnectionResetError):
        return "ECONNRESET"
    return str(err) or type(err).__name__


def parse_authority(authority: str, default_port: int) -> Tuple[str, Optional[int]]:
    m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", authority) or re.match(r"^([^:]*)(?::(\d+))?$", authority)
    if not m:
        return authority, default_port
    return m.group(1), int(m.group(2)) if m.group(2) else default_port


def valid_target(host: Any, port: Any) -> bool:
    """A CONNECT target we are willing to dial."""
    return (
        isinstance(host, str) and 0 < len(host) <= 255 and not re.search(r"[\s\x00-\x1f\x7f/\\@]", host)
        and (":" not in host or is_ipv6(host))
        and isinstance(port, int) and 1 <= port <= 65535
    )


def host_matches(host: str, patterns: Optional[Iterable[str]]) -> bool:
    if not patterns:
        return False
    h = host.lower()
    for raw in patterns:
        p = str(raw).lower().strip()
        if not p:
            continue
        if p == "*" or p == h:
            return True
        if p.startswith("*.") and h.endswith(p[1:]):
            return True
        if p.startswith(".") and (h.endswith(p) or h == p[1:]):
            return True
    return False


def header_bytes(method: str, path: str, pairs: Headers) -> int:
    n = len(method) + len(path) + 12
    for name, value in pairs:
        n += len(name) + len(str(value)) + 4
    return n


class Capture:
    """Collects the first `limit` bytes of a stream while counting all of them."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.chunks: List[bytes] = []
        self.size = 0
        self.total = 0
        self.truncated = False

    def push(self, chunk: bytes) -> None:
        self.total += len(chunk)
        room = self.limit - self.size
        if room <= 0:
            self.truncated = True
            return
        part = chunk if len(chunk) <= room else chunk[:room]
        self.chunks.append(part)
        self.size += len(part)
        if len(part) < len(chunk):
            self.truncated = True

    def buffer(self) -> bytes:
        return self.chunks[0] if len(self.chunks) == 1 else b"".join(self.chunks)


class _Capped(OrderedDict):
    """Per-host memory that a misbehaving client could otherwise grow forever."""

    def put(self, key: Any, value: Any) -> None:
        self.pop(key, None)
        if len(self) >= MAX_HOST_ENTRIES:
            self.popitem(last=False)
        self[key] = value


class ClientGone(Exception):
    pass


class Blocked(Exception):
    pass


# --- what a request looks like, whichever HTTP version brought it ----------


class Incoming:
    def __init__(self, method: str, url: str, version: str, headers: Headers, *, authority: Optional[str] = None,
                 read: Callable[[Optional[float]], bytes], has_body: bool) -> None:
        self.method = method
        self.url = url
        self.http_version = version
        self.headers = headers
        self.authority = authority
        self._read = read
        self.has_body = has_body
        self.complete = not has_body

    def read(self, timeout: Optional[float] = None) -> bytes:
        if self.complete:
            return b""
        chunk = self._read(timeout)
        if not chunk:
            self.complete = True
        return chunk


class Outgoing:
    headers_sent = False
    is_h2 = False

    def write_head(self, status: int, reason: str, pairs: Headers) -> None:
        raise NotImplementedError

    def write(self, data: bytes) -> None:
        raise NotImplementedError

    def end(self, trailers: Optional[Headers] = None) -> None:
        raise NotImplementedError

    def destroy(self) -> None:
        raise NotImplementedError

    def gone(self) -> bool:
        """Whether the client has visibly hung up."""
        return False

    def reply(self, status: int, text: str, extra: Optional[Dict[str, str]] = None) -> None:
        body = text.encode("utf-8")
        pairs = [("content-type", "text/plain; charset=utf-8"), ("content-length", str(len(body)))]
        pairs += list((extra or {}).items())
        try:
            self.write_head(status, h1.REASONS.get(status, ""), pairs)
            self.write(body)
            self.end()
        except (OSError, ClientGone, StreamReset):
            self.destroy()


class H1Outgoing(Outgoing):
    def __init__(self, conn: "ClientConn", request_method: str, request_version: str, keep_alive: bool) -> None:
        self.conn = conn
        self.method = request_method
        self.version = request_version
        self.keep_alive = keep_alive
        self.chunked = False
        self.until_close = False
        self.no_body = False
        self.finished = False

    def _send(self, data: bytes) -> None:
        try:
            self.conn.sock.sendall(data)
        except OSError as err:
            raise ClientGone(str(err)) from err

    def write_head(self, status: int, reason: str, pairs: Headers) -> None:
        out = [(n, v) for n, v in pairs if n.lower() not in HOP_BY_HOP]
        has_length = get_header(out, "content-length") is not None
        self.no_body = self.method == "HEAD" or status in (204, 304) or status < 200
        if not self.no_body and not has_length:
            if self.version == "1.1":
                out.append(("Transfer-Encoding", "chunked"))
                self.chunked = True
            else:
                self.until_close = True
                self.keep_alive = False
        if not self.keep_alive:
            out.append(("Connection", "close"))
        elif self.version == "1.0":
            out.append(("Connection", "keep-alive"))
        self.headers_sent = True
        self._send(h1.encode_head(f"HTTP/1.1 {status} {reason or h1.REASONS.get(status, '')}".rstrip(), out))

    def write(self, data: bytes) -> None:
        if not data or self.no_body:
            return
        self._send(h1.encode_chunk(data) if self.chunked else data)

    def end(self, trailers: Optional[Headers] = None) -> None:
        if self.finished:
            return
        self.finished = True
        if self.chunked:
            self._send(h1.encode_last_chunk(trailers))

    def destroy(self) -> None:
        self.keep_alive = False
        self.conn.close()

    def gone(self) -> bool:
        return self.conn.peer_gone()


class H2Outgoing(Outgoing):
    is_h2 = True

    def __init__(self, h2c: H2Conn, stream: H2Stream, method: str) -> None:
        self.h2c = h2c
        self.stream = stream
        self.method = method
        self.finished = False

    def write_head(self, status: int, reason: str, pairs: Headers) -> None:
        headers: Headers = [(":status", str(status))]
        for name, value in pairs:
            n = name.lower()
            if n in H2_FORBIDDEN or n.startswith(":"):
                continue
            headers.append((n, str(value)))
        self.headers_sent = True
        try:
            self.h2c.send_headers(self.stream.id, headers)
        except Exception as err:
            raise ClientGone(str(err)) from err

    def write(self, data: bytes) -> None:
        if not data or self.method == "HEAD":
            return
        try:
            self.h2c.send_data(self.stream.id, data)
        except (StreamReset, OSError, TimeoutError) as err:
            raise ClientGone(str(err)) from err

    def end(self, trailers: Optional[Headers] = None) -> None:
        if self.finished:
            return
        self.finished = True
        try:
            if trailers:
                pairs = [(n.lower(), v) for n, v in trailers if n.lower() not in H2_FORBIDDEN]
                self.h2c.send_headers(self.stream.id, pairs, end_stream=True)
            else:
                self.h2c.send_data(self.stream.id, b"", end_stream=True)
        except Exception as err:
            raise ClientGone(str(err)) from err

    def destroy(self) -> None:
        self.h2c.reset(self.stream.id)

    def gone(self) -> bool:
        return self.stream.reset_code is not None or self.h2c.closed


# --- connections ----------------------------------------------------------


class ClientConn:
    """One connection from the watched program."""

    def __init__(self, proxy: "BlabProxy", sock: Any, meta: Optional[Dict[str, Any]], remote_port: int,
                 reader: Optional[h1.Reader] = None) -> None:
        self.proxy = proxy
        self.sock = sock
        self.meta = meta
        self.remote_port = remote_port
        self.reader = reader or h1.Reader(sock)
        self.closed = False
        self._client: Any = None
        self._client_looked_up = False

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass

    def peer_gone(self) -> bool:
        """True when a plain-socket client has hung up. (Bytes it has already
        sent are not taken off the socket.)"""
        if self.closed:
            return True
        sock = self.sock
        tls = getattr(sock, "is_tls", False)
        if tls:
            # Look under the TLS layer: a closed socket, or a TLS alert (the
            # client's close_notify) with nothing else buffered, means it left.
            raw = getattr(sock, "raw", None)
            if raw is None or not hasattr(raw, "setblocking") or sock.incoming.pending or sock.obj.pending():
                return False
            sock = raw
        try:
            timeout = sock.gettimeout()
            sock.setblocking(False)
            try:
                data = sock.recv(1, socket.MSG_PEEK)
            finally:
                sock.settimeout(timeout)
            return data == b"" or (tls and data == b"\x15")
        except (BlockingIOError, InterruptedError):
            return False
        except OSError:
            return True


class UpstreamConn:
    """A keep-alive HTTP/1.1 connection to a server."""

    def __init__(self, sock: Any, key: Tuple[Any, ...]) -> None:
        self.sock = sock
        self.key = key
        self.reader = h1.Reader(sock)
        self.reusable = True

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


class Pool:
    """Connections to real servers belong to the client connection they
    serve: one client connection, its own upstream connections, closed
    together. That is what the client would have done without a proxy, it
    keeps one program's connections apart from another's, and it bounds what
    we hold open by what the client holds open."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.idle: Dict[Tuple[Any, ...], List[UpstreamConn]] = defaultdict(list)
        self.h2: Dict[str, Any] = {}
        self.h2_pending: Dict[str, threading.Event] = {}
        self.active = 0
        self.closing = False
        self.closed = False
        self.live: Set[Any] = set()

    def take(self, key: Tuple[Any, ...]) -> Optional[UpstreamConn]:
        with self.lock:
            idle = self.idle.get(key)
            while idle:
                conn = idle.pop()
                if not _socket_dead(conn.sock):
                    return conn
                conn.close()
                self.live.discard(conn)
        return None

    def give(self, conn: UpstreamConn) -> None:
        with self.lock:
            if self.closed or not conn.reusable or len(self.idle[conn.key]) >= 4:
                conn.close()
                self.live.discard(conn)
                return
            self.idle[conn.key].append(conn)

    def track(self, thing: Any) -> None:
        with self.lock:
            if self.closed:
                thing.close()
                return
            self.live.add(thing)

    def forget(self, thing: Any) -> None:
        with self.lock:
            self.live.discard(thing)

    def close(self) -> None:
        with self.lock:
            if self.closed:
                return
            self.closed = True
            live = list(self.live)
            self.live.clear()
            self.idle.clear()
            sessions = list(self.h2.values())
            self.h2.clear()
        for thing in live:
            try:
                thing.close()
            except Exception:
                pass
        for session in sessions:
            try:
                session.close()
            except Exception:
                pass

    def done_with_client(self) -> None:
        with self.lock:
            self.closing = True
            active = self.active
        if active == 0:
            self.close()
        else:
            # Requests the client did not wait for get a little time to finish.
            timer = threading.Timer(12.0, self.close)
            timer.daemon = True
            timer.start()

    def enter(self) -> None:
        with self.lock:
            self.active += 1

    def leave(self) -> None:
        with self.lock:
            self.active -= 1
            close = self.closing and self.active == 0
        if close:
            self.close()


def _socket_dead(sock: Any) -> bool:
    raw = getattr(sock, "raw", sock)
    try:
        raw.setblocking(False)
        try:
            data = raw.recv(1, socket.MSG_PEEK)
        finally:
            raw.setblocking(True)
        return data == b""
    except (BlockingIOError, InterruptedError):
        return False
    except OSError:
        return True


# --- the proxy --------------------------------------------------------------


class BlabProxy:
    def __init__(self, *, ca: Any = None, scanner: Any = None, intercept: bool = True, h2: bool = True,
                 scan_limit: int = 4 * 1024 * 1024, buffer_limit: int = 32 * 1024 * 1024, keep_bodies: int = 0,
                 h2_idle: float = 60.0, policy: Optional[Dict[str, Any]] = None, upstream_ca: Any = None,
                 insecure: bool = False, passthrough: Iterable[str] = (),
                 resolve_client: Optional[Callable[[int], Any]] = None,
                 should_bypass_client: Optional[Callable[[Any, str], Optional[str]]] = None,
                 connect_override: Optional[Callable[[str, int], Optional[Tuple[str, int]]]] = None,
                 upstream: Any = None, max_records: int = 10000, trusted_roots: Optional[List[str]] = None) -> None:
        self.ca = ca
        self.scanner = scanner
        self.intercept = bool(intercept and ca)
        self.enable_h2 = h2
        self.scan_limit = scan_limit
        self.buffer_limit = buffer_limit
        self.keep_bodies = keep_bodies
        self.h2_idle = h2_idle
        self.policy = {"redact": False, "block": False, "allow": None, "deny": None, **(policy or {})}
        self.upstream_ca = upstream_ca
        self.insecure = insecure
        self.passthrough = list(passthrough or [])
        self.resolve_client = resolve_client
        self.should_bypass_client = should_bypass_client
        self.connect_override = connect_override
        self.upstream = upstream
        self.trusted_roots = trusted_roots

        self.records: List[Dict[str, Any]] = []
        self.max_records = max_records
        self.dropped_records = 0
        self.rejected: _Capped = _Capped()  # host -> reason a client refused interception
        self._soft_fails: _Capped = _Capped()
        self._seq = 0
        self._open: Set[int] = set()
        self._open_records: Dict[int, Dict[str, Any]] = {}
        self._h1_only: Set[str] = set()
        self._sockets: Set[Any] = set()
        self._pools: Set[Pool] = set()
        self._lock = threading.RLock()
        self._listeners: Dict[str, List[Callable[..., None]]] = defaultdict(list)
        self._client_contexts: Dict[Tuple[str, ...], ssl.SSLContext] = {}
        self._lookup_pool = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="blab-procs")
        self._sni_meta: Dict[int, Dict[str, Any]] = {}
        self.internal_errors = 0
        self.port: Optional[int] = None
        self.url: Optional[str] = None
        self._server: Optional[socket.socket] = None
        self._closing = False

    # --- events -------------------------------------------------------------

    def on(self, event: str, fn: Callable[..., None]) -> None:
        self._listeners[event].append(fn)

    def emit(self, event: str, *args: Any) -> None:
        with self._lock:
            for fn in list(self._listeners.get(event, [])):
                try:
                    fn(*args)
                except Exception:
                    if event != "internal-error":
                        self.internal_errors += 1

    # --- life cycle -----------------------------------------------------------

    def listen(self, port: int = 0, host: str = "127.0.0.1") -> int:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((host, port))
        server.listen(256)
        self._server = server
        self.port = server.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self._accept_loop, daemon=True, name="blab-accept").start()
        return self.port

    def flush(self) -> None:
        """Mark every in-flight exchange as finished (used when the child
        exits while a streaming response is still open)."""
        with self._lock:
            open_records = list(self._open_records.values())
        for record in open_records:
            record["incomplete"] = True
            self._finish(record)

    def close(self) -> None:
        self._closing = True
        self.flush()
        if self._server is not None:
            try:
                self._server.close()
            except OSError:
                pass
        with self._lock:
            pools = list(self._pools)
            sockets = list(self._sockets)
        for pool in pools:
            pool.close()
        for sock in sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        self._lookup_pool.shutdown(wait=False)

    def _accept_loop(self) -> None:
        assert self._server is not None
        while not self._closing:
            try:
                sock, addr = self._server.accept()
            except OSError:
                if self._closing:
                    return
                continue
            threading.Thread(target=self._guard, args=(self._serve_plain, sock, addr), daemon=True,
                             name="blab-conn").start()

    def _guard(self, fn: Callable[..., None], conn: Any, *args: Any) -> None:
        """A bug in handling one connection must cost that connection, not
        the session: the program being watched loses its network if the
        proxy goes away."""
        try:
            fn(conn, *args)
        except Exception as err:  # noqa: BLE001
            self.internal_errors += 1
            self.emit("internal-error", err)
            try:
                conn.close()
            except Exception:
                pass

    def _track(self, sock: Any) -> None:
        with self._lock:
            self._sockets.add(sock)

    def _untrack(self, sock: Any) -> None:
        with self._lock:
            self._sockets.discard(sock)

    # --- records ------------------------------------------------------------

    def _new_record(self, **fields: Any) -> Dict[str, Any]:
        if self.scanner and fields.get("path"):
            fields["path"] = self.scanner.mask(fields["path"])
        with self._lock:
            self._seq += 1
            record: Dict[str, Any] = {
                "id": self._seq, "t0": int(time.time() * 1000), "dur": None, "protocol": "https",
                "httpVersion": "1.1", "method": "GET", "host": "", "port": 0, "path": "/", "status": None,
                "reqBytes": 0, "resBytes": 0, "reqContentType": "", "resContentType": "", "category": "other",
                "client": None, "inspected": True, "findings": [], "ids": [], "blocked": False, "redacted": 0,
                "note": None, "error": None,
            }
            record.update(fields)
            record["category"] = categorize(record["host"])
            self.records.append(record)
            self._open_records[record["id"]] = record
        self.emit("start", record)
        return record

    def _finish(self, record: Dict[str, Any]) -> None:
        with self._lock:
            if self._open_records.pop(record["id"], None) is None:
                return
            record["dur"] = int(time.time() * 1000) - record["t0"]
        self.emit("record", record)
        with self._lock:
            # A session can run for days. The totals live in whoever listens
            # to 'record'; the per-request detail kept here is the most recent.
            if len(self.records) > self.max_records * 1.25:
                keep_from = len(self.records) - self.max_records
                kept = [r for i, r in enumerate(self.records) if i >= keep_from or r["id"] in self._open_records]
                self.dropped_records += len(self.records) - len(kept)
                self.records = kept

    # --- helpers --------------------------------------------------------------

    def _scan(self, request: Dict[str, Any], record: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        """Scanning must never be the reason a request fails."""
        try:
            return self.scanner.scan_request(request)
        except Exception as err:  # noqa: BLE001
            if record is not None:
                record["note"] = f"scan failed: {err}"
            return {"findings": [], "ids": []}

    def _redact(self, request: Dict[str, Any], record: Optional[Dict[str, Any]]) -> Set[str]:
        try:
            return self.scanner.redact_request(request)
        except Exception as err:  # noqa: BLE001
            if record is not None:
                record["note"] = f"redaction failed: {err}"
            return set()

    def _host_verdict(self, host: str) -> Optional[str]:
        if host_matches(host, self.policy.get("deny")):
            return f"host {host} is on the deny list"
        allow = self.policy.get("allow")
        if allow and not host_matches(host, allow):
            return f"host {host} is not on the allow list"
        return None

    def _connect_target(self, host: str, port: int) -> Tuple[str, int]:
        if self.connect_override:
            return self.connect_override(host, port) or (host, port)
        return host, port

    def _via(self, host: str, port: int, scheme: str) -> Any:
        """The upstream proxy to reach host:port through, or None to connect
        directly. Rerouted hosts (the demo, tests) are always reached directly."""
        if not self.upstream or self.connect_override:
            return None
        return proxy_for(self.upstream, host, port, scheme)

    def _client_of(self, conn: ClientConn) -> Any:
        if not self.resolve_client:
            return None
        if not conn._client_looked_up:
            conn._client_looked_up = True
            try:
                future = self._lookup_pool.submit(self.resolve_client, conn.remote_port)
                conn._client = future.result(timeout=1.5)
            except Exception:
                conn._client = None
        return conn._client

    def _client_context(self, alpn: Tuple[str, ...]) -> ssl.SSLContext:
        ctx = self._client_contexts.get(alpn)
        if ctx is None:
            ctx = ssl.create_default_context()
            roots = self.trusted_roots
            if roots is None:
                from .env import trusted_roots

                roots = trusted_roots()
                self.trusted_roots = roots
            if roots:
                try:
                    ctx.load_verify_locations(cadata="\n".join(roots))
                except ssl.SSLError:
                    for pem in roots:
                        try:
                            ctx.load_verify_locations(cadata=pem)
                        except ssl.SSLError:
                            pass
            extra = self.upstream_ca
            if extra:
                for pem in [extra] if isinstance(extra, (str, bytes)) else list(extra):
                    ctx.load_verify_locations(cadata=pem.decode() if isinstance(pem, bytes) else pem)
            if self.insecure:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            ctx.set_alpn_protocols(list(alpn))
            self._client_contexts[alpn] = ctx
        return ctx

    def _dial(self, host: str, port: int, scheme: str) -> Tuple[socket.socket, bytes]:
        """A plain TCP connection to host:port, directly or through the
        upstream proxy. Returns the socket and any bytes already received."""
        via = self._via(host, port, scheme)
        if via:
            sock, leftover = connect_through(via, host, port)
        else:
            target_host, target_port = self._connect_target(host, port)
            sock = socket.create_connection((target_host, target_port), timeout=CONNECT_TIMEOUT)
            leftover = b""
        sock.settimeout(None)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._track(sock)
        return sock, leftover

    def _dial_tls(self, host: str, port: int, alpn: Tuple[str, ...], sni: Optional[str]) -> TlsStream:
        raw, leftover = self._dial(host, port, "https")
        try:
            name = sni or host
            stream = TlsStream(raw, self._client_context(alpn), server_side=False, server_hostname=name,
                               initial=leftover)
            raw.settimeout(CONNECT_TIMEOUT)
            stream.do_handshake()
            raw.settimeout(None)
            return stream
        except BaseException:
            self._untrack(raw)
            try:
                raw.close()
            except OSError:
                pass
            raise

    # --- plain connections from the client -----------------------------------

    def _serve_plain(self, sock: socket.socket, addr: Any) -> None:
        self._track(sock)
        sock.settimeout(KEEPALIVE_SECONDS)
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        conn = ClientConn(self, sock, None, addr[1])
        handed_over = False
        try:
            handed_over = self._serve_h1(conn)
        finally:
            if not handed_over:
                conn.close()
                self._untrack(sock)

    def _serve_h1(self, conn: ClientConn) -> bool:
        """Serve HTTP/1.1 requests on a connection until it ends. Returns True
        when the socket was handed over to something else (a CONNECT tunnel)
        that closes it itself."""
        pool = Pool()
        with self._lock:
            self._pools.add(pool)
        try:
            while not conn.closed:
                try:
                    head = conn.reader.read_head()
                except (h1.ProtocolError, h1.Closed):
                    return False
                if head is None:
                    meta = conn.meta
                    if (meta and meta.get("tls") and meta.get("requests") == 0 and not meta.get("failed")
                            and time.monotonic() - meta.get("secured_at", 0) < 3):
                        # Some clients check the certificate only after the
                        # handshake and then just hang up, without a TLS alert.
                        self._handshake_failed(meta, ConnectionResetError(
                            "hung up right after the TLS handshake without sending a request"))
                    return False
                try:
                    method, target, version, headers = h1.parse_request_head(head)
                except h1.ProtocolError:
                    try:
                        conn.sock.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                    except OSError:
                        pass
                    return False
                if method == "CONNECT":
                    if conn.meta is not None:
                        return False  # no tunnels inside tunnels
                    self._on_connect(conn, target)
                    return True
                tokens = h1.connection_tokens(headers)
                if get_header(headers, "upgrade") and "upgrade" in tokens:
                    self._on_upgrade(conn, method, target, headers)
                    return True
                try:
                    body = h1.request_body(conn.reader, headers)
                except h1.ProtocolError:
                    conn.sock.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                    return False
                keep_alive = ("close" not in tokens) if version == "1.1" else ("keep-alive" in tokens)

                def read(timeout: Optional[float], body: h1.Body = body) -> bytes:
                    if timeout is None:
                        return body.read()
                    conn.sock.settimeout(timeout)
                    try:
                        return body.read()
                    finally:
                        if not conn.closed:
                            conn.sock.settimeout(KEEPALIVE_SECONDS)

                has_body = body.kind != "none" and not body.done
                incoming = Incoming(method, target, version, headers, read=read, has_body=has_body)
                incoming.complete = body.done
                out = H1Outgoing(conn, method, version, keep_alive)
                if get_header(headers, "expect") and get_header(headers, "expect").lower() == "100-continue" and has_body:
                    try:
                        conn.sock.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                    except OSError:
                        return False
                self._on_request(conn, incoming, out, pool)
                if not out.keep_alive or conn.closed:
                    return False
                if not body.done:
                    # The answer went out before the body was read (a block,
                    # say). Read the rest so the next request lines up.
                    try:
                        conn.sock.settimeout(5)
                        body.drain()
                        conn.sock.settimeout(KEEPALIVE_SECONDS)
                    except (OSError, h1.Closed, h1.ProtocolError):
                        return False
            return False
        finally:
            pool.done_with_client()
            with self._lock:
                self._pools.discard(pool)

    # --- CONNECT tunnels ----------------------------------------------------

    def _refuse(self, conn: ClientConn, response: str) -> None:
        try:
            conn.sock.sendall(response.encode("utf-8"))
            conn.sock.shutdown(socket.SHUT_WR)
            conn.sock.settimeout(2)
            while conn.sock.recv(65536):
                pass
        except OSError:
            pass
        conn.close()
        self._untrack(conn.sock)

    def _on_connect(self, conn: ClientConn, authority: str) -> None:
        host, port = parse_authority(authority, 443)
        if not valid_target(host, port):
            self._refuse(conn, "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"
                               "blabbermouth: not a host and port\n")
            return
        assert port is not None
        meta: Dict[str, Any] = {"host": host, "port": port, "tls": False, "sni": None, "client": None}
        verdict = self._host_verdict(host)
        if verdict:
            record = self._new_record(protocol="tunnel", method="CONNECT", host=host, port=port, path="",
                                      inspected=False, blocked=True, note=verdict)
            self._refuse(conn, f"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"
                               f"blabbermouth: {verdict}\n")
            record["client"] = self._client_of(conn)
            self._finish(record)
            return
        try:
            conn.sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        except OSError:
            conn.close()
            return

        first: Optional[bytes]
        if conn.reader.buf:
            first = conn.reader.buf
        else:
            conn.sock.settimeout(2)
            try:
                first = conn.sock.recv(16, socket.MSG_PEEK)
            except (socket.timeout, TimeoutError):
                first = None  # server-speaks-first protocols never send a first byte
            except OSError:
                first = b""
            if first == b"":
                conn.close()  # the client gave up before saying anything
                self._untrack(conn.sock)
                return
            conn.sock.settimeout(KEEPALIVE_SECONDS)
        meta["client"] = self._client_of(conn)

        is_tls = bool(first) and len(first) >= 3 and first[0] == 0x16 and first[1] == 0x03
        looks_http = bool(first) and bool(HTTP_TOKEN.match(first[:12].decode("latin-1")))
        if is_tls:
            reason = None
            if not self.intercept:
                reason = "interception is off"
            elif host_matches(host, self.passthrough):
                reason = "host is on the passthrough list"
            elif host in self.rejected:
                reason = self.rejected[host]
            elif self.should_bypass_client:
                reason = self.should_bypass_client(meta["client"], host) or None
            if reason:
                self._tunnel(conn, meta, reason)
            else:
                self._terminate_tls(conn, meta)
        elif looks_http:
            if first is not None and not conn.reader.buf and len(first) < 12:
                pass
            inner = ClientConn(self, conn.sock, meta, conn.remote_port, reader=conn.reader)
            inner._client, inner._client_looked_up = meta["client"], True
            try:
                self._serve_h1(inner)
            finally:
                inner.close()
                self._untrack(conn.sock)
        else:
            self._tunnel(conn, meta, "not HTTP or TLS" if first else "client sent nothing first")

    def _on_sni(self, sslobj: Any, name: Optional[str], _ctx: ssl.SSLContext) -> None:
        meta = self._sni_meta.get(id(sslobj))
        if name:
            if meta is not None:
                meta["sni"] = name
            try:
                sslobj.context = self.ca.context_for(name)
            except Exception:
                pass

    def _terminate_tls(self, conn: ClientConn, meta: Dict[str, Any]) -> None:
        meta["tls"] = True
        ctx = self.ca.context_for(meta["host"])
        ctx.sni_callback = self._on_sni
        initial, conn.reader.buf = conn.reader.buf, b""
        stream = TlsStream(conn.sock, ctx, server_side=True, initial=initial)
        self._sni_meta[id(stream.obj)] = meta
        conn.sock.settimeout(30)
        try:
            stream.do_handshake()
        except (ssl.SSLError, OSError) as err:
            self._handshake_failed(meta, err)
            conn.close()
            self._untrack(conn.sock)
            return
        finally:
            self._sni_meta.pop(id(stream.obj), None)
        conn.sock.settimeout(KEEPALIVE_SECONDS)
        meta["secured_at"] = time.monotonic()
        meta["requests"] = 0
        meta["socket"] = stream
        inner = ClientConn(self, stream, meta, conn.remote_port)
        inner._client, inner._client_looked_up = meta["client"], True
        try:
            if stream.selected_alpn_protocol() == "h2":
                self._serve_h2(inner, meta)
            else:
                self._serve_h1(inner)
        finally:
            inner.close()
            self._untrack(conn.sock)

    def _handshake_failed(self, meta: Dict[str, Any], err: BaseException) -> None:
        """The client would not complete a TLS handshake with our
        certificate: it pins certificates or ignores the CA environment
        variables. Remember that, so the next connection to this host is
        tunnelled instead of broken."""
        if meta.get("failed"):
            return
        meta["failed"] = True
        client = meta.get("client")
        who = client.get("name") if isinstance(client, dict) and client.get("name") else "the client"
        reason = f"{who} refused the interception certificate"
        # A TLS alert is an unambiguous refusal. A bare disconnect can also be
        # a cancelled request, so it takes two of those to stop intercepting.
        code = str(getattr(err, "reason", "") or "")
        explicit = bool(re.search(r"ALERT|CERTIFICATE|UNKNOWN_CA", code, re.I))
        with self._lock:
            strikes = self._soft_fails.get(meta["host"], 0) + 1
            self._soft_fails.put(meta["host"], strikes)
            if explicit or strikes >= 2:
                self.rejected.put(meta["host"], reason)
        record = self._new_record(protocol="tunnel", method="CONNECT", host=meta["host"], port=meta["port"], path="",
                                  inspected=False, client=client, error=reason, note=code or str(err), rejected=True)
        self._finish(record)
        self.emit("rejected", {"host": meta["host"], "client": client, "error": err,
                               "learned": meta["host"] in self.rejected})

    def _tunnel(self, conn: ClientConn, meta: Dict[str, Any], reason: str) -> None:
        record = self._new_record(protocol="tunnel", method="CONNECT", host=meta["host"], port=meta["port"], path="",
                                  inspected=False, client=meta.get("client"), note=reason)
        try:
            try:
                upstream, leftover = self._dial(meta["host"], meta["port"], "https")
            except (OSError, UpstreamProxyError) as err:
                record["error"] = error_text(err)
                record["unreachable"] = True
                return
            pending, conn.reader.buf = conn.reader.buf, b""
            conn.sock.settimeout(None)
            try:
                if pending:
                    upstream.sendall(pending)
                    record["reqBytes"] += len(pending)
                if leftover:
                    conn.sock.sendall(leftover)
                    record["resBytes"] += len(leftover)
            except OSError as err:
                record["error"] = error_text(err)
                upstream.close()
                return
            _relay(conn.sock, upstream, record)
            self._untrack(upstream)
        finally:
            conn.close()
            self._untrack(conn.sock)
            self._finish(record)

    # --- HTTP/2 from the client ---------------------------------------------

    def _serve_h2(self, conn: ClientConn, meta: Dict[str, Any]) -> None:
        pool = Pool()
        with self._lock:
            self._pools.add(pool)

        def on_request(stream: H2Stream) -> None:
            # The reader thread can hand over a request before H2Conn()
            # below has returned, so take the connection from the stream.
            h2c = stream.conn
            try:
                self._on_h2_request(conn, h2c, stream, pool)
            except Exception as err:  # noqa: BLE001
                self.internal_errors += 1
                self.emit("internal-error", err)
                h2c.reset(stream.id)
            finally:
                h2c.stream_done(stream)

        h2c = H2Conn(conn.sock, client_side=False, on_request=on_request, idle_timeout=self.h2_idle or None)
        h2c.thread.join()
        if meta.get("requests") == 0 and not h2c.spoke and not meta.get("failed") \
                and time.monotonic() - meta.get("secured_at", 0) < 3:
            self._handshake_failed(meta, ConnectionResetError(
                "hung up right after the TLS handshake without sending a request"))
        pool.done_with_client()
        with self._lock:
            self._pools.discard(pool)

    def _on_h2_request(self, conn: ClientConn, h2c: H2Conn, stream: H2Stream, pool: Pool) -> None:
        method = stream.pseudo(":method") or "GET"
        path = stream.pseudo(":path") or "/"
        authority = stream.pseudo(":authority")
        headers = [(n, v) for n, v in stream.headers or [] if not n.startswith(":")]
        incoming = Incoming(method, path, "2", headers, authority=authority,
                            read=lambda timeout: stream.read(timeout), has_body=not stream.end_after_headers)
        out = H2Outgoing(h2c, stream, method)
        self._on_request(conn, incoming, out, pool)
        if not incoming.complete:
            # Nobody wants the rest of the upload any more.
            h2c.reset(stream.id)

    # --- requests -------------------------------------------------------------

    def _target_of(self, incoming: Incoming, meta: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """Where a request is going. None for a request aimed at the proxy itself."""
        url = incoming.url or "/"
        if meta:
            scheme = "https" if meta.get("tls") else "http"
            path = url
            m = re.match(r"^https?://[^/?#]*([^#]*)", url, re.I)
            if m:
                path = m.group(1) or "/"
                if path.startswith("?"):
                    path = "/" + path
            authority = (incoming.authority if incoming.http_version == "2" else get_header(incoming.headers, "host")) \
                or meta["host"]
            return {"scheme": scheme, "host": meta["host"], "port": meta["port"], "path": path,
                    "authority": authority, "sni": meta.get("sni")}
        m = re.match(r"^(https?)://([^/?#]*)([^#]*)", url, re.I)
        if not m:
            return None
        scheme = m.group(1).lower()
        authority = m.group(2)
        if "@" in authority:
            authority = authority.rsplit("@", 1)[1]
        host, port = parse_authority(authority, 443 if scheme == "https" else 80)
        if not host or port is None or not 1 <= port <= 65535:
            raise ValueError("bad target")
        path = m.group(3) or "/"
        if path.startswith("?"):
            path = "/" + path
        return {"scheme": scheme, "host": host.lower(), "port": port, "path": path, "authority": authority, "sni": None}

    def _on_request(self, conn: ClientConn, incoming: Incoming, out: Outgoing, pool: Pool) -> None:
        meta = conn.meta
        try:
            target = self._target_of(incoming, meta)
        except Exception:  # noqa: BLE001
            out.reply(400, "blabbermouth: could not parse the request target\n")
            return
        if target is None:
            out.reply(404, "This is the blabbermouth proxy. Point HTTP_PROXY / HTTPS_PROXY at it; "
                           "there is nothing to browse here.\n")
            return
        if self.port and target["port"] == self.port and target["host"] in ("127.0.0.1", "localhost"):
            out.reply(508, "blabbermouth: refusing to proxy to itself\n")
            return
        if meta is not None:
            meta["requests"] = meta.get("requests", 0) + 1
        record = self._new_record(protocol=target["scheme"], httpVersion=incoming.http_version,
                                  method=incoming.method, host=target["host"], port=target["port"],
                                  path=target["path"], client=meta.get("client") if meta else None)
        if meta is None:
            record["client"] = self._client_of(conn)
        try:
            self._exchange(incoming, out, record, target, pool)
        except ClientGone:
            record["incomplete"] = True
            out.destroy()
            self._finish(record)
        except Exception as err:  # noqa: BLE001
            self._fail(out, record, err)

    def _read_body(self, incoming: Incoming, limit: int, seconds: float) -> Tuple[bytes, bool]:
        parts: List[bytes] = []
        size = 0
        deadline = time.monotonic() + seconds
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                return b"".join(parts), False
            try:
                chunk = incoming.read(left)
            except (socket.timeout, TimeoutError):
                return b"".join(parts), False
            except (h1.Closed, StreamReset, OSError):
                raise ClientGone("the client hung up in the middle of the body")
            if not chunk:
                return b"".join(parts), True
            parts.append(chunk)
            size += len(chunk)
            if size > limit:
                return b"".join(parts), False

    def _exchange(self, incoming: Incoming, out: Outgoing, record: Dict[str, Any], target: Dict[str, Any],
                  pool: Pool) -> None:
        is_h2 = incoming.http_version == "2"
        headers = list(incoming.headers)
        listed = h1.connection_tokens(headers)
        grpc_like = bool(re.match(r"^application/(grpc|connect\+)", get_header(headers, "content-type") or "", re.I))
        kept: Headers = []
        for name, value in headers:
            n = name.lower()
            if n == "te":
                if is_h2 and value.lower() == "trailers":
                    kept.append((name, value))
                continue
            if n == "expect":
                continue  # 100-continue was already answered
            if n in HOP_BY_HOP or n in listed:
                continue
            kept.append((name, value))
        headers = kept
        if not get_header(headers, "host"):
            headers.insert(0, ("Host", target["authority"]))

        record["reqContentType"] = get_header(headers, "content-type") or ""
        try:
            content_length: Optional[int] = int(get_header(headers, "content-length") or "")
        except ValueError:
            content_length = None
        has_body = incoming.has_body

        verdict = self._host_verdict(target["host"])
        if verdict:
            return self._block(out, record, verdict)

        request: Dict[str, Any] = {
            "host": target["host"], "category": record["category"], "url": target["path"], "headers": headers,
            "body": None, "body_truncated": False, "content_type": record["reqContentType"],
            "content_encoding": get_header(headers, "content-encoding") or "",
            "grpc_encoding": get_header(headers, "grpc-encoding") or "",
        }

        active = bool(self.scanner and (self.policy.get("redact") or self.policy.get("block")))
        prefix: Optional[bytes] = None  # body bytes read before forwarding started
        body_complete = False
        early: Optional[Dict[str, Any]] = None

        if active:
            # To redact or block we must see the body before it leaves, so
            # read it first. Streaming RPCs and oversized or slow bodies are
            # forwarded as they come, with only the URL and headers enforced.
            bufferable = has_body and not grpc_like and not (content_length is not None and content_length > self.buffer_limit)
            if bufferable:
                prefix, body_complete = self._read_body(incoming, self.buffer_limit, 3.0)
                if not body_complete:
                    record["note"] = "body too large or too slow to hold back; forwarded without redaction"
            elif not has_body:
                body_complete = True
                prefix = b""
            if body_complete:
                request["body"] = prefix
            before = self._scan(request, record)
            after = before
            if self.policy.get("redact"):
                scrubbed = self._redact(request, record)
                if scrubbed:
                    after = self._scan(request, record)
                    remaining = {_finding_key(f) for f in after["findings"]}
                    for finding in before["findings"]:
                        if _finding_key(finding) not in remaining:
                            finding["redacted"] = True
                    record["redacted"] = sum(1 for f in before["findings"] if f.get("redacted"))
                    headers = request["headers"]
                    target = {**target, "path": request["url"]}
                    if request.get("body_changed"):
                        prefix = request["body"]
                        headers = set_header(headers, "Content-Length", str(len(prefix or b"")))
            if body_complete:
                record["findings"] = before["findings"]
                record["ids"] = before["ids"]
                if before.get("bodyNote"):
                    record["note"] = before["bodyNote"]
            else:
                early = before  # merged with the body scan once the stream ends
            if self.policy.get("block"):
                leak = next((f for f in after["findings"] if f.get("class") == "leak" and f.get("severity") != "low"), None)
                if leak:
                    if not body_complete:
                        record["findings"] = before["findings"]
                    return self._block(out, record, f"request would leak {leak['label']}")

        capture = Capture(max(self.scan_limit, self.keep_bodies))
        if prefix:
            capture.push(prefix)
        needs_scan = bool(self.scanner) and not (active and body_complete)

        def after_body() -> None:
            record["reqBytes"] = header_bytes(incoming.method, target["path"], headers) + capture.total
            if self.keep_bodies and capture.size:
                record["reqBody"] = capture.buffer()[: self.keep_bodies]
            if not needs_scan:
                return
            request["body"] = capture.buffer()[: self.scan_limit] if capture.size else None
            request["body_truncated"] = capture.total > self.scan_limit
            request["headers"] = headers
            result = self._scan(request, record)
            # Findings scrubbed from the URL or headers before sending are no
            # longer in the request; keep them so the report can say so.
            scrubbed_early = [f for f in early["findings"] if f.get("redacted")] if early else []
            record["findings"] = scrubbed_early + result["findings"]
            record["ids"] = result["ids"]
            if result.get("bodyNote") and not record.get("note"):
                record["note"] = result["bodyNote"]

        pool.enter()
        try:
            exchange = self._open_upstream(incoming, target, headers, pool, has_body and not body_complete or bool(prefix),
                                           content_known=(prefix is not None and body_complete) or content_length is not None)
            # Send the body.
            try:
                if prefix:
                    exchange.write(prefix)
                if not body_complete and has_body:
                    while True:
                        try:
                            chunk = incoming.read()
                        except (h1.Closed, StreamReset, OSError, h1.ProtocolError):
                            # Cancelled mid-upload: stop the upstream side as well.
                            exchange.abort()
                            record["incomplete"] = True
                            after_body()
                            out.destroy()
                            self._finish(record)
                            return
                        if not chunk:
                            break
                        capture.push(chunk)
                        exchange.write(chunk)
                exchange.end()
            except (OSError, StreamReset, h1.Closed) as err:
                exchange.abort()
                after_body()
                raise _UpstreamFailed(err) from err
            after_body()

            try:
                status, reason, pairs, body, trailers = exchange.response()
            except (OSError, StreamReset, h1.Closed, h1.ProtocolError, UpstreamProxyError) as err:
                exchange.abort()
                raise _UpstreamFailed(err) from err
            record["status"] = status
            record["resContentType"] = get_header(pairs, "content-type") or ""
            record["resBytes"] = header_bytes("", "", pairs)
            gone = out.gone()
            if not gone:
                try:
                    out.write_head(status, reason, pairs)
                except ClientGone:
                    gone = True
            if gone:
                # The client sent its whole request and left without waiting
                # for the answer (a program flushing telemetry as it exits).
                # Without a proxy the server would still have received the
                # request, and it did here too.
                record["incomplete"] = True
                record["note"] = record.get("note") or "the client did not wait for the response"
                exchange.abort()
                self._finish(record)
                out.destroy()
                return
            try:
                for chunk in body:
                    record["resBytes"] += len(chunk)
                    out.write(chunk)
            except ClientGone:
                exchange.abort()
                raise
            except (OSError, StreamReset, h1.Closed, h1.ProtocolError) as err:
                record["error"] = record.get("error") or error_text(err)
                exchange.abort()
                out.destroy()
                self._finish(record)
                return
            out.end(trailers() or None)
            exchange.done()
            self._finish(record)
        except _UpstreamFailed as failed:
            self._fail(out, record, failed.err)
        finally:
            pool.leave()

    # --- upstream exchanges ---------------------------------------------------

    def _open_upstream(self, incoming: Incoming, target: Dict[str, Any], headers: Headers, pool: Pool,
                       sends_body: bool, content_known: bool) -> "_Exchange":
        try:
            if incoming.http_version == "2" and target["scheme"] == "https":
                session = self._h2_session(target, pool)
                if isinstance(session, H2Conn):
                    return _H2Exchange(self, session, incoming.method, target, headers)
                if isinstance(session, UpstreamConn):
                    return _H1Exchange(self, pool, incoming.method, target, headers, sends_body, content_known,
                                       conn=session)
            return _H1Exchange(self, pool, incoming.method, target, headers, sends_body, content_known)
        except (OSError, UpstreamProxyError, StreamReset, h1.Closed) as err:
            raise _UpstreamFailed(err) from err

    def _origin_of(self, target: Dict[str, Any]) -> str:
        host = f"[{target['host']}]" if is_ipv6(target["host"]) else target["host"]
        return f"https://{host}:{target['port']}"

    def _h2_session(self, target: Dict[str, Any], pool: Pool) -> Any:
        """The HTTP/2 session for an origin, or None (or an HTTP/1.1
        connection already opened to find out) when it only speaks 1.1."""
        origin = self._origin_of(target)
        if origin in self._h1_only:
            return None
        while True:
            with pool.lock:
                session = pool.h2.get(origin)
                if session is not None and not session.closed and not session.closed_by_peer:
                    return session
                if session is not None:
                    pool.h2.pop(origin, None)
                waiting = pool.h2_pending.get(origin)
                if waiting is None:
                    pool.h2_pending[origin] = threading.Event()
                    break
            waiting.wait(CONNECT_TIMEOUT + 5)
            if origin in self._h1_only:
                return None
        try:
            stream = self._dial_tls(target["host"], target["port"], ("h2", "http/1.1"), target.get("sni"))
            if stream.selected_alpn_protocol() != "h2":
                with self._lock:
                    self._h1_only.add(origin)
                conn = UpstreamConn(stream, ("https", target["host"], target["port"], target.get("sni")))
                pool.track(conn)
                return conn
            session = H2Conn(stream, client_side=True)
            with pool.lock:
                pool.h2[origin] = session
            pool.track(session)
            return session
        finally:
            with pool.lock:
                event = pool.h2_pending.pop(origin, None)
            if event:
                event.set()

    def _block(self, out: Outgoing, record: Dict[str, Any], reason: str) -> None:
        record["blocked"] = True
        record["status"] = 403
        record["note"] = reason
        out.reply(403, f"blabbermouth blocked this request: {reason}\n", {"x-blabbermouth": "blocked"})
        self._finish(record)

    def _fail(self, out: Outgoing, record: Dict[str, Any], err: BaseException) -> None:
        code = error_text(err)
        record["error"] = code
        if not record.get("status"):
            record["unreachable"] = True  # no answer came: the server was never reached
        record["status"] = record.get("status") or 502
        if not out.headers_sent:
            out.reply(502, f"blabbermouth could not reach {record['host']}: {code}\n",
                      {"x-blabbermouth": "upstream-error"})
        else:
            out.destroy()
        self._finish(record)

    # --- WebSocket / Upgrade ------------------------------------------------

    def _on_upgrade(self, conn: ClientConn, method: str, url: str, headers: Headers) -> None:
        meta = conn.meta
        try:
            target = self._target_of(Incoming(method, url, "1.1", headers, read=lambda t: b"", has_body=False), meta)
        except Exception:  # noqa: BLE001
            target = None
        if not target:
            self._refuse(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            return
        if meta is not None:
            meta["requests"] = meta.get("requests", 0) + 1
        is_tls = target["scheme"] == "https"
        record = self._new_record(protocol="wss" if is_tls else "ws", method=method, host=target["host"],
                                  port=target["port"], path=target["path"],
                                  client=meta.get("client") if meta else self._client_of(conn))

        kept: Headers = []
        for name, value in headers:
            n = name.lower()
            if n in ("proxy-connection", "proxy-authorization"):
                continue
            # Without the compression extension every frame stays readable.
            if n == "sec-websocket-extensions" and self.scanner:
                continue
            kept.append((name, value))
        headers = kept

        block_reason = self._host_verdict(target["host"])
        request = {"host": target["host"], "category": record["category"], "url": target["path"], "headers": headers,
                   "body": None, "content_type": ""}
        if self.scanner:
            before = self._scan(request, record)
            record["findings"] = before["findings"]
            record["ids"] = before["ids"]
            after = before
            if self.policy.get("redact"):
                scrubbed = self._redact(request, record)
                if scrubbed:
                    after = self._scan(request, record)
                    remaining = {_finding_key(f) for f in after["findings"]}
                    for finding in before["findings"]:
                        if _finding_key(finding) not in remaining:
                            finding["redacted"] = True
                    record["redacted"] = sum(1 for f in before["findings"] if f.get("redacted"))
                    headers = request["headers"]
                    target = {**target, "path": request["url"]}
            if not block_reason and self.policy.get("block"):
                leak = next((f for f in after["findings"] if f.get("class") == "leak" and f.get("severity") != "low"), None)
                if leak:
                    block_reason = f"request would leak {leak['label']}"
        if block_reason:
            record["blocked"] = True
            record["status"] = 403
            record["note"] = block_reason
            self._refuse(conn, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"
                               f"blabbermouth blocked this request: {block_reason}\n")
            self._finish(record)
            return

        def on_message(payload: bytes) -> None:
            try:
                result = self.scanner.scan_request({"host": target["host"], "category": record["category"], "url": "",
                                                    "headers": [], "body": payload, "content_type": ""})
                with self._lock:
                    for finding in result["findings"]:
                        finding["where"] = "ws"
                        same = next((f for f in record["findings"] if f["wire"] == finding["wire"]
                                     and f["encoding"] == finding["encoding"] and f["where"] == "ws"
                                     and f["detail"] == finding["detail"]), None)
                        if same:
                            same["count"] += finding["count"]
                        else:
                            record["findings"].append(finding)
                    for wid in result["ids"]:
                        if wid not in record["ids"]:
                            record["ids"].append(wid)
            except Exception:  # noqa: BLE001
                pass  # scanning must never break the connection

        reader = WsFrameReader(on_message) if self.scanner else None
        upstream: Any = None
        try:
            try:
                if is_tls:
                    upstream = self._dial_tls(target["host"], target["port"], ("http/1.1",), target.get("sni"))
                else:
                    upstream, leftover = self._dial(target["host"], target["port"], "http")
                    if leftover:
                        conn.sock.sendall(leftover)
            except (OSError, UpstreamProxyError) as err:
                record["unreachable"] = True
                record["error"] = error_text(err)
                return
            head_text = f"{method} {target['path']} HTTP/1.1\r\n"
            for name, value in headers:
                head_text += f"{name}: {value}\r\n"
            head_text += "\r\n"
            upstream.sendall(head_text.encode("latin-1", "replace"))
            record["reqBytes"] += len(head_text)
            pending, conn.reader.buf = conn.reader.buf, b""
            if pending:
                record["reqBytes"] += len(pending)
                if reader:
                    reader.push(pending)
                upstream.sendall(pending)
            conn.sock.settimeout(None)
            _relay(conn.sock, upstream, record, on_client=reader.push if reader else None, status_from_server=True)
        except OSError as err:
            if not record.get("status"):
                record["error"] = error_text(err)
        finally:
            conn.close()
            self._untrack(conn.sock)
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass
            self._finish(record)


def _finding_key(f: Dict[str, Any]) -> str:
    return f"{f.get('wire')}|{f.get('encoding')}|{f.get('where')}|{f.get('detail')}"


class _UpstreamFailed(Exception):
    def __init__(self, err: BaseException) -> None:
        super().__init__(str(err))
        self.err = err


def _relay(client: Any, server: Any, record: Dict[str, Any], *, on_client: Optional[Callable[[bytes], None]] = None,
           status_from_server: bool = False) -> None:
    """Copy bytes both ways until either side closes."""
    stop = threading.Event()
    saw_status = [False]
    finished = [0]
    finished_lock = threading.Lock()

    def close_both() -> None:
        stop.set()
        for s in (client, server):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def pump(src: Any, dst: Any, counter: str, hook: Optional[Callable[[bytes], None]], linger: float) -> None:
        try:
            while not stop.is_set():
                try:
                    data = src.recv(65536)
                except OSError:
                    break
                if not data:
                    break
                record[counter] += len(data)
                if counter == "resBytes" and status_from_server and not saw_status[0]:
                    saw_status[0] = True
                    m = re.match(rb"^HTTP/1\.[01] (\d{3})", data[:16])
                    if m:
                        record["status"] = int(m.group(1))
                if hook:
                    try:
                        hook(data)
                    except Exception:  # noqa: BLE001
                        pass
                try:
                    dst.sendall(data)
                except OSError:
                    break
        finally:
            with finished_lock:
                finished[0] += 1
                both = finished[0] == 2
            if both:
                close_both()  # each side has closed: nothing left to wait for
            elif linger and not stop.is_set():
                # What the server sent is delivered; the client gets a few
                # seconds to close in turn.
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                stop.wait(linger)
            close_both()

    # A tunnel keeps a half-close going (the server may still answer); a
    # WebSocket has no use for one.
    up = threading.Thread(target=pump, args=(client, server, "reqBytes", on_client, 0 if status_from_server else 30),
                          daemon=True)
    up.start()
    pump(server, client, "resBytes", None, 5 if status_from_server else 30)
    up.join(timeout=35)


# --- the exchanges themselves ---------------------------------------------


class _Exchange:
    def write(self, data: bytes) -> None: ...
    def end(self) -> None: ...
    def response(self) -> Tuple[int, str, Headers, Iterable[bytes], Callable[[], Optional[Headers]]]: ...
    def abort(self) -> None: ...
    def done(self) -> None: ...


class _H1Exchange(_Exchange):
    def __init__(self, proxy: BlabProxy, pool: Pool, method: str, target: Dict[str, Any], headers: Headers,
                 sends_body: bool, content_known: bool, conn: Optional[UpstreamConn] = None) -> None:
        self.proxy = proxy
        self.pool = pool
        self.method = method
        is_tls = target["scheme"] == "https"
        path = target["path"]
        via = None if is_tls else proxy._via(target["host"], target["port"], "http")
        key = (target["scheme"], target["host"], target["port"], target.get("sni") if is_tls else None)
        out_headers = list(headers)
        if via:
            # Plain HTTP through the upstream proxy is sent to it in absolute
            # form, the way any client would.
            host_part = f"[{target['host']}]" if is_ipv6(target["host"]) else target["host"]
            path = f"http://{host_part}{'' if target['port'] == 80 else ':' + str(target['port'])}{path}"
            if via.auth:
                out_headers.append(("Proxy-Authorization", via.auth))
            key = ("via", via.host, via.port)
        self.chunked = sends_body and not content_known and get_header(out_headers, "content-length") is None
        if self.chunked:
            out_headers.append(("Transfer-Encoding", "chunked"))
        self.conn = conn or pool.take(key)
        fresh = self.conn is None
        if self.conn is None:
            if is_tls:
                sock = proxy._dial_tls(target["host"], target["port"], ("http/1.1",), target.get("sni"))
            elif via:
                sock = socket.create_connection((via.host, via.port), timeout=CONNECT_TIMEOUT)
                sock.settimeout(None)
                proxy._track(sock)
            else:
                sock, _ = proxy._dial(target["host"], target["port"], "http")
            self.conn = UpstreamConn(sock, key)
            pool.track(self.conn)
        self.conn.key = key
        head = h1.encode_head(f"{method} {path} HTTP/1.1", out_headers)
        try:
            self.conn.sock.sendall(head)
        except OSError:
            if fresh:
                raise
            # A kept-alive connection the server had closed: try a new one.
            self.conn.close()
            pool.forget(self.conn)
            self.conn = None
            self.__init__(proxy, pool, method, target, headers, sends_body, content_known)  # type: ignore[misc]
            return
        self.body: Optional[h1.Body] = None

    def write(self, data: bytes) -> None:
        if not data:
            return
        assert self.conn is not None
        self.conn.sock.sendall(h1.encode_chunk(data) if self.chunked else data)

    def end(self) -> None:
        if self.chunked:
            assert self.conn is not None
            self.conn.sock.sendall(h1.encode_last_chunk())

    def response(self):  # type: ignore[override]
        assert self.conn is not None
        while True:
            head = self.conn.reader.read_head()
            if head is None:
                raise ConnectionResetError(errno.ECONNRESET, "socket hang up")
            version, status, reason, pairs = h1.parse_response_head(head)
            if 100 <= status < 200 and status != 101:
                continue  # interim answers are not passed on
            break
        self.body = h1.response_body(self.conn.reader, pairs, self.method, status)
        tokens = h1.connection_tokens(pairs)
        if "close" in tokens or version == "1.0" or self.body.kind == "close":
            self.conn.reusable = False
        body = self.body
        return status, reason, pairs, body, lambda: body.trailers

    def abort(self) -> None:
        if self.conn is not None:
            self.conn.reusable = False
            self.conn.close()
            self.pool.forget(self.conn)

    def done(self) -> None:
        if self.conn is not None and self.body is not None and self.body.done and self.conn.reusable:
            self.pool.give(self.conn)
        elif self.conn is not None:
            self.abort()


class _H2Exchange(_Exchange):
    def __init__(self, proxy: BlabProxy, session: H2Conn, method: str, target: Dict[str, Any], headers: Headers) -> None:
        self.session = session
        h2_headers: Headers = [(":method", method), (":path", target["path"]), (":scheme", "https"),
                               (":authority", target["authority"])]
        for name, value in headers:
            n = name.lower()
            if n in H2_FORBIDDEN:
                continue
            h2_headers.append((n, value))
        self.stream = session.request(h2_headers)

    def write(self, data: bytes) -> None:
        if data:
            self.session.send_data(self.stream.id, data)

    def end(self) -> None:
        self.session.send_data(self.stream.id, b"", end_stream=True)

    def response(self):  # type: ignore[override]
        self.stream.headers_ready.wait()
        if self.stream.headers is None:
            raise StreamReset(self.stream.reset_code or 0)
        status = int(self.stream.pseudo(":status") or 0)
        pairs = [(n, v) for n, v in self.stream.headers if not n.startswith(":")]
        stream = self.stream
        return status, "", pairs, stream, lambda: stream.trailers

    def abort(self) -> None:
        self.session.reset(self.stream.id)
        self.session.stream_done(self.stream)

    def done(self) -> None:
        self.session.stream_done(self.stream)
