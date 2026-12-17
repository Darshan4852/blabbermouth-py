"""Test fixtures: a local origin server that speaks HTTP/1.1, HTTP/2 and
WebSocket, plus small clients that talk through the proxy the same way a real
program would (CONNECT, then TLS inside the tunnel)."""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import os
import re
import socket
import ssl
import subprocess
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlsplit

from blabbermouth import h1
from blabbermouth.ca import EphemeralCA
from blabbermouth.h2conn import H2Conn, H2Stream
from blabbermouth.proxy import BlabProxy
from blabbermouth.scan import Scanner
from blabbermouth.tlsstream import TlsStream
from blabbermouth.ws import WsFrameReader

# A made-up person. No real identity is used anywhere in the test suite.
FAKE = {
    "email": "jane.doe@example.com",
    "name": "Jane Doe",
    "username": "janedoe",
    "home": "/Users/janedoe",
    "hostname": "janes-macbook-pro",
    "uuid": "1B2C3D4E-5F60-7182-93A4-B5C6D7E8F901",
    "mac": "a4:83:e7:12:34:56",
    "token": "tok_live_9f8e7d6c5b4a39281706f5e4d3c2b1a0",
    "repo": "janedoe/secret-project",
}


def fake_wires() -> List[Dict[str, Any]]:
    return [
        {"id": "w1", "kind": "email", "label": "your git email", "labels": ["your git email"], "value": FAKE["email"], "severity": "high"},
        {"id": "w2", "kind": "name", "label": "your name", "labels": ["your name"], "value": FAKE["name"], "severity": "high"},
        {"id": "w3", "kind": "username", "label": "your OS username", "labels": ["your OS username"], "value": FAKE["username"], "severity": "low"},
        {"id": "w4", "kind": "homedir", "label": "your home directory path", "labels": [], "value": FAKE["home"], "severity": "low"},
        {"id": "w5", "kind": "hostname", "label": "your hostname", "labels": [], "value": FAKE["hostname"], "severity": "medium"},
        {"id": "w6", "kind": "device", "label": "hardware UUID", "labels": [], "value": FAKE["uuid"], "severity": "medium"},
        {"id": "w7", "kind": "device", "label": "MAC address (en0)", "labels": [], "value": FAKE["mac"], "severity": "medium", "mac": True},
        {"id": "w8", "kind": "secret", "label": "FAKE_API_TOKEN (env)", "labels": [], "value": FAKE["token"], "severity": "high", "name": "FAKE_API_TOKEN"},
        {"id": "w9", "kind": "project", "label": f"your repo ({FAKE['repo']})", "labels": [], "value": FAKE["repo"], "severity": "low"},
    ]


# --- origin server -----------------------------------------------------------


class Origin:
    """HTTPS (HTTP/2 + HTTP/1.1), HTTPS (HTTP/1.1 only) and plain HTTP."""

    def __init__(self) -> None:
        self.ca = EphemeralCA(organization="test origin CA", alpn=("h2", "http/1.1"))
        self.ca_h1 = EphemeralCA(organization="test origin CA (h1)", alpn=("http/1.1",))
        self.ca_pems = [self.ca.ca_cert_pem, self.ca_h1.ca_cert_pem]
        self.seen: List[Dict[str, Any]] = []
        self.aborted: List[str] = []
        self.servers: List[socket.socket] = []
        self.sockets: List[Any] = []
        self.secure_port = self._listen(lambda s: self._serve_tls(s, self.ca))
        self.h1only_port = self._listen(lambda s: self._serve_tls(s, self.ca_h1))
        self.plain_port = self._listen(lambda s: self._serve_h1(s))

    def _listen(self, handler: Callable[[socket.socket], None]) -> int:
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(64)
        self.servers.append(server)

        def loop() -> None:
            while True:
                try:
                    sock, _ = server.accept()
                except OSError:
                    return
                self.sockets.append(sock)
                threading.Thread(target=self._safe, args=(handler, sock), daemon=True).start()

        threading.Thread(target=loop, daemon=True).start()
        return server.getsockname()[1]

    def _safe(self, handler: Callable[[Any], None], sock: Any) -> None:
        try:
            handler(sock)
        except Exception:
            pass
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def _serve_tls(self, sock: socket.socket, ca: EphemeralCA) -> None:
        ctx = ca.context_for("localhost")

        def sni(obj: Any, name: Optional[str], _ctx: Any) -> None:
            if name:
                obj.context = ca.context_for(name)

        ctx.sni_callback = sni
        stream = TlsStream(sock, ctx, server_side=True)
        stream.do_handshake()
        if stream.selected_alpn_protocol() == "h2":
            def on_request(s: H2Stream) -> None:
                try:
                    self._h2_request(s.conn, s)
                finally:
                    s.conn.stream_done(s)

            conn = H2Conn(stream, client_side=False, on_request=on_request)
            conn.thread.join()
        else:
            self._serve_h1(stream)

    def _serve_h1(self, sock: Any) -> None:
        reader = h1.Reader(sock)
        while True:
            head = reader.read_head()
            if head is None:
                return
            method, target, version, headers = h1.parse_request_head(head)
            if (h1.get_header(headers, "upgrade") or "").lower() == "websocket":
                self._websocket(sock, reader, method, target, version, headers)
                return
            body = h1.request_body(reader, headers)
            data = b"".join(body)
            status, out_headers, payload, trailers, chunks = self._handle(method, target, "1.1" if version == "1.1" else version,
                                                                         headers, data)
            if chunks is not None:
                sock.sendall(h1.encode_head(f"HTTP/1.1 {status} OK", out_headers + [("Transfer-Encoding", "chunked")]))
                try:
                    for chunk in chunks:
                        sock.sendall(h1.encode_chunk(chunk))
                    sock.sendall(h1.encode_last_chunk())
                except OSError:
                    self.aborted.append(target)
                    return
                continue
            out_headers = [h for h in out_headers if h[0].lower() != "content-length"]
            out_headers.append(("Content-Length", str(len(payload))))
            sock.sendall(h1.encode_head(f"HTTP/1.1 {status} OK", out_headers) + (b"" if method == "HEAD" else payload))

    def _websocket(self, sock: Any, reader: h1.Reader, method: str, target: str, version: str, headers: Any) -> None:
        self.seen.append({"method": method, "url": target, "httpVersion": version,
                          "headers": {n.lower(): v for n, v in headers}, "upgrade": True})
        key = h1.get_header(headers, "sec-websocket-key") or ""
        accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        sock.sendall(f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                     f"Sec-WebSocket-Accept: {accept}\r\n\r\n".encode())

        def echo(message: bytes) -> None:
            n = len(message)
            header = bytes([0x81, n]) if n < 126 else bytes([0x81, 126, n >> 8, n & 0xFF])
            sock.sendall(header + message)

        frames = WsFrameReader(echo)
        if reader.buf:
            frames.push(reader.buf)
        while True:
            data = sock.recv(65536)
            if not data:
                return
            frames.push(data)

    def _h2_request(self, conn: H2Conn, stream: H2Stream) -> None:
        data = b"".join(stream)
        method = stream.pseudo(":method") or "GET"
        path = stream.pseudo(":path") or "/"
        headers = [(n, v) for n, v in stream.headers or [] if not n.startswith(":")]
        status, out_headers, payload, trailers, chunks = self._handle(method, path, "2.0", headers, data,
                                                                     authority=stream.pseudo(":authority"))
        h2_headers = [(":status", str(status))] + [(n.lower(), v) for n, v in out_headers]
        conn.send_headers(stream.id, h2_headers)
        try:
            if chunks is not None:
                for chunk in chunks:
                    conn.send_data(stream.id, chunk)
                payload = b""
            if trailers:
                conn.send_data(stream.id, payload)
                conn.send_headers(stream.id, trailers, end_stream=True)
            else:
                conn.send_data(stream.id, payload, end_stream=True)
        except Exception:
            self.aborted.append(path)

    def _handle(self, method: str, target: str, version: str, headers: Any, body: bytes, authority: Optional[str] = None):
        url = urlsplit(target)
        query = parse_qs(url.query)
        entry = {
            "method": method, "url": target, "httpVersion": version,
            "headers": {n.lower(): v for n, v in headers}, "rawHeaders": [x for h in headers for x in h],
            "body": body.decode("latin-1"), "bodyLength": len(body),
        }
        if authority:
            entry["headers"][":authority"] = authority
        self.seen.append(entry)
        path = url.path
        if path == "/sse":
            ticks = int(query.get("ticks", ["3"])[0])

            def gen():
                for i in range(ticks):
                    yield f"data: tick {i}\n\n".encode()
                    time.sleep(0.06)

            return 200, [("content-type", "text/event-stream"), ("cache-control", "no-cache")], b"", None, gen()
        if path == "/slow":
            time.sleep(int(query.get("ms", ["100"])[0]) / 1000)
            return 200, [("content-type", "text/plain")], b"slow but done", None, None
        if path == "/big":
            size = int(query.get("size", [str(1024 * 1024)])[0])
            return 200, [("content-type", "application/octet-stream")], b"a" * size, None, None
        if path.startswith("/status/"):
            return int(path.split("/")[2]), [("content-type", "text/plain")], b"status", None, None
        if path == "/gzip":
            return 200, [("content-type", "application/json"), ("content-encoding", "gzip")], \
                gzip.compress(json.dumps({"compressed": True}).encode()), None, None
        if path == "/cookies":
            return 200, [("set-cookie", "a=1; Path=/"), ("set-cookie", "b=2; Path=/"), ("content-type", "text/plain")], \
                b"cookies", None, None
        if path == "/trailers" and version == "2.0":
            return 200, [("content-type", "application/grpc")], bytes([0, 0, 0, 0, 2, 0x68, 0x69]), \
                [("grpc-status", "0"), ("grpc-message", "OK")], None
        return 200, [("content-type", "application/json"), ("x-origin", "yes")], json.dumps(entry).encode(), None, None

    def close(self) -> None:
        for server in self.servers:
            server.close()
        for sock in self.sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
                sock.close()
            except OSError:
                pass


def start_proxy(origin: Origin, **options: Any) -> BlabProxy:
    """Every hostname is routed to the local origin, so tests can use
    realistic names without touching the network. "*.h1only.test" goes to
    the HTTP/1.1-only origin."""
    ca = EphemeralCA(alpn=("h2", "http/1.1"))
    scanner = options.pop("scanner", "default")
    if scanner == "default":
        scanner = Scanner(options.pop("wires", None) or fake_wires())

    def override(host: str, port: int) -> Tuple[str, int]:
        if host == "unreachable.test":
            return "127.0.0.1", 1
        if port == 80:
            return "127.0.0.1", origin.plain_port
        if host.endswith("h1only.test"):
            return "127.0.0.1", origin.h1only_port
        return "127.0.0.1", origin.secure_port

    kwargs: Dict[str, Any] = {"ca": ca, "scanner": scanner, "upstream_ca": origin.ca_pems,
                              "connect_override": override, "trusted_roots": []}
    kwargs.update(options)
    proxy = BlabProxy(**kwargs)
    proxy.listen()
    return proxy


def wait_for_records(proxy: BlabProxy, count: int = 1, flt: Callable[[Dict[str, Any]], bool] = lambda r: True,
                     timeout: float = 5.0) -> List[Dict[str, Any]]:
    deadline = time.monotonic() + timeout
    while True:
        done = [r for r in list(proxy.records) if r["dur"] is not None and flt(r)]
        if len(done) >= count:
            return done
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {count} record(s); have "
                                 f"{[(r['method'], r['host'], r['path'], r['dur']) for r in proxy.records]}")
        time.sleep(0.02)


# --- clients -----------------------------------------------------------------


def connect_tunnel(proxy: BlabProxy, host: str, port: int) -> Tuple[socket.socket, int, str]:
    sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=10)
    sock.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
    reader = h1.Reader(sock)
    head = reader.read_head() or b""
    status = int(head[9:12] or 0)
    return sock, status, head.decode("latin-1")


def tls_tunnel(proxy: BlabProxy, host: str, port: int, alpn: Tuple[str, ...] = ("http/1.1",),
               ca: Optional[str] = None, servername: Optional[str] = None) -> TlsStream:
    sock, status, head = connect_tunnel(proxy, host, port)
    if status != 200:
        sock.close()
        err = ConnectionError(f"CONNECT failed: {status}")
        err.status = status  # type: ignore[attr-defined]
        raise err
    ctx = ssl.create_default_context(cadata=ca or proxy.ca.ca_cert_pem)
    ctx.set_alpn_protocols(list(alpn))
    stream = TlsStream(sock, ctx, server_side=False, server_hostname=servername or host)
    try:
        stream.do_handshake()
    except Exception:
        sock.close()
        raise
    return stream


class Response:
    def __init__(self, status: int, headers: List[Tuple[str, str]], body: bytes,
                 trailers: Optional[List[Tuple[str, str]]] = None) -> None:
        self.status = status
        self.raw_headers = headers
        self.headers = {}
        for n, v in headers:
            self.headers.setdefault(n.lower(), v)
        self.body = body
        self.text = body.decode("utf-8", "replace")
        self.trailers = trailers

    def json(self) -> Any:
        return json.loads(self.text)


def http1(proxy: BlabProxy, url: str, method: str = "GET", headers: Optional[Dict[str, str]] = None,
          body: Optional[bytes] = None, ca: Optional[str] = None) -> Response:
    u = urlsplit(url)
    is_tls = u.scheme == "https"
    port = u.port or (443 if is_tls else 80)
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    if is_tls:
        sock: Any = tls_tunnel(proxy, u.hostname or "", port, ca=ca)
        target = path
    else:
        sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=10)
        target = url
    all_headers = [("host", u.netloc)] + list((headers or {}).items())
    if isinstance(body, str):
        body = body.encode()
    if body is not None and not any(n.lower() in ("content-length", "transfer-encoding") for n, _ in all_headers):
        all_headers.append(("content-length", str(len(body))))
    sock.sendall(h1.encode_head(f"{method} {target} HTTP/1.1", all_headers) + (body or b""))
    reader = h1.Reader(sock)
    head = reader.read_head()
    assert head is not None, "no response"
    _, status, _, pairs = h1.parse_response_head(head)
    data = b"".join(h1.response_body(reader, pairs, method, status))
    sock.close()
    return Response(status, pairs, data)


def http2(proxy: BlabProxy, url: str, method: str = "GET", headers: Optional[Dict[str, str]] = None,
          body: Optional[bytes] = None, ca: Optional[str] = None) -> Response:
    u = urlsplit(url)
    port = u.port or 443
    stream_sock = tls_tunnel(proxy, u.hostname or "", port, alpn=("h2",), ca=ca)
    if stream_sock.selected_alpn_protocol() != "h2":
        raise AssertionError(f"proxy negotiated {stream_sock.selected_alpn_protocol()}, not h2")
    conn = H2Conn(stream_sock, client_side=True)
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    h2_headers = [(":method", method), (":path", path), (":scheme", "https"), (":authority", u.netloc)]
    h2_headers += [(k.lower(), v) for k, v in (headers or {}).items()]
    if isinstance(body, str):
        body = body.encode()
    stream = conn.request(h2_headers, end_stream=body is None)
    if body is not None:
        conn.send_data(stream.id, body, end_stream=True)
    stream.headers_ready.wait(10)
    data = b"".join(stream)
    status = int(stream.pseudo(":status") or 0)
    pairs = [(n, v) for n, v in stream.headers or [] if not n.startswith(":")]
    conn.close(goaway=True)
    return Response(status, pairs, data, stream.trailers)


_MACHINE_PROXY = re.compile(r"^(https?_proxy|all_proxy|no_proxy|npm_config_(https_)?proxy|npm_config_noproxy|"
                            r"global_agent_\w+|yarn_https?_proxy)$", re.I)


def clean_env() -> Dict[str, str]:
    """A proxy the machine running the tests goes through must not change
    what the tests see: blabbermouth would route the test traffic through it."""
    return {k: v for k, v in os.environ.items() if not _MACHINE_PROXY.match(k)}


def has_curl() -> bool:
    try:
        return subprocess.run(["curl", "--version"], capture_output=True).returncode == 0
    except OSError:
        return False
