"""Behind a proxy that is the only way out (a corporate network, CI, a
sandbox), blabbermouth has to reach servers through that proxy."""

from __future__ import annotations

import base64
import re
import socket
import ssl
import threading
import time
from urllib.parse import urlsplit

import pytest

from blabbermouth import h1
from blabbermouth.env import build_child_env
from blabbermouth.report import render_terminal, summarize
from blabbermouth.upstream import ProxyError, bypasses, parse_no_proxy, parse_proxy_url, proxy_for, upstream_from_env
from blabbermouth.ws import WsFrameReader, encode_frame

from helpers import Origin, connect_tunnel, http1, http2, start_proxy, wait_for_records


def test_proxy_urls():
    spec = parse_proxy_url("http://proxy.corp:3128")
    assert (spec.host, spec.port, spec.auth, spec.shown) == ("proxy.corp", 3128, None, "http://proxy.corp:3128")
    assert parse_proxy_url("proxy.corp:8080").port == 8080
    assert parse_proxy_url("http://proxy.corp").port == 80
    with_auth = parse_proxy_url("http://jane%40corp:p%3Ass@proxy.corp:3128")
    assert with_auth.auth == "Basic " + base64.b64encode(b"jane@corp:p:ss").decode()
    assert with_auth.shown == "http://proxy.corp:3128"
    socks = parse_proxy_url("socks5://127.0.0.1:1080")
    assert isinstance(socks, ProxyError) and "socks5:// proxies are not supported" in socks.error
    assert parse_proxy_url("") is None


def test_no_proxy_is_read_the_way_curl_reads_it():
    rules = parse_no_proxy("localhost, .internal.corp,*.svc.local example.com,10.0.0.0/8,192.168.1.7,api.test:8443")
    for host, port in [("localhost", 443), ("git.internal.corp", 443), ("internal.corp", 443), ("a.b.svc.local", 443),
                       ("example.com", 443), ("www.example.com", 443), ("10.20.30.40", 443), ("192.168.1.7", 443), ("api.test", 8443)]:
        assert bypasses(rules, host, port), host
    for host, port in [("notexample.com", 443), ("11.0.0.1", 443), ("api.test", 443)]:
        assert not bypasses(rules, host, port), host
    assert bypasses(parse_no_proxy("*"), "anything.example", 443)
    assert not bypasses(parse_no_proxy(""), "anything.example", 443)


def test_upstream_comes_from_the_starting_environment():
    assert upstream_from_env({}) is None
    up = upstream_from_env({"https_proxy": "http://s.corp:1", "HTTP_PROXY": "http://p.corp:2", "NO_PROXY": ".corp.example"})
    assert up.https.host == "s.corp" and up.http.host == "p.corp"
    assert proxy_for(up, "api.example.com", 443, "https").host == "s.corp"
    assert proxy_for(up, "api.example.com", 80, "http").host == "p.corp"
    assert proxy_for(up, "git.corp.example", 443) is None
    assert proxy_for(up, "127.0.0.1", 443) is None
    assert upstream_from_env({"ALL_PROXY": "http://all.corp:3"}).https.host == "all.corp"
    assert upstream_from_env({"HTTPS_PROXY": "http://s.corp:1"}, False) is None
    flag = upstream_from_env({"HTTPS_PROXY": "http://s.corp:1", "NO_PROXY": "*"}, "http://flag.corp:9")
    assert proxy_for(flag, "x.example", 443).host == "flag.corp"
    assert upstream_from_env({"HTTPS_PROXY": "socks5://127.0.0.1:1080"}).errors == ["socks5:// proxies are not supported (only http://)"]


def test_child_cannot_route_around_through_tool_specific_settings():
    env = build_child_env({
        "HTTPS_PROXY": "http://corp:3128", "npm_config_https_proxy": "http://corp:3128", "npm_config_proxy": "http://corp:3128",
        "npm_config_noproxy": "registry.npmjs.org", "YARN_HTTPS_PROXY": "http://corp:3128", "GLOBAL_AGENT_HTTPS_PROXY": "http://corp:3128",
        "GLOBAL_AGENT_NO_PROXY": "*", "NO_PROXY": "registry.npmjs.org",
    }, proxy_url="http://127.0.0.1:5555", ca_path="/tmp/ca.pem", bundle_path="/tmp/bundle.pem")
    for name in ["HTTPS_PROXY", "npm_config_https_proxy", "npm_config_proxy", "YARN_HTTPS_PROXY", "GLOBAL_AGENT_HTTPS_PROXY", "GLOBAL_AGENT_HTTP_PROXY"]:
        assert env[name] == "http://127.0.0.1:5555", name
    for name in ["NO_PROXY", "no_proxy", "npm_config_noproxy", "GLOBAL_AGENT_NO_PROXY"]:
        assert env[name] == "localhost,127.0.0.1,::1", name
    assert env["npm_config_cafile"] == "/tmp/bundle.pem"


# --- through a real (local) upstream proxy -----------------------------------

@pytest.fixture(scope="module")
def origin():
    o = Origin()
    yield o
    o.close()


def _pipe(a: socket.socket, b: socket.socket) -> None:
    def one(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        for s in (dst,):
            try:
                s.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    threads = [threading.Thread(target=one, args=(a, b), daemon=True), threading.Thread(target=one, args=(b, a), daemon=True)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    a.close()
    b.close()


class CorporateProxy:
    """A stand-in for a corporate proxy: CONNECT and absolute-form HTTP, every
    host answered by the local origin. It can refuse hosts and ask for a password."""

    def __init__(self, origin: Origin, refuse=(), password=None) -> None:
        self.origin = origin
        self.refuse = list(refuse)
        self.password = password
        self.seen = []
        self.server = socket.socket()
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(64)
        self.port = self.server.getsockname()[1]
        self.url = f"http://{password + '@' if password else ''}127.0.0.1:{self.port}"
        self.sockets = []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                sock, _ = self.server.accept()
            except OSError:
                return
            self.sockets.append(sock)
            threading.Thread(target=self._serve, args=(sock,), daemon=True).start()

    def _serve(self, sock):
        try:
            reader = h1.Reader(sock)
            head = reader.read_head()
            if head is None:
                sock.close()
                return
            method, target, version, headers = h1.parse_request_head(head)
            auth = h1.get_header(headers, "proxy-authorization")
            self.seen.append({"method": method, "url": target, "auth": auth})
            if self.password and auth != "Basic " + base64.b64encode(self.password.encode()).decode():
                sock.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"corp\"\r\nContent-Length: 0\r\n\r\n")
                sock.close()
                return
            if method == "CONNECT":
                host, _, port = target.rpartition(":")
                if host in self.refuse:
                    sock.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                    sock.close()
                    return
                to = self.origin.plain_port if port == "80" else self.origin.h1only_port if host.endswith("h1only.test") else self.origin.secure_port
                upstream = socket.create_connection(("127.0.0.1", to))
                sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                rest, reader.buf = reader.buf, b""
                if rest:
                    upstream.sendall(rest)
                _pipe(sock, upstream)
                return
            u = urlsplit(target)
            upstream = socket.create_connection(("127.0.0.1", self.origin.plain_port))
            kept = [(n, v) for n, v in headers if n.lower() not in ("proxy-authorization", "connection", "proxy-connection")]
            body = b"".join(h1.request_body(reader, headers))
            kept = [(n, v) for n, v in kept if n.lower() not in ("content-length", "transfer-encoding")]
            if body:
                kept.append(("content-length", str(len(body))))
            upstream.sendall(h1.encode_head(f"{method} {u.path or '/'}{'?' + u.query if u.query else ''} HTTP/1.1",
                                            kept + [("connection", "close")]) + body)
            while True:
                data = upstream.recv(65536)
                if not data:
                    break
                sock.sendall(data)
            upstream.close()
            sock.close()
        except OSError:
            sock.close()

    def close(self):
        self.server.close()
        for s in self.sockets:
            try:
                s.close()
            except OSError:
                pass


def behind(origin, fn, **corporate_options):
    corporate = CorporateProxy(origin, **corporate_options)
    upstream = upstream_from_env({"HTTPS_PROXY": corporate.url, "HTTP_PROXY": corporate.url})
    # No connect_override: the corporate proxy is the only way to the origin.
    proxy = start_proxy(origin, connect_override=None, upstream=upstream)
    try:
        fn(proxy, corporate)
    finally:
        proxy.close()
        corporate.close()


def test_https_over_h1_and_h2_goes_through_the_upstream(origin):
    def check(proxy, corporate):
        one = http1(proxy, "https://api.example.test/echo?via=h1", headers={"user-agent": "jane.doe@example.com"})
        assert one.status == 200 and one.json()["url"] == "/echo?via=h1"
        two = http2(proxy, "https://h2.example.test/echo?via=h2")
        assert two.status == 200 and two.json()["httpVersion"] == "2.0"
        fallback = http2(proxy, "https://old.h1only.test/echo")
        assert fallback.status == 200
        records = wait_for_records(proxy, 3)
        assert all(r["status"] == 200 and not r.get("error") for r in records)
        first = next(r for r in records if r["host"] == "api.example.test")
        assert [f["label"] for f in first["findings"]] == ["your git email"]
        connects = [s["url"] for s in corporate.seen if s["method"] == "CONNECT"]
        for target in ["api.example.test:443", "h2.example.test:443", "old.h1only.test:443"]:
            assert target in connects

    behind(origin, check)


def test_plain_http_goes_upstream_in_absolute_form(origin):
    def check(proxy, corporate):
        res = http1(proxy, "http://plain.example.test/echo?x=1")
        assert res.status == 200 and res.json()["url"] == "/echo?x=1"
        assert any(s["method"] == "GET" and s["url"] == "http://plain.example.test/echo?x=1" for s in corporate.seen)

    behind(origin, check)


def test_tunnels_and_websockets_go_upstream(origin):
    def check(proxy, corporate):
        proxy.passthrough.append("pinned.example.test")
        sock, status, _ = connect_tunnel(proxy, "pinned.example.test", 443)
        assert status == 200
        ctx = ssl.create_default_context(cadata=origin.ca.ca_cert_pem)
        secure = ctx.wrap_socket(sock, server_hostname="pinned.example.test")
        secure.sendall(b"GET /echo HTTP/1.1\r\nHost: pinned.example.test\r\nConnection: close\r\n\r\n")
        answer = h1.Reader(secure).read_head() or b""
        secure.close()
        assert answer.startswith(b"HTTP/1.1 200")
        [tunnel] = wait_for_records(proxy, 1, lambda r: r["protocol"] == "tunnel")
        assert not tunnel.get("error")
        assert tunnel["resBytes"] > 0

        ws = socket.create_connection(("127.0.0.1", proxy.port), timeout=5)
        ws.sendall(b"GET http://ws.example.test/socket HTTP/1.1\r\nHost: ws.example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                   b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
        echoed = []
        reader = WsFrameReader(lambda m: echoed.append(bytes(m).decode()))
        buffered = b""
        while b"\r\n\r\n" not in buffered:
            buffered += ws.recv(65536)
        rest = buffered.split(b"\r\n\r\n", 1)[1]
        ws.sendall(encode_frame(b"hello jane.doe@example.com"))
        if rest:
            reader.push(rest)
        deadline = time.monotonic() + 3
        while not echoed and time.monotonic() < deadline:
            try:
                data = ws.recv(65536)
            except socket.timeout:
                break
            if not data:
                break
            reader.push(data)
        ws.close()
        assert echoed == ["hello jane.doe@example.com"]
        [record] = wait_for_records(proxy, 1, lambda r: r["protocol"] == "ws")
        assert record["status"] == 101
        assert any(f["label"] == "your git email" and f["where"] == "ws" for f in record["findings"])
        assert any(s["method"] == "CONNECT" and s["url"] == "ws.example.test:80" for s in corporate.seen)

    behind(origin, check)


def test_credentials_in_proxy_url_are_sent(origin):
    def check(proxy, corporate):
        assert http1(proxy, "https://api.example.test/echo").status == 200
        assert http1(proxy, "http://plain.example.test/echo").status == 200
        expected = "Basic " + base64.b64encode(b"jane:s3cret").decode()
        assert corporate.seen and all(s["auth"] == expected for s in corporate.seen)

    behind(origin, check, password="jane:s3cret")


def test_when_upstream_says_no_the_report_says_why(origin):
    def refused(proxy, corporate):
        res = http1(proxy, "https://blocked.example.test/echo")
        assert res.status == 502
        assert re.search(r"the upstream proxy http://127\.0\.0\.1:\d+ answered 403 Forbidden", res.text)
        [record] = wait_for_records(proxy)
        assert record["unreachable"] is True
        summary = summarize([record], {"upstreamProxy": "http://127.0.0.1:3128"})
        assert [u["host"] for u in summary["unreachable"]] == ["blocked.example.test"]
        assert "1 request never reached its server" in summary["verdictDetail"]
        text = render_terminal(summary)
        assert "blabbermouth could not reach 1 server, so that request failed:" in text
        assert re.search(r"blocked\.example\.test\s+the upstream proxy .* answered 403 Forbidden", text)

    behind(origin, refused, refuse=["blocked.example.test"])

    def no_password(proxy, corporate):
        proxy.upstream = upstream_from_env({"HTTPS_PROXY": proxy.upstream.https.shown})
        res = http1(proxy, "https://api.example.test/echo")
        assert res.status == 502
        assert "wants a user name and password" in res.text

    behind(origin, no_password, password="jane:right")


def test_unreachable_server_gets_a_hint_about_proxies():
    record = {"host": "api.example.com", "port": 443, "protocol": "https", "method": "GET", "path": "/", "category": "other",
              "inspected": True, "findings": [], "ids": [], "reqBytes": 0, "resBytes": 0, "status": 502, "error": "ENOTFOUND",
              "unreachable": True, "t0": time.time() * 1000, "dur": 1}
    text = render_terminal(summarize([record]))
    assert re.search(r"api\.example\.com\s+ENOTFOUND", text)
    assert "set HTTPS_PROXY or use --upstream-proxy" in text
    cert = render_terminal(summarize([dict(record, error="SELF_SIGNED_CERT_IN_CHAIN")]))
    assert "SSL_CERT_FILE" in cert
    assert "set HTTPS_PROXY" not in render_terminal(summarize([record], {"upstreamProxy": "http://corp:3128"}))
