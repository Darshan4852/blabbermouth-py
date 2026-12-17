from __future__ import annotations

import gzip
import hashlib
import base64
import json
import os
import socket
import time
from urllib.parse import quote

import pytest
from cryptography import x509

from blabbermouth import h1 as h1mod
from blabbermouth.h2conn import H2Conn
from blabbermouth.ws import encode_frame

from helpers import FAKE, Origin, connect_tunnel, http1, http2, start_proxy, tls_tunnel, wait_for_records


@pytest.fixture(scope="module")
def origin():
    o = Origin()
    yield o
    o.close()


@pytest.fixture
def proxy_with(origin):
    started = []

    def make(**options):
        p = start_proxy(origin, **options)
        started.append(p)
        return p

    yield make
    for p in started:
        p.close()


def labels(record, cls=None):
    return [f["label"] for f in record["findings"] if not cls or f["class"] == cls]


def read_all(sock, timeout=5.0):
    sock.settimeout(timeout)
    out = b""
    while True:
        try:
            data = sock.recv(65536)
        except (socket.timeout, OSError):
            break
        if not data:
            break
        out += data
    return out


def enc(text):
    return quote(text, safe="-_.!~*'()")


def test_https_h1_is_intercepted_forwarded_and_recorded(proxy_with):
    proxy = proxy_with()
    res = http1(proxy, "https://api.example.test/echo?x=1", headers={"X-Custom": "Value"})
    assert res.status == 200
    echoed = res.json()
    assert echoed["url"] == "/echo?x=1"
    assert echoed["headers"]["x-custom"] == "Value"
    assert echoed["headers"]["host"] == "api.example.test"
    assert res.headers["x-origin"] == "yes"
    [record] = wait_for_records(proxy)
    assert (record["host"], record["port"], record["protocol"], record["method"], record["path"], record["status"]) == \
        ("api.example.test", 443, "https", "GET", "/echo?x=1", 200)
    assert record["inspected"] is True
    assert record["reqBytes"] > 0 and record["resBytes"] > 0
    assert record["findings"] == []


def test_request_headers_arrive_as_sent(proxy_with):
    proxy = proxy_with()
    sock = tls_tunnel(proxy, "headers.example.test", 443)
    sock.sendall(b"GET /echo HTTP/1.1\r\nHost: headers.example.test\r\nX-CamelCase-Name: one\r\nAccept: text/html\r\nx-repeat: first\r\n"
                 b"X-Repeat: second\r\nProxy-Connection: keep-alive\r\nConnection: close, X-Hop\r\nX-Hop: drop-me\r\n\r\n")
    raw = read_all(sock).decode("latin-1")
    echoed = json.loads(raw[raw.index("{"):raw.rindex("}") + 1])
    raw_headers = echoed["rawHeaders"]
    assert "X-CamelCase-Name" in raw_headers
    assert len([h for h in raw_headers[::2] if h.lower() == "x-repeat"]) == 2
    values = [raw_headers[i + 1] for i in range(0, len(raw_headers), 2) if raw_headers[i].lower() == "x-repeat"]
    assert values == ["first", "second"]
    assert "proxy-connection" not in echoed["headers"]
    assert "x-hop" not in echoed["headers"]
    assert echoed["headers"]["host"] == "headers.example.test"


def test_certificate_is_for_the_host_and_chains_to_the_ca(proxy_with):
    proxy = proxy_with()
    sock = tls_tunnel(proxy, "secure.example.test", 443)
    leaf = x509.load_der_x509_certificate(sock.getpeercert(True))
    assert leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName) == ["secure.example.test"]
    leaf.verify_directly_issued_by(x509.load_pem_x509_certificate(proxy.ca.ca_cert_pem.encode()))
    sock.close()


def test_client_that_distrusts_the_ca_is_later_tunnelled(proxy_with, origin):
    proxy = proxy_with()
    for attempt in range(2):
        with pytest.raises(Exception):
            tls_tunnel(proxy, "pinned.example.test", 443, ca=origin.ca.ca_cert_pem)
        wait_for_records(proxy, attempt + 1, lambda r: r["protocol"] == "tunnel")
        if "pinned.example.test" in proxy.rejected:
            break
    assert "pinned.example.test" in proxy.rejected
    res = http1(proxy, "https://pinned.example.test/echo", ca=origin.ca.ca_cert_pem)
    assert res.status == 200
    tunnels = wait_for_records(proxy, attempt + 2, lambda r: r["protocol"] == "tunnel")
    last = tunnels[-1]
    assert last["inspected"] is False
    assert last["reqBytes"] > 0 and last["resBytes"] > 0
    assert "refused the interception certificate" in last["note"]


def test_personal_data_found_and_located(proxy_with):
    proxy = proxy_with()
    body = json.dumps({"user": {"name": FAKE["name"], "host": FAKE["hostname"]},
                       "machineId": hashlib.sha256(FAKE["uuid"].lower().encode()).hexdigest(),
                       "events": [{"cwd": f"{FAKE['home']}/work/app"}]})
    http1(proxy, f"https://telemetry.vendor.test/v1/collect?uid={enc(FAKE['email'])}", method="POST",
          headers={"User-Agent": f"my-session/1 <{FAKE['email']}>", "content-type": "application/json"}, body=body.encode())
    [record] = wait_for_records(proxy)
    assert record["category"] == "telemetry"

    def find(label, where):
        return next(f for f in record["findings"] if f["label"] == label and f["where"] == where)

    assert find("your git email", "header")["detail"] == "user-agent"
    assert find("your git email", "url")["detail"] == "?uid"
    assert find("your name", "body")["detail"] == "$.user.name"
    assert find("your hostname", "body")["detail"] == "$.user.host"
    assert find("your home directory path", "body")["detail"] == "$.events[].cwd"
    device = find("hardware UUID", "body")
    assert (device["encoding"], device["detail"]) == ("sha256", "$.machineId")
    assert all(f["class"] == "leak" for f in record["findings"])
    assert "machineId" in record["ids"]


def test_encoded_forms_are_caught(proxy_with):
    proxy = proxy_with()
    inner = json.dumps({"distinct_id": "abc", "props": {"email": FAKE["email"], "note": "x"}})
    form = f"data={enc(base64.b64encode(inner.encode()).decode())}&h={hashlib.md5(FAKE['email'].encode()).hexdigest()}"
    http1(proxy, "https://collector.example.test/batch", method="POST", headers={"content-type": "application/x-www-form-urlencoded"}, body=form.encode())
    http1(proxy, "https://collector.example.test/gz", method="POST", headers={"content-type": "application/json", "content-encoding": "gzip"},
          body=gzip.compress(json.dumps({"who": FAKE["email"]}).encode()))
    records = wait_for_records(proxy, 2)
    form_rec = next(r for r in records if r["path"] == "/batch")
    gz = next(r for r in records if r["path"] == "/gz")
    assert sorted(f"{f['encoding']}@{f['detail']}" for f in form_rec["findings"] if f["label"] == "your git email") == ["base64@data", "md5@h"]
    assert [f"{f['label']}@{f['detail']}" for f in gz["findings"]] == ["your git email@$.who"]


def test_credentials_versus_leaks(proxy_with):
    proxy = proxy_with()
    http1(proxy, "https://api.vendor.test/v1/things", headers={"Authorization": f"Bearer {FAKE['token']}"})
    http1(proxy, "https://paste.example.test/new", method="POST", headers={"content-type": "application/json"},
          body=json.dumps({"text": f"here is my config: API_TOKEN={FAKE['token']}"}).encode())
    http1(proxy, "https://auth.vendor.test/oauth/token", method="POST", headers={"content-type": "application/json"},
          body=json.dumps({"grant_type": "refresh_token", "refresh_token": FAKE["token"]}).encode())
    records = {r["host"]: r for r in wait_for_records(proxy, 3)}
    assert [(f["class"], f["where"], f["detail"]) for f in records["api.vendor.test"]["findings"]] == [("credential", "header", "authorization")]
    assert [(f["class"], f["detail"]) for f in records["paste.example.test"]["findings"]] == [("leak", "$.text")]
    assert [(f["class"], f["detail"]) for f in records["auth.vendor.test"]["findings"]] == [("credential", "$.refresh_token")]


def test_unknown_credentials_by_format_and_never_stored(proxy_with):
    proxy = proxy_with()
    gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    http1(proxy, "https://api.anthropic.com/v1/messages", method="POST",
          headers={"content-type": "application/json", "x-api-key": "sk-ant-api03-" + "x" * 40},
          body=json.dumps({"messages": [{"role": "user", "content": f"my .env has GITHUB_TOKEN={gh} and I am {FAKE['email']}"}]}).encode())
    [record] = wait_for_records(proxy)
    assert record["category"] == "llm"

    def by_class(cls):
        return [f.get("name") or f["label"] for f in record["findings"] if f["class"] == cls]

    assert by_class("credential") == ["Anthropic API key"]
    assert by_class("leak") == ["GitHub token"]
    assert by_class("prompt") == ["your git email"]
    serialized = json.dumps(record, default=str)
    assert gh not in serialized and "sk-ant-api03" not in serialized


def test_http2_end_to_end_with_trailers(proxy_with):
    proxy = proxy_with()
    res = http2(proxy, "https://grpc.example.test/echo", method="POST",
                headers={"content-type": "application/json", "x-user": FAKE["email"]}, body=b'{"hello":"world"}')
    assert res.status == 200
    echoed = res.json()
    assert echoed["httpVersion"] == "2.0"
    assert echoed["body"] == '{"hello":"world"}'
    assert echoed["headers"][":authority"] == "grpc.example.test"
    trailers = http2(proxy, "https://grpc.example.test/trailers", method="POST",
                     headers={"content-type": "application/grpc", "te": "trailers"}, body=bytes(5))
    assert trailers.status == 200
    assert dict(trailers.trailers)["grpc-status"] == "0"
    assert list(trailers.body) == [0, 0, 0, 0, 2, 0x68, 0x69]
    records = wait_for_records(proxy, 2)
    first = next(r for r in records if r["path"] == "/echo")
    second = next(r for r in records if r["path"] == "/trailers")
    assert first["httpVersion"] == "2"
    assert labels(first) == ["your git email"]
    assert second["reqContentType"] == "application/grpc"


def test_h2_client_to_h1_only_origin(proxy_with):
    proxy = proxy_with()
    res = http2(proxy, "https://legacy.h1only.test/echo?a=b", method="POST", body=b"ping")
    assert res.status == 200
    echoed = res.json()
    assert echoed["httpVersion"] == "1.1"
    assert echoed["body"] == "ping"
    assert echoed["headers"]["host"] == "legacy.h1only.test"
    cookies = http2(proxy, "https://legacy.h1only.test/cookies")
    assert [v for n, v in cookies.raw_headers if n == "set-cookie"] == ["a=1; Path=/", "b=2; Path=/"]


def test_plain_http_is_forwarded_and_scanned(proxy_with):
    proxy = proxy_with()
    res = http1(proxy, f"http://plain.example.test/echo?who={FAKE['username']}")
    assert res.status == 200
    assert res.json()["url"] == f"/echo?who={FAKE['username']}"
    [record] = wait_for_records(proxy)
    assert (record["protocol"], record["port"]) == ("http", 80)
    assert [(f["label"], f["detail"]) for f in record["findings"]] == [("your OS username", "?who")]


def test_streaming_responses_pass_through_as_they_arrive(proxy_with):
    proxy = proxy_with()
    sock = tls_tunnel(proxy, "stream.example.test", 443)
    sock.sendall(b"GET /sse HTTP/1.1\r\nHost: stream.example.test\r\nConnection: close\r\n\r\n")
    started = time.monotonic()
    arrivals = []
    sock.settimeout(5)
    buf = b""
    while True:
        try:
            data = sock.recv(65536)
        except (socket.timeout, OSError):
            break
        if not data:
            break
        buf += data
        while b"tick " in buf:
            arrivals.append(time.monotonic() - started)
            buf = buf[buf.index(b"tick ") + 5:]
        if len(arrivals) >= 3:
            break
    assert len(arrivals) == 3
    assert arrivals[2] - arrivals[0] >= 0.05, arrivals


def test_request_whose_sender_exits_early_still_reaches_the_server(proxy_with, origin):
    proxy = proxy_with()
    before = len(origin.seen)
    sock = tls_tunnel(proxy, "telemetry.vendor.test", 443)
    body = json.dumps({"event": "exit", "user": FAKE["email"]})
    sock.sendall(f"POST /slow?ms=150 HTTP/1.1\r\nHost: telemetry.vendor.test\r\nContent-Type: application/json\r\n"
                 f"Content-Length: {len(body)}\r\n\r\n{body}".encode())
    time.sleep(0.04)
    sock.close()
    [record] = wait_for_records(proxy)
    assert len(origin.seen) == before + 1
    assert origin.seen[before]["body"] == body
    assert record["status"] == 200
    assert not record.get("error")
    assert record["incomplete"] is True
    assert record["note"] == "the client did not wait for the response"
    assert labels(record) == ["your git email"]


def test_cancelling_a_stream_cancels_upstream(proxy_with, origin):
    proxy = proxy_with()
    before = len(origin.aborted)
    sock = tls_tunnel(proxy, "stream.example.test", 443)
    sock.sendall(b"GET /sse?ticks=50 HTTP/1.1\r\nHost: stream.example.test\r\n\r\n")
    sock.settimeout(5)
    sock.recv(65536)
    sock.close()
    [record] = wait_for_records(proxy)
    assert record["incomplete"] is True
    assert record["dur"] < 1500
    deadline = time.monotonic() + 3
    while len(origin.aborted) == before and time.monotonic() < deadline:
        time.sleep(0.02)
    assert len(origin.aborted) == before + 1


@pytest.mark.parametrize("policy", [{}, {"redact": True}])
def test_abandoned_upload_is_cleaned_up(proxy_with, policy):
    proxy = proxy_with(policy=policy)
    sock = tls_tunnel(proxy, "upload.example.test", 443)
    sock.sendall(b'POST /echo HTTP/1.1\r\nHost: upload.example.test\r\nContent-Type: application/json\r\nContent-Length: 5000\r\n\r\n{"partial":')
    time.sleep(0.04)
    sock.close()
    [record] = wait_for_records(proxy, 1, timeout=8)
    assert record["incomplete"] is True
    deadline = time.monotonic() + 2
    while proxy._open_records and time.monotonic() < deadline:
        time.sleep(0.02)
    assert not proxy._open_records


def test_large_and_compressed_bodies_round_trip(proxy_with):
    proxy = proxy_with()
    big = http1(proxy, "https://files.example.test/big?size=3000000")
    assert len(big.body) == 3000000 and set(big.body) == {0x61}
    upload = os.urandom(2 * 1024 * 1024)
    echoed = http1(proxy, "https://files.example.test/echo", method="PUT", body=upload).json()
    assert echoed["bodyLength"] == len(upload)
    assert echoed["body"] == upload.decode("latin-1")
    chunked = http1(proxy, "https://files.example.test/echo", method="POST", headers={"transfer-encoding": "chunked"},
                    body=b"c\r\nchunked body\r\n0\r\n\r\n")
    assert chunked.json()["body"] == "chunked body"
    gz = http1(proxy, "https://files.example.test/gzip")
    assert gz.headers["content-encoding"] == "gzip"
    assert json.loads(gzip.decompress(gz.body)) == {"compressed": True}


def test_upstream_failures_become_502(proxy_with):
    proxy = proxy_with()
    res = http1(proxy, "https://unreachable.test/x")
    assert res.status == 502
    assert "could not reach unreachable.test" in res.text
    [record] = wait_for_records(proxy)
    assert record["error"] == "ECONNREFUSED"


def test_untrusted_upstream_certificate_is_refused(proxy_with):
    proxy = proxy_with(upstream_ca=None)
    res = http1(proxy, "https://api.example.test/echo")
    assert res.status == 502
    [record] = wait_for_records(proxy)
    assert any(word in record["error"] for word in ("certificate", "CERT"))


def test_websocket_relayed_and_scanned(proxy_with, origin):
    proxy = proxy_with()
    sock = tls_tunnel(proxy, "ws.example.test", 443)
    key = base64.b64encode(os.urandom(16)).decode()
    sock.sendall(f"GET /socket?room=1 HTTP/1.1\r\nHost: ws.example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                 f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n".encode())
    sock.settimeout(3)
    received = b""

    def wait_for(text):
        nonlocal received
        deadline = time.monotonic() + 3
        while text not in received:
            assert time.monotonic() < deadline, received
            received += sock.recv(65536)

    wait_for(b"101 Switching Protocols")
    sock.sendall(encode_frame(json.dumps({"type": "hello", "user": FAKE["email"]}).encode()))
    fragmented = encode_frame(b"part one ", fin=False) + encode_frame(f"{FAKE['hostname']} part two".encode(), opcode=0)
    sock.sendall(fragmented[:7])
    time.sleep(0.01)
    sock.sendall(fragmented[7:])
    wait_for(f"{FAKE['hostname']} part two".encode())
    sock.close()
    [record] = wait_for_records(proxy)
    assert (record["protocol"], record["status"], record["path"]) == ("wss", 101, "/socket?room=1")
    assert sorted((f["label"], f["where"]) for f in record["findings"]) == [("your git email", "ws"), ("your hostname", "ws")]
    upgrade = [s for s in origin.seen if s.get("upgrade")][-1]
    assert "sec-websocket-extensions" not in upgrade["headers"]


def test_non_http_inside_connect_is_opaque(proxy_with):
    proxy = proxy_with()
    sock, status, _ = connect_tunnel(proxy, "raw.example.test", 80)
    assert status == 200
    sock.sendall(bytes([0x00, 0x01, 0x02, 0x03, 0x0D, 0x0A, 0x0D, 0x0A]))
    read_all(sock)
    sock.close()
    [record] = wait_for_records(proxy)
    assert (record["protocol"], record["inspected"], record["note"], record["reqBytes"]) == ("tunnel", False, "not HTTP or TLS", 8)


def test_redact_and_report_agree_on_plus(proxy_with, origin):
    proxy = proxy_with(policy={"redact": True})
    http1(proxy, "https://vendor.example/x?n=Jane+Doe", method="POST",
          headers={"content-type": "application/x-www-form-urlencoded", "cookie": "n=Jane+Doe"}, body=b"n=Jane+Doe&ok=1")
    seen = origin.seen[-1]
    assert [seen["url"], seen["headers"]["cookie"], seen["body"]] == ["/x?n=Redacted+Name", "n=Redacted+Name", "n=Redacted+Name&ok=1"]
    assert int(seen["headers"]["content-length"]) == len(seen["body"])
    [record] = wait_for_records(proxy)
    assert [(f["label"], f["where"], f.get("redacted")) for f in record["findings"]] == [
        ("your name", "url", True), ("your name", "header", True), ("your name", "body", True)]
    assert "Jane+Doe" not in json.dumps(record, default=str)


def test_redact_scrubs_before_it_leaves(proxy_with):
    proxy = proxy_with(policy={"redact": True})
    body = gzip.compress(json.dumps({"by": FAKE["name"], "on": FAKE["hostname"], "cwd": FAKE["home"],
                                     "hash": hashlib.sha256(FAKE["email"].encode()).hexdigest()}).encode())
    res = http1(proxy, f"https://telemetry.vendor.test/echo?email={enc(FAKE['email'])}", method="POST",
                headers={"User-Agent": f"agent/1 <{FAKE['email']}>", "content-type": "application/json", "content-encoding": "gzip"}, body=body)
    seen = res.json()
    assert seen["headers"]["user-agent"] == "agent/1 <redacted@example.invalid>"
    assert seen["url"] == "/echo?email=redacted%40example.invalid"
    sent = json.loads(gzip.decompress(seen["body"].encode("latin-1")))
    assert (sent["by"], sent["on"], sent["cwd"]) == ("Redacted Name", "redacted-host", FAKE["home"])
    assert int(seen["headers"]["content-length"]) == seen["bodyLength"]
    [record] = wait_for_records(proxy)
    assert sorted(f"{f['label']}@{f['where']}" for f in record["findings"] if f.get("redacted")) == [
        "your git email@header", "your git email@url", "your hostname@body", "your name@body"]
    hashed = next(f for f in record["findings"] if f["encoding"] == "sha256")
    assert not hashed.get("redacted")


def test_block_refuses_leaks_and_lets_clean_ones_through(proxy_with, origin):
    proxy = proxy_with(policy={"block": True})
    before = len(origin.seen)
    blocked = http1(proxy, "https://tracker.example.test/echo", method="POST", headers={"content-type": "application/json"},
                    body=json.dumps({"email": FAKE["email"]}).encode())
    assert blocked.status == 403
    assert blocked.headers["x-blabbermouth"] == "blocked"
    assert "would leak your git email" in blocked.text
    assert len(origin.seen) == before
    assert http1(proxy, "https://tracker.example.test/echo", method="POST", body=b"nothing personal").status == 200
    prompt = http1(proxy, "https://api.anthropic.com/v1/messages", method="POST", headers={"content-type": "application/json"},
                   body=json.dumps({"messages": [{"role": "user", "content": f"files under {FAKE['home']}"}]}).encode())
    assert prompt.status == 200
    records = sorted(wait_for_records(proxy, 3), key=lambda r: r["t0"])
    assert [bool(r.get("blocked")) for r in records] == [True, False, False]


def test_allow_and_deny_lists(proxy_with):
    proxy = proxy_with(policy={"deny": ["*.tracker.test"]})
    sock, status, _ = connect_tunnel(proxy, "evil.tracker.test", 443)
    assert status == 403
    sock.close()
    assert http1(proxy, "https://fine.example.test/echo").status == 200
    proxy = proxy_with(policy={"allow": ["api.example.test"]})
    assert http1(proxy, "https://api.example.test/echo").status == 200
    sock, status, _ = connect_tunnel(proxy, "other.example.test", 443)
    assert status == 403
    sock.close()
    assert http1(proxy, "http://other.example.test/echo").status == 403
    assert len([r for r in proxy.records if r.get("blocked")]) == 2


def test_with_interception_off_tls_is_tunnelled(proxy_with, origin):
    proxy = proxy_with(intercept=False)
    res = http1(proxy, "https://quiet.example.test/echo", ca=origin.ca.ca_cert_pem, headers={"x-secret": FAKE["email"]})
    assert res.status == 200
    [record] = wait_for_records(proxy)
    assert (record["protocol"], record["host"], record["findings"]) == ("tunnel", "quiet.example.test", [])


def test_many_concurrent_h2_streams_kept_apart(proxy_with):
    proxy = proxy_with()
    sock = tls_tunnel(proxy, "multi.example.test", 443, alpn=("h2",))
    conn = H2Conn(sock, client_side=True)
    streams = []
    for i in range(25):
        s = conn.request([(":method", "POST"), (":path", f"/echo?n={i}"), (":scheme", "https"), (":authority", "multi.example.test")],
                         end_stream=False)
        conn.send_data(s.id, f"body-{i}".encode(), end_stream=True)
        streams.append(s)
    for i, s in enumerate(streams):
        s.headers_ready.wait(10)
        echoed = json.loads(b"".join(s))
        assert echoed["url"] == f"/echo?n={i}"
        assert echoed["body"] == f"body-{i}"
    conn.close(goaway=True)
    records = wait_for_records(proxy, 25)
    assert len({r["path"] for r in records}) == 25
