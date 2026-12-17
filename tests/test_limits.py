"""What keeps a long session bounded, and what keeps one bug from ending it."""
from __future__ import annotations

import io
import socket
import threading
import time

import pytest

from blabbermouth.ca import EphemeralCA
from blabbermouth.report import Aggregator
from blabbermouth.run import install_safety_net

from helpers import Origin, http1, start_proxy, tls_tunnel
from test_report import finding, record


@pytest.fixture(scope="module")
def origin():
    o = Origin()
    yield o
    o.close()


def test_aggregator_keeps_exact_totals_while_capping_hosts():
    agg = Aggregator(max_hosts=10, max_destinations=3)
    for k in range(1000):
        agg.add(record(host=f"h{k}.example", findings=[finding()]))
    summary = agg.result({})
    assert summary["totals"]["requests"] == 1000
    assert summary["totals"]["sent"] == 100000
    assert len(summary["hosts"]) == 11
    other = next(h for h in summary["hosts"] if h["host"] == "(other hosts)")
    assert other["requests"] == 990
    assert len(summary["leaks"]) == 1
    assert len(summary["leaks"][0]["destinations"]) == 4
    assert sum(d["count"] for d in summary["leaks"][0]["destinations"]) == 1000


def test_ca_keeps_a_bounded_lru_of_certificates():
    ca = EphemeralCA(max_contexts=4)
    first = ca.context_for("a.example")
    for host in ["b.example", "c.example", "d.example"]:
        ca.context_for(host)
    assert ca.context_for("A.EXAMPLE") is first
    ca.context_for("e.example")
    assert len(ca._contexts) == 4
    assert "a.example" in ca._contexts
    assert "b.example" not in ca._contexts


def test_proxy_keeps_recent_records_and_counts_the_rest(origin):
    proxy = start_proxy(origin, max_records=20)
    finished = []
    proxy.on("record", lambda r: finished.append(r["id"]))
    try:
        for k in range(60):
            assert http1(proxy, f"http://plain.example.test/echo?n={k}").status == 200
        deadline = time.monotonic() + 3
        while len(finished) < 60 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert len(finished) == 60
        assert len(proxy.records) <= 25
        assert len(proxy.records) + proxy.dropped_records == 60
        assert proxy.records[-1]["id"] == finished[-1]
    finally:
        proxy.close()


def test_a_bug_in_one_request_costs_only_that_request(origin):
    proxy = start_proxy(origin)
    errors = []
    proxy.on("internal-error", lambda err: errors.append(str(err)))
    original = proxy._on_request
    calls = {"n": 0}

    def broken(*args):
        calls["n"] += 1
        if calls["n"] <= 2:
            raise RuntimeError(f"bug {calls['n']}")
        return original(*args)

    proxy._on_request = broken
    try:
        for _ in range(2):
            with pytest.raises(Exception):
                http1(proxy, "http://plain.example.test/echo")
        assert http1(proxy, "http://plain.example.test/echo").status == 200
        assert errors == ["bug 1", "bug 2"]
        assert proxy.internal_errors == 2
    finally:
        proxy.close()


def test_nonsense_connect_targets_are_refused(origin):
    proxy = start_proxy(origin, connect_override=None)
    try:
        for target in ["host:99999", "host:0", ":443", "[::1]:70000", f"{'a' * 300}:443", "user@host:443", "host:443:443"]:
            s = socket.create_connection(("127.0.0.1", proxy.port), timeout=5)
            s.sendall(f"CONNECT {target} HTTP/1.1\r\n\r\n".encode())
            reply = b""
            while True:
                data = s.recv(4096)
                if not data:
                    break
                reply += data
            s.close()
            assert reply.startswith(b"HTTP/1.1 400 "), target[:20]
        assert proxy.internal_errors == 0
    finally:
        proxy.close()


def test_safety_net_counts_and_survives_errors():
    class Session:
        internal_errors = 0

        class proxy:  # noqa: N801
            internal_errors = 0

            @staticmethod
            def on(event, fn):
                pass

    session = Session()
    out = io.StringIO()
    remove = install_safety_net(session, out)
    try:
        for message in ["boom", "again"]:
            t = threading.Thread(target=lambda m=message: (_ for _ in ()).throw(RuntimeError(m)))
            t.start()
            t.join()
    finally:
        remove()
    assert session.internal_errors == 2
    lines = out.getvalue().splitlines()
    assert len(lines) == 1
    assert "internal error (carrying on" in lines[0]


def test_idle_h2_client_connection_is_closed(origin):
    proxy = start_proxy(origin, h2_idle=0.3)
    try:
        secure = tls_tunnel(proxy, "idle.example.test", 443, alpn=("h2",))
        secure.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + bytes.fromhex("000000040000000000") + bytes.fromhex("0008000600000000000102"))
        secure.settimeout(3)
        closed = False
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            try:
                if not secure.recv(65536):
                    closed = True
                    break
            except socket.timeout:
                break
            except OSError:
                closed = True
                break
        assert closed, "the proxy closed the idle connection"
        deadline = time.monotonic() + 2
        while proxy._sockets and time.monotonic() < deadline:
            time.sleep(0.02)
        assert not proxy._sockets
    finally:
        proxy.close()
