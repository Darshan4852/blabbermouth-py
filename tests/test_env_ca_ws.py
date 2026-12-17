from __future__ import annotations

import ipaddress
import os
import socket
import ssl
import stat
import sys
import threading

import pytest
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID

from blabbermouth.ca import EphemeralCA
from blabbermouth.env import build_child_env, trusted_roots, write_ca_files
from blabbermouth.ws import WsFrameReader, encode_frame


# --- env ---------------------------------------------------------------------

def test_child_environment_points_runtimes_at_proxy_and_ca():
    env = build_child_env({"PATH": "/usr/bin", "NO_PROXY": "internal.corp", "HTTPS_PROXY": "http://corp-proxy:3128"},
                          proxy_url="http://127.0.0.1:9999", ca_path="/t/ca.pem", bundle_path="/t/bundle.pem")
    for name in ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]:
        assert env[name] == "http://127.0.0.1:9999", name
    assert env["NO_PROXY"] == "localhost,127.0.0.1,::1"
    assert env["no_proxy"] == env["NO_PROXY"]
    assert env["NODE_EXTRA_CA_CERTS"] == "/t/ca.pem"
    for name in ["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "PIP_CERT", "AWS_CA_BUNDLE", "CARGO_HTTP_CAINFO"]:
        assert env[name] == "/t/bundle.pem", name
    assert env["PATH"] == "/usr/bin"
    assert env["BLABBERMOUTH"] == "1"
    plain = build_child_env({}, proxy_url="http://127.0.0.1:9999", intercept=False)
    assert plain["HTTPS_PROXY"] == "http://127.0.0.1:9999"
    assert "NODE_EXTRA_CA_CERTS" not in plain
    assert "SSL_CERT_FILE" not in plain


def test_ca_files_hold_public_certificates_only_and_are_private(tmp_path):
    ca = EphemeralCA()
    corporate = EphemeralCA(organization="Corporate Root").ca_cert_pem
    extra = tmp_path / "corp.pem"
    extra.write_text(corporate)
    files = write_ca_files(ca.ca_cert_pem, env={"NODE_EXTRA_CA_CERTS": str(extra)})
    ca_text = open(files.ca_path).read()
    bundle = open(files.bundle_path).read()
    assert ca.ca_cert_pem.strip() in ca_text
    assert corporate.strip() in ca_text
    assert ca.ca_cert_pem.strip() in bundle and corporate.strip() in bundle
    roots = trusted_roots({})
    if roots:
        assert roots[0].strip() in bundle
    for text in (ca_text, bundle):
        assert "PRIVATE KEY" not in text
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(files.dir).st_mode) == 0o700
        assert stat.S_IMODE(os.stat(files.ca_path).st_mode) == 0o600
    files.cleanup()
    assert not os.path.exists(files.dir)


def test_trusted_roots_are_deduplicated_and_tolerate_missing_files():
    roots = trusted_roots({"SSL_CERT_FILE": "/definitely/not/here.pem"})
    assert len(roots) == len(set(roots))


# --- CA ----------------------------------------------------------------------

def _cert(pem):
    return x509.load_pem_x509_certificate(pem.encode())


def test_ca_certificate_is_self_signed_and_short_lived():
    cert = _cert(EphemeralCA().ca_cert_pem)
    assert cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is True
    assert cert.subject == cert.issuer
    cert.verify_directly_issued_by(cert)
    lifetime = cert.not_valid_after_utc - cert.not_valid_before_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after - cert.not_valid_before
    assert 1 < lifetime.days <= 32


def test_every_run_has_its_own_ca():
    a, b = _cert(EphemeralCA().ca_cert_pem), _cert(EphemeralCA().ca_cert_pem)
    assert a.fingerprint(a.signature_hash_algorithm) != b.fingerprint(b.signature_hash_algorithm)
    with pytest.raises(Exception):
        a.verify_directly_issued_by(b)


def test_leaf_certificates_have_the_right_names_and_chain_to_the_ca():
    ca = EphemeralCA()
    ca_cert = _cert(ca.ca_cert_pem)
    leaf = _cert(ca.leaf_cert_pem("api.example.com"))
    assert leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
    leaf.verify_directly_issued_by(ca_cert)
    sans = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert sans.get_values_for_type(x509.DNSName) == ["api.example.com"]
    assert ExtendedKeyUsageOID.SERVER_AUTH in leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    for ip in ["192.0.2.7", "2001:db8::1"]:
        ips = _cert(ca.leaf_cert_pem(ip)).extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        assert ips.get_values_for_type(x509.IPAddress) == [ipaddress.ip_address(ip)]
    long = "a" * 60 + "." + "b" * 60 + ".example.com"
    assert _cert(ca.leaf_cert_pem(long)).extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName) == [long]


def test_real_handshake_trusted_and_untrusted():
    ca = EphemeralCA()
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(4)
    port = server.getsockname()[1]

    def serve():
        for _ in range(2):
            conn, _ = server.accept()
            try:
                with ca.context_for("service.internal.test").wrap_socket(conn, server_side=True) as tls:
                    tls.sendall(b"ok")
            except (ssl.SSLError, OSError):
                pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    trusting = ssl.create_default_context(cadata=ca.ca_cert_pem)
    with trusting.wrap_socket(socket.create_connection(("127.0.0.1", port)), server_hostname="service.internal.test") as s:
        assert s.recv(2) == b"ok"
    untrusting = ssl.create_default_context()
    untrusting.load_verify_locations(cadata=EphemeralCA().ca_cert_pem)
    with pytest.raises(ssl.SSLCertVerificationError):
        untrusting.wrap_socket(socket.create_connection(("127.0.0.1", port)), server_hostname="service.internal.test")
    t.join(5)
    server.close()


# --- WebSocket ---------------------------------------------------------------

def collect(**options):
    messages = []
    return WsFrameReader(lambda m: messages.append(bytes(m).decode()), **options), messages


def test_reads_masked_text_frames():
    reader, messages = collect()
    reader.push(encode_frame(b"hello"))
    reader.push(encode_frame(b"one") + encode_frame(b"two"))
    assert messages == ["hello", "one", "two"]


def test_reassembles_fragments_and_ignores_control_frames():
    reader, messages = collect()
    reader.push(encode_frame(b"first ", fin=False))
    reader.push(encode_frame(b"ping-payload", opcode=9))
    reader.push(encode_frame(b"second ", opcode=0, fin=False))
    reader.push(encode_frame(b"third", opcode=0))
    assert messages == ["first second third"]


def test_frames_split_at_every_boundary():
    stream = encode_frame(b"a" * 5) + encode_frame(b"b" * 300) + encode_frame(b"c" * 70000) + encode_frame(b"")
    for size in [1, 2, 3, 7, 13, 1000]:
        reader, messages = collect()
        for i in range(0, len(stream), size):
            reader.push(stream[i:i + size])
        assert [f"{m[0]}{len(m)}" for m in messages] == ["a5", "b300", "c70000"], size


def test_skips_compressed_and_oversized_messages():
    reader, messages = collect(max_message=10)
    compressed = bytearray(encode_frame(b"zzzz"))
    compressed[0] |= 0x40
    reader.push(bytes(compressed))
    reader.push(encode_frame(b"x" * 50))
    reader.push(encode_frame(b"short"))
    assert messages == ["short"]


def test_stops_when_budget_is_spent():
    reader, messages = collect(budget=8)
    reader.push(encode_frame(b"12345678"))
    reader.push(encode_frame(b"never seen"))
    assert messages == ["12345678"]


def test_a_session_offers_http2_unless_told_not_to():
    from blabbermouth.run import start_session

    for h2, expected in [(True, ["h2", "http/1.1"]), (False, ["http/1.1"])]:
        session = start_session({"identity": False, "device": False, "secrets": False, "h2": h2, "env": {}})
        try:
            assert session.proxy.ca.alpn == expected
        finally:
            session.stop()
