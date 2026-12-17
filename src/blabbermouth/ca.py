"""An ephemeral certificate authority.

A new CA key pair is generated in memory for every run. The private key is
never written to disk and is gone when the process exits; only the public
certificate is handed to the child process. Nothing is installed in any
system trust store.

Python's ssl module loads a certificate and key only from files, so each leaf
(one key pair shared by every leaf of the run, never the CA key) is written to
a private file for the moment it takes to load it, then removed. On Linux the
file lives in memory (memfd) and never touches a disk.
"""

from __future__ import annotations

import datetime as _dt
import ipaddress
import os
import secrets
import ssl
import sys
import tempfile
import threading
from collections import OrderedDict
from typing import List, Optional, Sequence

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DAY = _dt.timedelta(days=1)


def _name(common_name: str, organization: str) -> x509.Name:
    return x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name[:64] or "-"),
    ])


def _ip(host: str):
    try:
        return ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None


class EphemeralCA:
    def __init__(self, organization: str = "blabbermouth (ephemeral, local only)", now: Optional[_dt.datetime] = None,
                 max_contexts: int = 256, alpn: Sequence[str] = ("http/1.1",)) -> None:
        self.organization = organization
        self.now = now or _dt.datetime.now(_dt.timezone.utc)
        self.max_contexts = max_contexts
        self.alpn = list(alpn)

        self._ca_key = ec.generate_private_key(ec.SECP256R1())
        self._ca_name = _name(f"blabbermouth ephemeral CA {secrets.token_hex(4)}", organization)
        self._ca_ski = x509.SubjectKeyIdentifier.from_public_key(self._ca_key.public_key())
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(self._ca_name)
            .issuer_name(self._ca_name)
            .public_key(self._ca_key.public_key())
            .serial_number(self._serial())
            .not_valid_before(self.now - DAY)
            .not_valid_after(self.now + 30 * DAY)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                         crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(self._ca_ski, critical=False)
            .sign(self._ca_key, hashes.SHA256())
        )
        self.ca_cert = ca_cert
        self.ca_cert_pem = ca_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")

        # One key pair is shared by every leaf certificate of this run.
        self._leaf_key = ec.generate_private_key(ec.SECP256R1())
        self._leaf_key_pem = self._leaf_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        self._contexts: "OrderedDict[str, ssl.SSLContext]" = OrderedDict()
        self._lock = threading.Lock()

    @staticmethod
    def _serial() -> int:
        raw = bytearray(secrets.token_bytes(16))
        raw[0] = (raw[0] & 0x7F) | 0x01  # positive and non-zero
        return int.from_bytes(bytes(raw), "big")

    def leaf_cert(self, host: str) -> x509.Certificate:
        """Mint a server certificate for one hostname or IP address."""
        ip = _ip(host)
        alt = x509.IPAddress(ip) if ip is not None else x509.DNSName(host)
        return (
            x509.CertificateBuilder()
            .subject_name(_name(host, self.organization))
            .issuer_name(self._ca_name)
            .public_key(self._leaf_key.public_key())
            .serial_number(self._serial())
            .not_valid_before(self.now - DAY)
            .not_valid_after(self.now + 14 * DAY)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                         crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([alt]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(self._leaf_key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(self._ca_ski), critical=False)
            .sign(self._ca_key, hashes.SHA256())
        )

    def leaf_cert_pem(self, host: str) -> str:
        return self.leaf_cert(host).public_bytes(serialization.Encoding.PEM).decode("ascii")

    def _new_context(self, host: str) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if self.alpn:
            ctx.set_alpn_protocols(self.alpn)
        chain = self._leaf_key_pem + self.leaf_cert(host).public_bytes(serialization.Encoding.PEM)
        _load_chain(ctx, chain)
        return ctx

    def context_for(self, host: str) -> ssl.SSLContext:
        """TLS context for a host. The most recently used ones are cached; a
        program that visits thousands of hosts must not make us hold thousands."""
        key = str(host).lower()
        with self._lock:
            ctx = self._contexts.pop(key, None)
        if ctx is None:
            ctx = self._new_context(key)
        with self._lock:
            self._contexts[key] = ctx
            while len(self._contexts) > self.max_contexts:
                self._contexts.popitem(last=False)
        return ctx

    @property
    def cached_hosts(self) -> List[str]:
        with self._lock:
            return list(self._contexts)


def _load_chain(ctx: ssl.SSLContext, chain: bytes) -> None:
    if hasattr(os, "memfd_create") and sys.platform.startswith("linux"):
        fd = os.memfd_create("blabbermouth-leaf")
        try:
            os.write(fd, chain)
            path = f"/proc/self/fd/{fd}"
            if os.path.exists(path):
                ctx.load_cert_chain(path)
                return
        finally:
            os.close(fd)
    directory = tempfile.mkdtemp(prefix="blabbermouth-leaf-")
    try:
        os.chmod(directory, 0o700)
        path = os.path.join(directory, "leaf.pem")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(chain)
        ctx.load_cert_chain(path)
    finally:
        try:
            os.unlink(os.path.join(directory, "leaf.pem"))
        except OSError:
            pass
        os.rmdir(directory)
