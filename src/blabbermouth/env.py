"""The environment handed to the watched command.

There is no single way to tell a program "use this proxy and trust this CA",
so every variable that the common runtimes and tools read is set. Nothing
outside the child's environment is touched: no system proxy, no keychain, no
trust store.
"""

from __future__ import annotations

import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from typing import Dict, Iterable, List, Mapping, Optional

_CERT = re.compile(r"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----")


def read_certs(file: Optional[str]) -> List[str]:
    try:
        if not file or os.path.getsize(file) > 8 * 1024 * 1024:
            return []
        with open(file, encoding="utf-8", errors="replace") as f:
            return _CERT.findall(f.read())
    except OSError:
        return []


def _system_bundles() -> List[str]:
    paths = ssl.get_default_verify_paths()
    files = [paths.cafile, paths.openssl_cafile]
    for directory in (paths.capath, paths.openssl_capath):
        if directory and os.path.isdir(directory):
            try:
                names = sorted(os.listdir(directory))
            except OSError:
                names = []
            files.extend(os.path.join(directory, n) for n in names if re.search(r"\.(pem|crt|\d+)$", n))
    # Common locations, for Pythons whose defaults point nowhere.
    files += [
        "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem",
        "/etc/ssl/ca-bundle.pem", "/usr/local/etc/openssl/cert.pem", "/opt/homebrew/etc/openssl@3/cert.pem",
    ]
    try:
        import certifi  # type: ignore

        files.append(certifi.where())
    except Exception:  # noqa: BLE001 - optional
        pass
    return [f for f in files if f]


def _macos_keychain() -> List[str]:
    if sys.platform != "darwin":
        return []
    out: List[str] = []
    for keychain in ("/System/Library/Keychains/SystemRootCertificates.keychain", "/Library/Keychains/System.keychain"):
        try:
            result = subprocess.run(["security", "find-certificate", "-a", "-p", keychain], capture_output=True,
                                    text=True, timeout=10, stdin=subprocess.DEVNULL)
            out += _CERT.findall(result.stdout)
        except (OSError, subprocess.SubprocessError):
            pass
    return out


def trusted_roots(env: Optional[Mapping[str, str]] = None) -> List[str]:
    """Every CA the machine already trusts: the system bundle, certifi if it is
    installed, the macOS keychains, and any bundle named in the environment
    (corporate networks often add their own)."""
    env = os.environ if env is None else env
    certs: Dict[str, None] = {}
    seen_files = set()
    sources: List[Iterable[str]] = []
    for file in _system_bundles():
        real = os.path.realpath(file)
        if real in seen_files:
            continue
        seen_files.add(real)
        sources.append(read_certs(file))
    sources.append(_macos_keychain())
    for name in ("NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
        sources.append(read_certs(env.get(name)))
    for source in sources:
        for pem in source:
            certs[pem.strip()] = None
    return list(certs)


@dataclass
class CaFiles:
    dir: str
    ca_path: str
    bundle_path: str

    def cleanup(self) -> None:
        shutil.rmtree(self.dir, ignore_errors=True)


def write_ca_files(ca_cert_pem: str, *, env: Optional[Mapping[str, str]] = None,
                   roots: Optional[List[str]] = None) -> CaFiles:
    """Write the two files programs are pointed at:
    ca.pem         the ephemeral CA (plus whatever NODE_EXTRA_CA_CERTS held)
    ca-bundle.pem  everything already trusted, plus the ephemeral CA
    Only public certificates are written. The CA's private key stays in memory."""
    env = os.environ if env is None else env
    roots = trusted_roots(env) if roots is None else roots
    directory = tempfile.mkdtemp(prefix="blabbermouth-")
    os.chmod(directory, 0o700)
    ca_path = os.path.join(directory, "ca.pem")
    bundle_path = os.path.join(directory, "ca-bundle.pem")
    extra = read_certs(env.get("NODE_EXTRA_CA_CERTS"))
    _write_private(ca_path, "\n".join([ca_cert_pem.strip(), *extra]) + "\n")
    _write_private(bundle_path, "\n".join([*roots, ca_cert_pem.strip()]) + "\n")
    return CaFiles(directory, ca_path, bundle_path)


def _write_private(path: str, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)


# Every variable a common tool reads its proxy from. Tool-specific ones win
# over HTTPS_PROXY in those tools, so a proxy already set in one of them would
# carry the traffic straight past blabbermouth.
PROXY_VARIABLES = [
    "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy",
    "npm_config_proxy", "npm_config_https_proxy",  # npm (and over ~/.npmrc)
    "YARN_HTTP_PROXY", "YARN_HTTPS_PROXY",  # Yarn 2+
    "GLOBAL_AGENT_HTTP_PROXY", "GLOBAL_AGENT_HTTPS_PROXY",  # global-agent (Electron, some CLIs)
]
NO_PROXY_VARIABLES = ["NO_PROXY", "no_proxy", "npm_config_noproxy", "GLOBAL_AGENT_NO_PROXY"]
LOCAL_ONLY = "localhost,127.0.0.1,::1"

BUNDLE_VARIABLES = [
    "SSL_CERT_FILE",  # OpenSSL: Python, Ruby, curl, Rust (rustls-native-certs), uv, Go on Linux
    "REQUESTS_CA_BUNDLE",  # Python requests
    "CURL_CA_BUNDLE",  # curl
    "GIT_SSL_CAINFO",  # git
    "PIP_CERT",  # pip
    "AWS_CA_BUNDLE",  # AWS CLI and SDKs
    "CARGO_HTTP_CAINFO",  # cargo
    "CODEX_CA_CERTIFICATE",  # OpenAI Codex CLI
    "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",  # gRPC core
    "CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE",  # gcloud
    "BUNDLE_SSL_CA_CERT",  # Bundler
    "HEX_CACERTS_PATH",  # Elixir Hex
    "HTTPLIB2_CA_CERTS",  # Python httplib2
    "npm_config_cafile",  # npm, over a cafile in ~/.npmrc that would not include our CA
    "NIX_SSL_CERT_FILE",  # Nix-built programs
]


def build_child_env(base_env: Mapping[str, str], *, proxy_url: str, ca_path: Optional[str] = None,
                    bundle_path: Optional[str] = None, intercept: bool = True) -> Dict[str, str]:
    env = dict(base_env)
    for name in PROXY_VARIABLES:
        env[name] = proxy_url
    # Local traffic is not "phoning home", and proxying it only risks breakage.
    for name in NO_PROXY_VARIABLES:
        env[name] = LOCAL_ONLY
    env["NODE_USE_ENV_PROXY"] = "1"  # Node 22.21+/24: fetch() and http(s) honour the variables above
    if intercept and ca_path and bundle_path:
        env["NODE_EXTRA_CA_CERTS"] = ca_path  # Node.js, Bun (added to the default roots)
        env["DENO_CERT"] = ca_path  # Deno
        for name in BUNDLE_VARIABLES:  # these replace the default roots, so they get the full bundle
            env[name] = bundle_path
    env["BLABBERMOUTH"] = "1"
    env["BLABBERMOUTH_PROXY"] = proxy_url
    if intercept and ca_path:
        env["BLABBERMOUTH_CA"] = ca_path
    return env
