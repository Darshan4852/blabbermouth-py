"""The proxy blabbermouth itself has to go through to reach the internet.

On a corporate network, in CI or in a sandbox, the only way out is often an
HTTP proxy named in HTTPS_PROXY. The watched command's own HTTPS_PROXY is
pointed at blabbermouth, so blabbermouth takes over the original one: it reads
it from the environment it was started with, honours NO_PROXY the way curl
does, and opens its connections to real servers through it with CONNECT.
"""

from __future__ import annotations

import base64
import re
import socket
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union
from urllib.parse import unquote, urlsplit

from .hosts import is_ip, is_ipv4, is_ipv6


@dataclass
class ProxySpec:
    host: str
    port: int
    auth: Optional[str]
    shown: str  # the address as it may be printed: never with the password


@dataclass
class ProxyError:
    error: str
    url: Optional[str] = None


def parse_proxy_url(value: Optional[str]) -> Union[ProxySpec, ProxyError, None]:
    """Only plain-HTTP proxies are spoken to. An https:// proxy URL is accepted
    as well: most of those are HTTP proxies named with the wrong scheme."""
    if not value:
        return None
    text = str(value).strip()
    if not text:
        return None
    if not re.match(r"^[a-z][a-z0-9+.-]*://", text, re.I):
        text = f"http://{text}"
    try:
        url = urlsplit(text)
        port_value = url.port
    except ValueError:
        return ProxyError(f"not a URL: {value}")
    scheme = url.scheme.lower()
    if scheme not in ("http", "https"):
        return ProxyError(f"{scheme}:// proxies are not supported (only http://)", text)
    host = (url.hostname or "").strip("[]")
    if not host:
        return ProxyError(f"no host in {value}")
    port = port_value or (443 if scheme == "https" else 80)
    auth = None
    if url.username is not None or url.password is not None:
        user = unquote(url.username or "")
        password = unquote(url.password or "")
        auth = "Basic " + base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    shown = f"http://{'[' + host + ']' if is_ipv6(host) else host}:{port}"
    return ProxySpec(host, port, auth, shown)


def _ipv4_to_int(ip: str) -> int:
    n = 0
    for part in ip.split("."):
        n = (n << 8) + int(part)
    return n & 0xFFFFFFFF


def parse_no_proxy(value: Optional[str]) -> List[Dict[str, Any]]:
    """NO_PROXY as curl reads it: comma- or space-separated; "*" means every
    host; "example.com", ".example.com" and "*.example.com" all cover the domain
    and everything under it; an IPv4 address may carry a /prefix; any entry may
    carry a :port."""
    rules: List[Dict[str, Any]] = []
    for raw in re.split(r"[\s,]+", str(value or "")):
        entry = raw.strip().lower()
        if not entry:
            continue
        if entry == "*":
            rules.append({"all": True})
            continue
        port = None
        bracket = re.match(r"^\[([^\]]+)\](?::(\d+))?$", entry)
        if bracket:
            entry = bracket.group(1)
            port = int(bracket.group(2)) if bracket.group(2) else None
        elif entry.count(":") == 1:
            h, p = entry.split(":")
            entry = h
            port = int(p) if re.match(r"^\d+$", p) else None
        cidr = re.match(r"^(\d+\.\d+\.\d+\.\d+)/(\d{1,2})$", entry)
        if cidr and is_ipv4(cidr.group(1)):
            bits = min(32, int(cidr.group(2)))
            mask = 0 if bits == 0 else (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF
            rules.append({"net": _ipv4_to_int(cidr.group(1)) & mask, "mask": mask, "port": port})
            continue
        if is_ip(entry):
            rules.append({"ip": entry, "port": port})
            continue
        rules.append({"domain": re.sub(r"^\*?\.", "", entry), "port": port})
    return rules


def bypasses(rules: List[Dict[str, Any]], host: str, port: int) -> bool:
    h = re.sub(r"^\[|\]$", "", str(host).lower())
    if h.endswith("."):
        h = h[:-1]
    for rule in rules:
        if rule.get("all"):
            return True
        if rule.get("port") and rule["port"] != port:
            continue
        if "mask" in rule:
            if is_ipv4(h) and (_ipv4_to_int(h) & rule["mask"]) == rule["net"]:
                return True
        elif rule.get("ip"):
            if h == rule["ip"]:
                return True
        elif h == rule["domain"] or h.endswith("." + rule["domain"]):
            return True
    return False


def _loopback(host: str) -> bool:
    return bool(re.match(r"^(localhost|127\.\d+\.\d+\.\d+|::1|0\.0\.0\.0)$", str(host).strip("[]"), re.I))


@dataclass
class Upstream:
    https: Optional[ProxySpec]
    http: Optional[ProxySpec]
    no_proxy: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


def upstream_from_env(env: Mapping[str, str], override: Union[str, bool, None] = None) -> Optional[Upstream]:
    """The upstream proxy settings found in an environment, or None. ``override``
    is --upstream-proxy: a URL, or False for "connect directly"."""
    if override is False:
        return None

    def pick(*names: str) -> Optional[str]:
        for name in names:
            if env.get(name) and str(env[name]).strip():
                return env[name]
        return None

    https_value = override or pick("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy")
    http_value = override or pick("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")
    if not https_value and not http_value:
        return None
    https = parse_proxy_url(https_value)  # type: ignore[arg-type]
    http = parse_proxy_url(http_value)  # type: ignore[arg-type]
    errors = list(dict.fromkeys(p.error for p in (https, http) if isinstance(p, ProxyError)))
    return Upstream(
        https=https if isinstance(https, ProxySpec) else None,
        http=http if isinstance(http, ProxySpec) else None,
        no_proxy=[] if override else parse_no_proxy(pick("NO_PROXY", "no_proxy")),
        errors=errors,
    )


def proxy_for(upstream: Optional[Upstream], host: str, port: int, scheme: str = "https") -> Optional[ProxySpec]:
    """Which proxy, if any, a connection to host:port goes through. ``scheme`` is
    "https" for anything encrypted or tunnelled, "http" for plain HTTP."""
    if not upstream or _loopback(host):
        return None
    proxy = (upstream.http or upstream.https) if scheme == "http" else (upstream.https or upstream.http)
    if not proxy or bypasses(upstream.no_proxy, host, port):
        return None
    return proxy


CONNECT_TIMEOUT = 30.0
MAX_RESPONSE_HEAD = 16 * 1024


class UpstreamProxyError(OSError):
    """An error whose message is a sentence meant for the report."""

    def __init__(self, message: str, code: str) -> None:
        super().__init__(message)
        self.code = code
        self.blab_message = True


def authority(host: str, port: int) -> str:
    return f"[{host}]:{port}" if is_ipv6(host) else f"{host}:{port}"


def connect_through(proxy: ProxySpec, host: str, port: int, timeout: float = CONNECT_TIMEOUT) -> Tuple[socket.socket, bytes]:
    """Open a tunnel to host:port through an HTTP proxy. Returns the connected
    socket and any bytes that arrived after the proxy's answer."""
    try:
        sock = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
    except socket.timeout:
        raise UpstreamProxyError(f"the upstream proxy {proxy.shown} did not answer", "UPSTREAM_PROXY_TIMEOUT") from None
    except OSError as err:
        code = _errno_name(err)
        raise UpstreamProxyError(f"could not reach the upstream proxy {proxy.shown}: {code}",
                                 "UPSTREAM_PROXY_UNREACHABLE") from None
    try:
        target = authority(host, port)
        request = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
        if proxy.auth:
            request += f"Proxy-Authorization: {proxy.auth}\r\n"
        sock.sendall((request + "\r\n").encode("latin-1"))
        head = b""
        while True:
            end = head.find(b"\r\n\r\n")
            if end != -1:
                break
            if len(head) > MAX_RESPONSE_HEAD:
                raise UpstreamProxyError(f"the upstream proxy {proxy.shown} sent a response that is too long",
                                         "UPSTREAM_PROXY_BAD_RESPONSE")
            chunk = sock.recv(65536)
            if not chunk:
                raise UpstreamProxyError(f"the upstream proxy {proxy.shown} closed the connection",
                                         "UPSTREAM_PROXY_CLOSED")
            head += chunk
        status_line = head[:head.find(b"\r\n")].decode("latin-1")
        m = re.match(r"^HTTP/1\.[01] (\d{3})(?: (.*))?$", status_line)
        if not m:
            raise UpstreamProxyError(f"the upstream proxy {proxy.shown} did not answer in HTTP",
                                     "UPSTREAM_PROXY_BAD_RESPONSE")
        status = int(m.group(1))
        if status < 200 or status > 299:
            why = ("wants a user name and password (put them in the proxy URL)" if status == 407
                   else f"answered {status}{' ' + m.group(2) if m.group(2) else ''}")
            raise UpstreamProxyError(f"the upstream proxy {proxy.shown} {why}", f"UPSTREAM_PROXY_{status}")
        sock.settimeout(None)
        return sock, head[end + 4:]
    except socket.timeout:
        sock.close()
        raise UpstreamProxyError(f"the upstream proxy {proxy.shown} did not answer", "UPSTREAM_PROXY_TIMEOUT") from None
    except UpstreamProxyError:
        sock.close()
        raise
    except OSError:
        sock.close()
        raise UpstreamProxyError(f"the upstream proxy {proxy.shown} closed the connection",
                                 "UPSTREAM_PROXY_CLOSED") from None


def _errno_name(err: OSError) -> str:
    import errno

    if isinstance(err, socket.gaierror):
        return "ENOTFOUND"
    if err.errno and err.errno in errno.errorcode:
        return errno.errorcode[err.errno]
    return str(err)
