"""Tripwires: the personal values and secrets looked for in outgoing traffic.

Everything here is read locally and stays in memory. Values are only ever
compared against outgoing bytes; reports name the tripwire ("your git email",
"NPM_TOKEN") and never print a secret's value.
"""

from __future__ import annotations

import base64
import getpass
import hashlib
import os
import re
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import unquote, urlsplit

from .matcher import Pattern
from .spelling import plain_forms

Wire = Dict[str, Any]

SEVERITY = {
    "email": "high",
    "name": "high",
    "secret": "high",
    "custom": "high",
    "hostname": "medium",
    "device": "medium",
    "username": "low",
    "homedir": "low",
    "project": "low",
}

GENERIC_USERNAMES = {
    "root", "admin", "administrator", "user", "ubuntu", "debian", "runner", "node", "dev", "developer", "test", "guest",
    "vagrant", "docker", "ec2-user", "app", "build", "jenkins", "circleci", "gitpod", "codespace", "vscode", "home",
    "work", "mac", "default", "system", "nobody", "www-data", "git", "pi", "me",
}
GENERIC_HOSTNAMES = {
    "localhost", "macbook", "macbook-pro", "macbook-air", "mac", "imac", "mac-mini", "ubuntu", "debian", "raspberrypi",
    "desktop", "laptop", "server", "docker-desktop", "fedora", "archlinux",
}

# Env var names that look secret but are not.
NOT_SECRET_ENV = re.compile(
    r"^(SSH_AUTH_SOCK|SSH_AGENT_PID|GPG_TTY|GPG_AGENT_INFO|XAUTHORITY|.*_SESSION_ID|XDG_SESSION_.*|SESSION_MANAGER|"
    r"DBUS_SESSION_BUS_ADDRESS|SECURITYSESSIONID|TOKENIZERS_PARALLELISM|KEYTIMEOUT|.*KEYMAP.*|.*KEYBOARD.*|.*_PATH|.*_DIR|"
    r".*_FILE|.*_HOME|.*_SOCK|.*_SOCKET|.*_PORT|.*_HOST|.*_VERSION|.*_ENABLED|.*_DISABLED|.*_TIMEOUT|COLORTERM|LS_COLORS|"
    r".*_COLORS?|AUTHOR|.*_AUTHOR_NAME|.*_COMMITTER_NAME|PASSWORD_STORE_.*|.*_HELPER|.*_PROVIDER|.*_REGION|.*_PROFILE|"
    r".*_ENDPOINT|.*_API_BASE|.*_BASE_URL|.*_API_URL|.*_API_VERSION|.*_MODEL|.*_FORMAT|.*_TYPE|.*_MODE|.*_NAME|.*_KEY_ID|"
    r".*_KEYCHAIN.*|APPLE_.*|__CF.*|BLABBERMOUTH.*)$",
    re.I | re.S,
)
SECRET_ENV = re.compile(r"(key|token|secret|passw|pwd|credential|auth|private|signature|bearer|cookie|apikey|dsn)", re.I)
URL_ENV = re.compile(r"(url|uri|dsn|database|redis|mongo|postgres|mysql|amqp|broker|conn)", re.I)
_URL_WITH_PASSWORD = re.compile(r"^[a-z][a-z0-9+.-]*://[^/\s]*:[^/\s]*@", re.I)

AWS_HOMES = ["amazonaws.com", "amazonaws.com.cn", "api.aws", "on.aws"]


def looks_secret(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    v = value.strip()
    if len(v) < 12 or len(v) > 4096:
        return False
    if re.search(r"\s", v):
        return False
    if re.match(r"^(true|false|yes|no|on|off|null|none|undefined)$", v, re.I):
        return False
    if re.match(r"^[\d.,:_-]+$", v):
        return False  # numbers, versions, dates
    if re.match(r"^(/|~/|\.\.?/|[a-z]:\\)", v, re.I):
        return False  # paths
    if re.match(r"^[a-z][a-z0-9+.-]*://", v, re.I):
        return False  # URLs are handled separately
    if len(set(v)) < 6:
        return False
    return True


def _parse_url(value: str):
    value = value.strip()
    if not re.match(r"^[a-z][a-z0-9+.-]*:", value, re.I):
        return None
    try:
        parts = urlsplit(value)
        parts.port  # raises on a bad port, as new URL() would
        return parts
    except ValueError:
        return None


def url_password(value: str) -> Optional[str]:
    """The password in scheme://user:password@host, if there is one worth watching."""
    parts = _parse_url(value)
    if not parts or not parts.password:
        return None
    try:
        pw = unquote(parts.password, errors="strict")
    except UnicodeDecodeError:
        return None
    return pw if len(pw) >= 8 else None


def home_of(value: str) -> Dict[str, Any]:
    """The host a URL points at, as the home of the secret inside it."""
    parts = _parse_url(value)
    if parts and parts.hostname:
        return {"homes": [parts.hostname]}
    return {}


def parse_dotenv(text: str) -> List[Tuple[str, str]]:
    out = []
    for raw in re.split(r"\r?\n", text):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*)$", line)
        if not m:
            continue
        value = m.group(2).strip()
        quote = value[:1]
        if quote in ('"', "'", "`") and value.rfind(quote) > 0:
            value = value[1:value.rfind(quote)]
        else:
            value = re.sub(r"\s+#.*$", "", value)
        out.append((m.group(1), value))
    return out


def _run(cmd: Sequence[str], cwd: Optional[str] = None, timeout: float = 1.5) -> str:
    try:
        result = subprocess.run(list(cmd), cwd=cwd, capture_output=True, text=True, timeout=timeout,
                                stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return ""
    return result.stdout.strip() if result.returncode == 0 else ""


def _read_if_exists(file: str, max_bytes: int = 256 * 1024) -> Optional[str]:
    try:
        if not os.path.isfile(file) or os.path.getsize(file) > max_bytes:
            return None
        with open(file, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


# --- encodings ---------------------------------------------------------------

def base64_fragments(data: bytes) -> List[str]:
    """The base64 text that must appear wherever ``data`` is embedded in a longer
    base64 stream, for each of the three possible alignments."""
    out = []
    for offset in range(3):
        padded = bytes(offset) + data
        b64 = base64.b64encode(padded).decode("ascii").rstrip("=")
        # Characters that also encode bits of neighbouring bytes are unknowable.
        drop_head = 0 if offset == 0 else offset + 1
        drop_tail = 0 if len(padded) % 3 == 0 else 1
        b64 = b64[drop_head:len(b64) - drop_tail]
        if len(b64) >= 12:
            out.append(b64)
    return out


def _add(patterns: List[Pattern], wire: Wire, data: bytes, encoding: str, *, case_sensitive: bool = False,
         boundary: bool = False, min_length: int = 4) -> None:
    if not data or len(data) < min_length:
        return
    patterns.append(Pattern(data, wire=wire, encoding=encoding, case_sensitive=case_sensitive, boundary=boundary))


def _add_base64(patterns: List[Pattern], wire: Wire, value: str) -> None:
    for fragment in base64_fragments(value.encode("utf-8")):
        _add(patterns, wire, fragment.encode("ascii"), "base64", case_sensitive=True)
        url_safe = fragment.replace("+", "-").replace("/", "_")
        if url_safe != fragment:
            _add(patterns, wire, url_safe.encode("ascii"), "base64", case_sensitive=True)


def _add_digests(patterns: List[Pattern], wire: Wire, forms: Iterable[str]) -> None:
    seen = set()
    for form in forms:
        for algorithm in ("md5", "sha1", "sha256"):
            digest = hashlib.new(algorithm, form.encode("utf-8")).digest()
            hexed = digest.hex()
            if hexed in seen:
                continue
            seen.add(hexed)
            _add(patterns, wire, hexed.encode("ascii"), algorithm)
            if algorithm == "sha256":
                b64 = base64.b64encode(digest).decode("ascii").rstrip("=")
                _add(patterns, wire, b64.encode("ascii"), algorithm, case_sensitive=True)
                _add(patterns, wire, b64.replace("+", "-").replace("/", "_").encode("ascii"), algorithm,
                     case_sensitive=True)


def _case_forms(value: str) -> List[str]:
    return list(dict.fromkeys([value, value.lower(), value.upper(), value.strip().lower()]))


def build_patterns(wires: Iterable[Wire]) -> List[Pattern]:
    """Turn tripwires into byte patterns for the matcher."""
    patterns: List[Pattern] = []
    for wire in wires:
        value: str = wire["value"]
        plain = value.encode("utf-8")
        kind = wire["kind"]
        if kind == "email":
            _add(patterns, wire, plain, "plain")
            _add_base64(patterns, wire, value)
            if value.lower() != value:
                _add_base64(patterns, wire, value.lower())
            _add_digests(patterns, wire, _case_forms(value))
        elif kind in ("name", "custom"):
            _add(patterns, wire, plain, "plain", boundary=True)
            _add_base64(patterns, wire, value)
        elif kind == "username":
            _add(patterns, wire, plain, "plain", boundary=True)
            _add_digests(patterns, wire, _case_forms(value))
        elif kind == "hostname":
            _add(patterns, wire, plain, "plain", boundary=True)
            _add_base64(patterns, wire, value)
            _add_digests(patterns, wire, _case_forms(value))
        elif kind == "homedir":
            _add(patterns, wire, plain, "plain")
            if "\\" in value:
                _add(patterns, wire, value.replace("\\", "\\\\").encode("utf-8"), "plain")
            _add_base64(patterns, wire, value)
        elif kind == "device":
            # Other separators, or none, are the same identifier.
            forms = dict.fromkeys(_case_forms(value))
            for spelling in plain_forms(wire):
                _add(patterns, wire, spelling.encode("utf-8"), "plain", boundary=True,
                     min_length=4 if spelling == value else 12)
                for f in _case_forms(spelling):
                    forms[f] = None
            _add_digests(patterns, wire, list(forms))
        elif kind == "project":
            _add(patterns, wire, plain, "plain", boundary=True)
            _add_digests(patterns, wire, _case_forms(value))
        elif kind == "secret":
            _add(patterns, wire, plain, "plain", case_sensitive=True, min_length=8)
            _add_base64(patterns, wire, value)
        else:
            _add(patterns, wire, plain, "plain")
    return patterns


# --- collection --------------------------------------------------------------

class WireSet:
    def __init__(self) -> None:
        self.wires: List[Wire] = []
        self._seen: Dict[str, Wire] = {}

    def add(self, kind: str, label: str, value: Any, **extra: Any) -> Optional[Wire]:
        if not isinstance(value, str):
            return None
        value = value.strip()
        if not value:
            return None
        key = f"secret:{value}" if kind == "secret" else f"id:{value.lower()}"
        existing = self._seen.get(key)
        if existing is not None:
            if label not in existing["labels"]:
                existing["labels"].append(label)
            # The same secret filed under two hosts belongs to both.
            if extra.get("homes"):
                existing["homes"] = list(dict.fromkeys([*(existing.get("homes") or []), *extra["homes"]]))
            return existing
        wire: Wire = {
            "id": f"w{len(self.wires) + 1}",
            "kind": kind,
            "label": label,
            "labels": [label],
            "value": value,
            "severity": extra.get("severity") or SEVERITY.get(kind, "medium"),
        }
        wire.update(extra)
        self.wires.append(wire)
        self._seen[key] = wire
        return wire


def _add_secrets_from_pairs(wires: WireSet, pairs: Iterable[Tuple[str, str]], source: str) -> None:
    for name, value in pairs:
        if not value or NOT_SECRET_ENV.match(name):
            continue
        if SECRET_ENV.search(name) and looks_secret(value):
            wires.add("secret", f"{name} ({source})", value, name=name)
        elif URL_ENV.search(name) or _URL_WITH_PASSWORD.match(value):
            pw = url_password(value)
            if pw:
                wires.add("secret", f"password in {name} ({source})", pw, name=name,
                          **(home_of(value) if source == "env" else {}))


def _collect_file_secrets(wires: WireSet, home: str, cwd: str) -> None:
    # .env files in the working directory
    try:
        entries = sorted(os.listdir(cwd))
    except OSError:
        entries = []
    for entry in entries:
        if not re.match(r"^\.env(\..+)?$", entry, re.S) or re.search(r"\.(example|sample|template|dist|defaults?)$", entry, re.I):
            continue
        text = _read_if_exists(os.path.join(cwd, entry))
        if text:
            _add_secrets_from_pairs(wires, parse_dotenv(text), entry)

    npmrc = _read_if_exists(os.path.join(home, ".npmrc"))
    if npmrc:
        # A token with no host in front belongs to the default registry.
        registry = re.search(r'^\s*registry\s*=\s*"?([^"\s]+)"?\s*$', npmrc, re.M)
        fallback = home_of(registry.group(1) if registry else "https://registry.npmjs.org/")
        for m in re.finditer(r'^\s*(\S*?):?_(authToken|auth|password)\s*=\s*"?([^"\s]+)"?\s*$', npmrc, re.M):
            if not m.group(3).startswith("${") and len(m.group(3)) >= 8:
                where = home_of(f"https:{m.group(1)}") if m.group(1).startswith("//") else fallback
                wires.add("secret", f"npm {m.group(2)} (~/.npmrc)", m.group(3), name="npm token", **where)

    netrc = _read_if_exists(os.path.join(home, ".netrc"))
    if netrc:
        tokens = netrc.split()
        machine = "default"
        for i, token in enumerate(tokens):
            nxt = tokens[i + 1] if i + 1 < len(tokens) else None
            if token == "machine":
                machine = nxt or machine
            if token == "default":
                machine = "default"
            if token == "password" and nxt and len(nxt) >= 8:
                wires.add("secret", f"password for {machine} (~/.netrc)", nxt, name=f"netrc {machine}",
                          **({} if machine == "default" else {"homes": [machine]}))

    git_credentials = _read_if_exists(os.path.join(home, ".git-credentials"))
    if git_credentials:
        for line in re.split(r"\r?\n", git_credentials):
            pw = url_password(line.strip())
            if pw:
                parts = _parse_url(line.strip())
                host = parts.netloc.rsplit("@", 1)[-1] if parts else "git"
                wires.add("secret", f"git credential for {host} (~/.git-credentials)", pw, name=f"git {host}",
                          **home_of(line.strip()))

    aws = _read_if_exists(os.path.join(home, ".aws", "credentials"))
    if aws:
        profile = "default"
        for line in re.split(r"\r?\n", aws):
            section = re.match(r"^\s*\[(.+?)\]\s*$", line)
            if section:
                profile = section.group(1)
            kv = re.match(r"^\s*(aws_secret_access_key|aws_session_token)\s*=\s*(\S+)\s*$", line, re.I)
            if kv and len(kv.group(2)) >= 16:
                wires.add("secret", f"{kv.group(1)} [{profile}] (~/.aws/credentials)", kv.group(2), name=kv.group(1),
                          homes=AWS_HOMES)


def mac_addresses() -> List[Tuple[str, str]]:
    """(interface, MAC) for every non-loopback interface with a real address."""
    found: List[Tuple[str, str]] = []
    if sys.platform.startswith("linux"):
        base = "/sys/class/net"
        try:
            names = sorted(os.listdir(base))
        except OSError:
            names = []
        for name in names:
            if name == "lo":
                continue
            mac = (_read_if_exists(os.path.join(base, name, "address")) or "").strip().lower()
            if re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", mac):
                found.append((name, mac))
    else:
        out = _run(["ifconfig"])
        name = None
        for line in out.splitlines():
            m = re.match(r"^(\S+?):? ", line)
            if m and not line[0].isspace():
                name = m.group(1)
            e = re.search(r"\b(?:ether|lladdr)\s+([0-9a-f]{2}(?::[0-9a-f]{2}){5})\b", line, re.I)
            if e and name and not name.startswith("lo"):
                found.append((name, e.group(1).lower()))
    return found


def _add_mac_addresses(wires: WireSet) -> None:
    seen = set()
    for name, mac in mac_addresses():
        if mac == "00:00:00:00:00:00" or mac in seen:
            continue
        seen.add(mac)
        wires.add("device", f"MAC address ({name})", mac, mac=True)


def repo_slug(remote_url: str) -> Optional[str]:
    cleaned = re.sub(r"^[a-z+]+://[^/]*@", "https://", remote_url, flags=re.I)
    m = re.search(r"[/:]([\w.-]+/[\w.-]+?)(?:\.git)?/?$", cleaned, re.A)
    return m.group(1) if m else None


def _username(env: Dict[str, str]) -> str:
    try:
        return getpass.getuser() or ""
    except Exception:  # noqa: BLE001 - any failure means "unknown"
        return env.get("USER") or env.get("USERNAME") or ""


def collect_tripwires(
    *,
    cwd: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
    home: Optional[str] = None,
    watch: Sequence[str] = (),
    identity: bool = True,
    device: bool = True,
    secrets: bool = True,
    files: bool = True,
    platform: Optional[str] = None,
) -> List[Wire]:
    """Gather everything worth watching for. Every source is optional, and any
    failure just means one fewer tripwire."""
    cwd = cwd or os.getcwd()
    env = dict(os.environ) if env is None else env
    home = os.path.expanduser("~") if home is None else home
    platform = platform or sys.platform

    wires = WireSet()
    for value in watch:
        shown = value[:21] + "..." if len(value) > 24 else value
        wires.add("custom", f'watched value "{shown}"', value)

    if identity:
        with ThreadPoolExecutor(max_workers=5) as pool:
            jobs = [
                pool.submit(_run, ["git", "config", "--global", "user.email"]),
                pool.submit(_run, ["git", "config", "user.email"], cwd),
                pool.submit(_run, ["git", "config", "--global", "user.name"]),
                pool.submit(_run, ["git", "config", "user.name"], cwd),
                pool.submit(_run, ["git", "config", "--get", "remote.origin.url"], cwd),
            ]
            global_email, local_email, global_name, local_name, remote = [j.result() for j in jobs]

        for value, label in [
            (global_email, "your git email"),
            (local_email, "your git email"),
            (env.get("GIT_AUTHOR_EMAIL"), "your git email"),
            (env.get("GIT_COMMITTER_EMAIL"), "your git email"),
            (env.get("EMAIL"), "your email ($EMAIL)"),
        ]:
            if value and re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", value.strip()):
                wires.add("email", label, value)

        username = _username(env)
        full_names = [global_name, local_name]
        if platform == "darwin":
            full_names.append(_run(["id", "-F"]))
        for name in full_names:
            if not name:
                continue
            words = name.strip().split()
            if name.lower() == username.lower():
                continue
            if (len(name) >= 5) if len(words) >= 2 else (len(name) >= 6):
                wires.add("name", "your name", name)

        if len(username) >= 4 and username.lower() not in GENERIC_USERNAMES:
            wires.add("username", "your OS username", username)

        if home and len(home) >= 6 and home not in ("/", "/root"):
            wires.add("homedir", "your home directory path", home)

        hostnames = [(socket.gethostname(), "your hostname")]
        if platform == "darwin":
            hostnames.append((_run(["scutil", "--get", "ComputerName"]), "your computer name"))
            hostnames.append((_run(["scutil", "--get", "LocalHostName"]), "your hostname"))
        for raw, label in hostnames:
            if not raw:
                continue
            host = re.sub(r"\.(local|lan|home|localdomain|internal)$", "", raw, flags=re.I)
            if len(host) >= 5 and host.lower() not in GENERIC_HOSTNAMES:
                wires.add("hostname", label, host)

        if remote:
            slug = repo_slug(remote)
            if slug and len(slug) >= 8:
                wires.add("project", f"your repo ({slug})", slug)

    if device:
        if platform == "darwin":
            ioreg = _run(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"])
            uuid = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', ioreg)
            serial = re.search(r'"IOPlatformSerialNumber"\s*=\s*"([^"]+)"', ioreg)
            if uuid:
                wires.add("device", "hardware UUID", uuid.group(1))
            if serial and len(serial.group(1)) >= 8:
                wires.add("device", "serial number", serial.group(1))
        elif platform.startswith("linux"):
            for file in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
                ident = _read_if_exists(file)
                if ident and len(ident.strip()) >= 16:
                    wires.add("device", "machine-id", ident.strip())
        _add_mac_addresses(wires)

    if secrets:
        _add_secrets_from_pairs(wires, list(env.items()), "env")
        if files:
            _collect_file_secrets(wires, home, cwd)

    return wires.wires


__all__ = [
    "collect_tripwires", "build_patterns", "base64_fragments", "parse_dotenv", "looks_secret", "url_password",
    "repo_slug", "WireSet", "SEVERITY",
]
