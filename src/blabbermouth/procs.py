"""Which program made this connection?

Every connection to the proxy comes from 127.0.0.1 with a unique source port.
The operating system knows which process owns that port, so we ask it
(netstat on macOS, ss on Linux, lsof as a fallback) and then walk up the
process tree. That turns "a request leaked your email" into "curl, started by
zsh, started by claude, leaked your email"."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import threading
from concurrent.futures import Future
from typing import Any, Dict, List, Optional

GO_MAGIC = b"\xff Go buildinf:"

Owners = Dict[int, Dict[str, Any]]


def _run(cmd: List[str], timeout: float = 1.5) -> Optional[str]:
    try:
        done = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    out = done.stdout.decode("utf-8", "replace")
    return out if (done.returncode == 0 or out) else None


_NETSTAT = re.compile(r"^tcp[46]\s+\d+\s+\d+\s+(\S+)\s+(\S+)\s+\S+\s+\d+\s+\d+\s+\d+\s+\d+\s+(.+?):(\d+)\s+[0-9a-f]{3,}\s")


def parse_netstat(output: str, proxy_port: int) -> Owners:
    """macOS: ``netstat -anv -p tcp``. Returns {source port: {pid, name}}."""
    owners: Owners = {}
    for row in output.split("\n"):
        m = _NETSTAT.match(row)
        if not m:
            continue
        local, foreign = m.group(1), m.group(2)
        if not foreign.endswith(f".{proxy_port}"):
            continue
        try:
            port = int(local[local.rfind(".") + 1:])
        except ValueError:
            continue
        if port:
            owners[port] = {"pid": int(m.group(4)), "name": m.group(3).strip()}
    return owners


_LOOPBACK = re.compile(r"^(127\.0\.0\.1|\[::1\]|\[::ffff:127\.0\.0\.1\])")


def parse_ss(output: str, proxy_port: int) -> Owners:
    """Linux: ``ss -H -t -n -p``. Returns {source port: {pid, name}}."""
    owners: Owners = {}
    for row in output.split("\n"):
        cols = row.strip().split()
        # [state] recv-q send-q local peer users:(("name",pid=1,fd=3))
        peer_index = next((i for i, c in enumerate(cols) if c.endswith(f":{proxy_port}") and _LOOPBACK.match(c)), -1)
        if peer_index < 1:
            continue
        local = cols[peer_index - 1]
        users = re.search(r'users:\(\("([^"]+)",pid=(\d+)', row)
        try:
            port = int(local[local.rfind(":") + 1:])
        except ValueError:
            continue
        if users and port:
            owners[port] = {"pid": int(users.group(2)), "name": users.group(1)}
    return owners


def parse_lsof(output: str, proxy_port: int) -> Owners:
    """Fallback for both: ``lsof -nP -iTCP -sTCP:ESTABLISHED -F pcn``."""
    owners: Owners = {}
    pid, name = 0, ""
    for row in output.split("\n"):
        if row.startswith("p"):
            try:
                pid = int(row[1:])
            except ValueError:
                pid = 0
        elif row.startswith("c"):
            name = row[1:]
        elif row.startswith("n"):
            m = re.search(r":(\d+)->[^>]*:(\d+)$", row)
            if m and int(m.group(2)) == proxy_port:
                owners[int(m.group(1))] = {"pid": pid, "name": name}
    return owners


def parse_ps(output: str) -> Dict[int, Dict[str, Any]]:
    """``ps -axo pid=,ppid=,comm=`` -> {pid: {ppid, comm}}."""
    table: Dict[int, Dict[str, Any]] = {}
    for row in output.split("\n"):
        m = re.match(r"^\s*(\d+)\s+(\d+)\s+(.*\S)\s*$", row)
        if m:
            table[int(m.group(1))] = {"ppid": int(m.group(2)), "comm": m.group(3)}
    return table


def base_name(comm: str) -> str:
    name = re.sub(r"^-", "", str(comm))  # login shells show up as "-zsh"
    # A full path may contain spaces; anything else is a name, possibly
    # followed by a process title the program set for itself.
    name = os.path.basename(name) if os.path.isabs(name) else (name.split(" ")[0] if name else "")
    return name or str(comm)


def resolve_executable(comm: str, path_env: Optional[str] = None) -> str:
    """ps often reports only a bare name ("gh"). Find the file it refers to the
    same way the shell would, so that it can be examined."""
    path_env = os.environ.get("PATH", "") if path_env is None else path_env
    name = re.sub(r"^-", "", str(comm))
    if os.path.isabs(name):
        return name
    bare = name.split(" ")[0]
    if not bare or "/" in bare:
        return ""
    for directory in path_env.split(os.pathsep):
        if not directory:
            continue
        candidate = os.path.join(directory, bare)
        if os.path.isfile(candidate):
            return candidate
    return ""


def is_go_binary(file: str, max_bytes: int = 256 * 1024 * 1024) -> bool:
    """Go embeds a build-info marker in every binary. On macOS, Go programs
    verify certificates through the system keychain and ignore SSL_CERT_FILE,
    so they can never be made to trust the ephemeral CA."""
    try:
        with open(file, "rb") as f:
            carry = b""
            read = 0
            while read < max_bytes:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    return False
                window = carry + chunk
                if GO_MAGIC in window:
                    return True
                carry = window[-len(GO_MAGIC):]
                read += len(chunk)
    except OSError:
        return False
    return False


class ProcessResolver:
    def __init__(self, *, proxy_port: int, root_pid: Optional[int] = None, self_pid: Optional[int] = None,
                 platform: Optional[str] = None, path_env: Optional[str] = None) -> None:
        self.path_env = path_env
        self.proxy_port = proxy_port
        self.root_pid = root_pid
        self.self_pid = os.getpid() if self_pid is None else self_pid
        self.platform = platform or sys.platform
        self._lock = threading.Lock()
        self._waiting: Dict[int, List[Future]] = {}
        self._timer: Optional[threading.Timer] = None
        self._pids: Dict[int, Optional[Dict[str, Any]]] = {}
        self._go: Dict[str, bool] = {}
        self._broken = False

    def lookup(self, port: int, timeout: float = 1.5) -> Optional[Dict[str, Any]]:
        """The client behind a source port: {pid, name, exe, chain, go, root}."""
        if self._broken or not port:
            return None
        future: Future = Future()
        with self._lock:
            self._waiting.setdefault(port, []).append(future)
            # Lookups that arrive together share one round of system calls.
            if self._timer is None:
                self._timer = threading.Timer(0.003, self._flush)
                self._timer.daemon = True
                self._timer.start()
        try:
            return future.result(timeout=timeout + 3)
        except Exception:
            return None

    def _owners(self) -> Optional[Owners]:
        if self.platform == "darwin":
            out = _run(["netstat", "-anv", "-p", "tcp"])
            owners = parse_netstat(out, self.proxy_port) if out else {}
            if owners:
                return owners
        elif self.platform.startswith("linux"):
            out = _run(["ss", "-H", "-t", "-n", "-p"])
            owners = parse_ss(out, self.proxy_port) if out else {}
            if owners:
                return owners
        else:
            return None
        out = _run(["lsof", "-nP", f"-iTCP:{self.proxy_port}", "-sTCP:ESTABLISHED", "-F", "pcn"], 3)
        return parse_lsof(out, self.proxy_port) if out else None

    def _flush(self) -> None:
        with self._lock:
            self._timer = None
            waiting, self._waiting = self._waiting, {}
        try:
            owners = self._owners()
        except Exception:
            owners = None
        if owners is None:
            self._broken = True  # no usable tool on this system; stop trying
        table = None
        for port, futures in waiting.items():
            client = None
            try:
                owner = owners.get(port) if owners else None
                if owner and owner.get("pid") and owner["pid"] != self.self_pid:
                    if owner["pid"] in self._pids:
                        client = self._pids[owner["pid"]]
                    else:
                        if table is None:
                            table = parse_ps(_run(["ps", "-axo", "pid=,ppid=,comm="]) or "")
                        client = self._describe(owner, table)
                        self._pids[owner["pid"]] = client
            except Exception:
                client = None
            for future in futures:
                if not future.done():
                    future.set_result(client)

    def _describe(self, owner: Dict[str, Any], table: Dict[int, Dict[str, Any]]) -> Dict[str, Any]:
        row = table.get(owner["pid"])
        exe = row["comm"] if row else ""
        if self.platform.startswith("linux"):
            try:
                exe = os.readlink(f"/proc/{owner['pid']}/exe")
            except OSError:
                pass  # process already gone, or not ours to inspect
        name = base_name(exe) if exe else owner["name"]
        exe = resolve_executable(exe or owner["name"], self.path_env)

        # Walk up to the command we launched, so the report can show who started whom.
        chain = [name]
        pid = row["ppid"] if row else 0
        depth = 0
        while pid > 1 and depth < 12:
            depth += 1
            if pid == self.self_pid:
                break
            parent = table.get(pid)
            if not parent:
                break
            chain.append(base_name(parent["comm"]))
            if pid == self.root_pid:
                break
            pid = parent["ppid"]

        # Only macOS needs to know (see is_go_binary); elsewhere the scan is skipped.
        go = False
        if self.platform == "darwin" and exe and os.path.isabs(exe):
            if exe not in self._go:
                self._go[exe] = is_go_binary(exe)
            go = self._go[exe]
        return {"pid": owner["pid"], "name": name, "exe": exe, "chain": chain, "go": go,
                "root": owner["pid"] == self.root_pid}
