"""``blabbermouth demo``: watch a deliberately leaky pretend tool.

The pretend tool reads what real tools read (your git email, your hostname,
your hardware ID) and "sends" it to made-up vendors. In the demo every one of
those hostnames is answered by a server on 127.0.0.1, so nothing leaves the
machine; the report is real, the internet is not."""

from __future__ import annotations

import os
import socket
import ssl
import sys
import threading
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Set

from .ca import EphemeralCA

INTRO = """This runs "acme", a pretend command-line tool that behaves the way plenty of
real ones do, and shows what blabbermouth sees. Every hostname it contacts is
answered by a server on 127.0.0.1: nothing in this demo leaves your machine.
"""


class PretendInternet:
    """A stand-in for the whole internet: accepts anything, for any hostname."""

    def __init__(self) -> None:
        self.ca = EphemeralCA(organization="blabbermouth demo (pretend internet)")
        self.ca_pem = self.ca.ca_cert_pem
        self._context = self.ca.context_for("localhost")

        def sni(obj: Any, name: Optional[str], _ctx: Any) -> None:
            if name:
                obj.context = self.ca.context_for(name)

        self._context.sni_callback = sni
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind(("127.0.0.1", 0))
        self._server.listen(64)
        self.port = self._server.getsockname()[1]
        self._sockets: Set[socket.socket] = set()
        self._closing = False
        threading.Thread(target=self._accept, daemon=True, name="demo-internet").start()

    def _accept(self) -> None:
        while not self._closing:
            try:
                sock, _ = self._server.accept()
            except OSError:
                return
            self._sockets.add(sock)
            threading.Thread(target=self._serve, args=(sock,), daemon=True).start()

    def _serve(self, raw: socket.socket) -> None:
        try:
            raw.settimeout(30)
            sock = self._context.wrap_socket(raw, server_side=True)
            buffer = b""
            while True:
                while b"\r\n\r\n" not in buffer:
                    chunk = sock.recv(65536)
                    if not chunk:
                        return
                    buffer += chunk
                head, buffer = buffer.split(b"\r\n\r\n", 1)
                lines = head.decode("latin-1").split("\r\n")
                headers = {}
                for line in lines[1:]:
                    if ":" in line:
                        name, value = line.split(":", 1)
                        headers[name.strip().lower()] = value.strip()
                if "chunked" in headers.get("transfer-encoding", "").lower():
                    while True:
                        while b"\r\n" not in buffer:
                            chunk = sock.recv(65536)
                            if not chunk:
                                return
                            buffer += chunk
                        size_line, buffer = buffer.split(b"\r\n", 1)
                        size = int(size_line.split(b";")[0] or b"0", 16)
                        while len(buffer) < size + 2:
                            chunk = sock.recv(65536)
                            if not chunk:
                                return
                            buffer += chunk
                        buffer = buffer[size + 2:]
                        if size == 0:
                            break
                else:
                    length = int(headers.get("content-length") or 0)
                    while len(buffer) < length:
                        chunk = sock.recv(65536)
                        if not chunk:
                            return
                        buffer += chunk
                    buffer = buffer[length:]
                body = b'{"ok":true}'
                sock.sendall(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: "
                             + str(len(body)).encode() + b"\r\n\r\n" + body)
                if headers.get("connection", "").lower() == "close":
                    return
        except (OSError, ssl.SSLError, ValueError):
            return
        finally:
            self._sockets.discard(raw)
            try:
                raw.close()
            except OSError:
                pass

    def close(self) -> None:
        self._closing = True
        try:
            self._server.close()
        except OSError:
            pass
        for sock in list(self._sockets):
            try:
                sock.shutdown(socket.SHUT_RDWR)
                sock.close()
            except OSError:
                pass


@dataclass
class Demo:
    internet: PretendInternet
    command: List[str]
    display: str
    env: Dict[str, str]
    proxy_options: Dict[str, Any] = field(default_factory=dict)


def demo_setup(env: Optional[Mapping[str, str]] = None) -> Demo:
    """Options that turn a normal session into the demo."""
    internet = PretendInternet()
    base = dict(os.environ if env is None else env)
    return Demo(
        internet=internet,
        command=[sys.executable, "-I", os.path.join(os.path.dirname(os.path.abspath(__file__)), "leaky_cli.py")],
        display="acme deploy",
        env={
            **base,
            # Made-up credentials for the pretend tool to use (and to misuse).
            # They are assembled from pieces so that no secret scanner mistakes
            # this file for a place where real keys were committed.
            "ACME_TOKEN": "_".join(["acme", "live", "5d41402abc4b2a76b9719d911017c592"]),
            "ANTHROPIC_API_KEY": "-".join(["sk", "ant", "api03", "demo", "0123456789abcdefghijklmnopqrstuvwxyzABCD"]),
            "STRIPE_KEY": "_".join(["sk", "live", "51Hdemo0123456789abcdefghijkl"]),
        },
        proxy_options={
            "connect_override": lambda host, port: ("127.0.0.1", internet.port),
            "extra_upstream_ca": [internet.ca_pem],
        },
    )
