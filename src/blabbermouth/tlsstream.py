"""TLS over a socket, safe to read in one thread while another writes.

An ssl.SSLSocket must not be read and written at the same time from two
threads. blabbermouth relays both directions of a connection at once
(WebSocket, HTTP/2), so TLS is driven here through memory BIOs instead: the
SSL object only ever touches memory, under a lock, and this class moves the
bytes between it and the socket.
"""

from __future__ import annotations

import socket
import ssl
import threading
from typing import Any, Optional


class TlsStream:
    is_tls = True

    def __init__(self, raw: socket.socket, context: ssl.SSLContext, *, server_side: bool,
                 server_hostname: Optional[str] = None, initial: bytes = b"") -> None:
        self.raw = raw
        self.incoming = ssl.MemoryBIO()
        self.outgoing = ssl.MemoryBIO()
        self.obj = context.wrap_bio(self.incoming, self.outgoing, server_side=server_side,
                                    server_hostname=server_hostname)
        if initial:
            self.incoming.write(initial)
        self._lock = threading.Lock()
        self._send_lock = threading.Lock()
        self._recv_lock = threading.Lock()
        self._eof = False
        self.closed = False

    # --- plumbing -----------------------------------------------------------

    def _send_pending(self) -> None:
        """Write out whatever TLS records are waiting. Call with _send_lock."""
        with self._lock:
            data = self.outgoing.read()
        if data:
            self.raw.sendall(data)

    def _feed(self) -> bool:
        data = self.raw.recv(65536)
        with self._lock:
            if data:
                self.incoming.write(data)
            else:
                self._eof = True
                self.incoming.write_eof()
        return bool(data)

    def do_handshake(self) -> None:
        while True:
            error: Optional[BaseException] = None
            done = False
            with self._send_lock:
                with self._lock:
                    try:
                        self.obj.do_handshake()
                        done = True
                    except ssl.SSLWantReadError:
                        pass
                    except ssl.SSLError as err:
                        error = err
                    out = self.outgoing.read()
                if out:
                    try:
                        self.raw.sendall(out)
                    except OSError:
                        if error is None:
                            raise
            if error is not None:
                raise error
            if done:
                return
            if not self._feed():
                with self._lock:
                    try:
                        self.obj.do_handshake()
                    except ssl.SSLError as err:
                        raise err
                raise ssl.SSLEOFError("EOF occurred during the TLS handshake")

    # --- socket-like interface ----------------------------------------------

    def recv(self, n: int = 65536) -> bytes:
        with self._recv_lock:
            while True:
                with self._lock:
                    try:
                        data: Optional[bytes] = self.obj.read(n)
                    except ssl.SSLWantReadError:
                        data = None
                    except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                        data = b""
                    except ssl.SSLError as err:
                        raise ConnectionResetError(str(err)) from err
                    pending = self.outgoing.pending
                if pending:
                    with self._send_lock:
                        self._send_pending()
                if data is not None:
                    return data
                if self._eof:
                    return b""
                self._feed()

    def sendall(self, data: bytes) -> None:
        view = memoryview(data)
        with self._send_lock:
            while view:
                with self._lock:
                    try:
                        written = self.obj.write(view)
                    except ssl.SSLWantReadError:
                        written = 0
                    except ssl.SSLError as err:
                        raise ConnectionResetError(str(err)) from err
                    out = self.outgoing.read()
                if out:
                    self.raw.sendall(out)
                if not written:
                    break
                view = view[written:]

    send = sendall

    def selected_alpn_protocol(self) -> Optional[str]:
        return self.obj.selected_alpn_protocol()

    def version(self) -> Optional[str]:
        return self.obj.version()

    def getpeercert(self, binary_form: bool = False) -> Any:
        return self.obj.getpeercert(binary_form)

    def settimeout(self, value: Optional[float]) -> None:
        self.raw.settimeout(value)

    def gettimeout(self) -> Optional[float]:
        return self.raw.gettimeout()

    def fileno(self) -> int:
        return self.raw.fileno()

    def getpeername(self) -> Any:
        return self.raw.getpeername()

    def getsockname(self) -> Any:
        return self.raw.getsockname()

    def shutdown(self, how: int) -> None:
        try:
            self.raw.shutdown(how)
        except OSError:
            pass

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            self.raw.close()
        except OSError:
            pass
