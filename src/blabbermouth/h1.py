"""Just enough HTTP/1.1 to sit in the middle of a connection.

blabbermouth reads requests from the program it watches and writes them on to
the real server byte for byte as far as it can: header names keep the
spelling the client used, and bodies are passed on as they arrive. The
standard library's HTTP modules normalise too much for that, so this module
reads and writes the wire format itself.
"""

from __future__ import annotations

import socket
import ssl
import time
from typing import Iterator, List, Optional, Tuple

Headers = List[Tuple[str, str]]

MAX_HEAD = 64 * 1024


class ProtocolError(Exception):
    pass


class Closed(Exception):
    """The other side went away before a whole message arrived."""


class Reader:
    """A buffered reader over a socket.

    On a plain socket the head of a message is read with MSG_PEEK first, so
    that nothing past it is taken off the socket: after a CONNECT request the
    bytes that follow (a TLS ClientHello, say) are still there for the next
    owner of the socket.
    """

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.buf = b""
        self.peekable = not isinstance(sock, ssl.SSLSocket) and not getattr(sock, "is_tls", False)

    def _recv(self, n: int = 65536) -> bytes:
        try:
            return self.sock.recv(n)
        except (socket.timeout, TimeoutError):
            raise
        except (ConnectionError, ssl.SSLError, OSError):
            return b""

    def read_head(self, limit: int = MAX_HEAD) -> Optional[bytes]:
        """The bytes of one message head, without the blank line. None at a
        clean end of the connection before any byte of a new message."""
        if not self.buf and self.peekable:
            seen = 0
            started = None
            while True:
                try:
                    data = self.sock.recv(limit + 4, socket.MSG_PEEK)
                except (socket.timeout, TimeoutError):
                    if seen:
                        raise
                    return None
                except (ConnectionError, OSError):
                    data = b""
                if not data:
                    if seen:
                        raise Closed("connection closed in the middle of a message head")
                    return None
                # Tolerate stray CRLFs between messages.
                start = 0
                while data[start:start + 2] == b"\r\n":
                    start += 2
                end = data.find(b"\r\n\r\n", start)
                if end >= 0:
                    self.sock.recv(end + 4)  # exactly the head, no further
                    return data[start:end]
                if len(data) > limit:
                    raise ProtocolError("message head too large")
                if len(data) == seen:
                    # A peeked socket stays readable, so wait by sleeping.
                    started = started or time.monotonic()
                    if time.monotonic() - started > 60:
                        raise Closed("the message head never finished")
                    time.sleep(0.005)
                else:
                    started = None
                seen = len(data)
        while True:
            while self.buf.startswith(b"\r\n"):
                self.buf = self.buf[2:]
            end = self.buf.find(b"\r\n\r\n")
            if end >= 0:
                head = self.buf[:end]
                self.buf = self.buf[end + 4:]
                return head
            if len(self.buf) > limit:
                raise ProtocolError("message head too large")
            data = self._recv()
            if not data:
                if self.buf:
                    raise Closed("connection closed in the middle of a message head")
                return None
            self.buf += data

    def read_some(self, n: int = 65536) -> bytes:
        if self.buf:
            out, self.buf = self.buf[:n], self.buf[n:]
            return out
        return self._recv(n)

    def read_exact(self, n: int) -> bytes:
        parts = []
        while n > 0:
            chunk = self.read_some(min(n, 65536))
            if not chunk:
                raise Closed("connection closed in the middle of a body")
            parts.append(chunk)
            n -= len(chunk)
        return b"".join(parts)

    def readline(self, limit: int = 8192) -> bytes:
        while True:
            end = self.buf.find(b"\r\n")
            if end >= 0:
                line = self.buf[:end]
                self.buf = self.buf[end + 2:]
                return line
            if len(self.buf) > limit:
                raise ProtocolError("line too long")
            data = self._recv()
            if not data:
                raise Closed("connection closed in the middle of a line")
            self.buf += data


def parse_headers(lines: List[bytes]) -> Headers:
    headers: Headers = []
    for raw in lines:
        if not raw:
            continue
        if raw[:1] in (b" ", b"\t") and headers:  # obsolete line folding
            name, value = headers[-1]
            headers[-1] = (name, value + " " + raw.strip().decode("latin-1"))
            continue
        name, sep, value = raw.partition(b":")
        if not sep or not name or name != name.strip():
            raise ProtocolError("malformed header line")
        headers.append((name.decode("latin-1"), value.strip().decode("latin-1")))
    return headers


def parse_request_head(head: bytes) -> Tuple[str, str, str, Headers]:
    lines = head.split(b"\r\n")
    parts = lines[0].decode("latin-1").split(" ")
    if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
        raise ProtocolError("malformed request line")
    method, target, version = parts
    if not method.isalpha() or not method.isupper():
        raise ProtocolError("malformed method")
    return method, target, version[5:], parse_headers(lines[1:])


def parse_response_head(head: bytes) -> Tuple[str, int, str, Headers]:
    lines = head.split(b"\r\n")
    line = lines[0].decode("latin-1")
    version, _, rest = line.partition(" ")
    code, _, reason = rest.partition(" ")
    if not version.startswith("HTTP/1.") or len(code) != 3 or not code.isdigit():
        raise ProtocolError("malformed status line")
    return version[5:], int(code), reason, parse_headers(lines[1:])


def get_header(headers: Headers, name: str) -> Optional[str]:
    name = name.lower()
    for n, v in headers:
        if n.lower() == name:
            return v
    return None


def get_all(headers: Headers, name: str) -> List[str]:
    name = name.lower()
    return [v for n, v in headers if n.lower() == name]


def set_header(headers: Headers, name: str, value: str) -> Headers:
    out = [(n, v) for n, v in headers if n.lower() != name.lower()]
    out.append((name, value))
    return out


def connection_tokens(headers: Headers) -> List[str]:
    tokens: List[str] = []
    for value in get_all(headers, "connection"):
        tokens.extend(t.strip().lower() for t in value.split(",") if t.strip())
    return tokens


class Body:
    """The body of one message, read as it arrives.

    kind is 'none', 'length', 'chunked' or 'close' (until the connection
    ends). After the last chunk, `trailers` holds any trailer fields.
    """

    def __init__(self, reader: Reader, kind: str, length: int = 0) -> None:
        self.reader = reader
        self.kind = kind
        self.remaining = length
        self.done = kind == "none" or (kind == "length" and length == 0)
        self.trailers: Headers = []
        self._chunk_left = 0

    def read(self, n: int = 65536) -> bytes:
        """The next piece of the body; b'' once it is over."""
        if self.done:
            return b""
        if self.kind == "length":
            chunk = self.reader.read_some(min(n, self.remaining))
            if not chunk:
                raise Closed("connection closed in the middle of a body")
            self.remaining -= len(chunk)
            if self.remaining == 0:
                self.done = True
            return chunk
        if self.kind == "close":
            chunk = self.reader.read_some(n)
            if not chunk:
                self.done = True
            return chunk
        # chunked
        while self._chunk_left == 0:
            line = self.reader.readline()
            size_text = line.split(b";", 1)[0].strip()
            try:
                size = int(size_text, 16)
            except ValueError:
                raise ProtocolError("bad chunk size") from None
            if size == 0:
                lines = []
                while True:
                    trailer = self.reader.readline()
                    if not trailer:
                        break
                    lines.append(trailer)
                self.trailers = parse_headers(lines)
                self.done = True
                return b""
            self._chunk_left = size
        chunk = self.reader.read_some(min(n, self._chunk_left))
        if not chunk:
            raise Closed("connection closed in the middle of a chunk")
        self._chunk_left -= len(chunk)
        if self._chunk_left == 0:
            if self.reader.read_exact(2) != b"\r\n":
                raise ProtocolError("bad chunk ending")
        return chunk

    def __iter__(self) -> Iterator[bytes]:
        while True:
            chunk = self.read()
            if not chunk:
                return
            yield chunk

    def drain(self) -> None:
        for _ in self:
            pass


def request_body(reader: Reader, headers: Headers) -> Body:
    te = (get_header(headers, "transfer-encoding") or "").lower()
    if te:
        if te.split(",")[-1].strip() != "chunked":
            raise ProtocolError("unsupported transfer-encoding")
        return Body(reader, "chunked")
    length = get_header(headers, "content-length")
    if length is None:
        return Body(reader, "none")
    if not length.strip().isdigit():
        raise ProtocolError("bad content-length")
    return Body(reader, "length", int(length))


def response_body(reader: Reader, headers: Headers, method: str, status: int) -> Body:
    if method == "HEAD" or status in (204, 304) or 100 <= status < 200:
        return Body(reader, "none")
    te = (get_header(headers, "transfer-encoding") or "").lower()
    if te and te.split(",")[-1].strip() == "chunked":
        return Body(reader, "chunked")
    length = get_header(headers, "content-length")
    if length is not None and length.strip().isdigit():
        return Body(reader, "length", int(length))
    return Body(reader, "close")


def encode_head(first_line: str, headers: Headers) -> bytes:
    out = [first_line]
    for name, value in headers:
        out.append(f"{name}: {value}")
    return ("\r\n".join(out) + "\r\n\r\n").encode("latin-1", "replace")


def encode_chunk(data: bytes) -> bytes:
    return b"%x\r\n%s\r\n" % (len(data), data)


def encode_last_chunk(trailers: Optional[Headers] = None) -> bytes:
    out = b"0\r\n"
    for name, value in trailers or []:
        out += f"{name}: {value}\r\n".encode("latin-1", "replace")
    return out + b"\r\n"


REASONS = {
    200: "OK", 400: "Bad Request", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed",
    500: "Internal Server Error", 502: "Bad Gateway", 503: "Service Unavailable", 508: "Loop Detected",
}
