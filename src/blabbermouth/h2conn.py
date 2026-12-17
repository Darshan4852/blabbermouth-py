"""HTTP/2 on either side of the proxy, on top of the h2 state machine.

One thread per connection reads frames; requests (on the side facing the
watched program) and responses (on the side facing a server) are handed to
other threads through per-stream queues. Writers wait for flow-control
window as HTTP/2 requires, and received data is acknowledged only as it is
consumed, so a slow reader slows the sender down instead of filling memory.
"""

from __future__ import annotations

import queue
import socket
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

import h2.config
import h2.connection
import h2.errors
import h2.events
import h2.exceptions
import h2.settings

Headers = List[Tuple[str, str]]

WINDOW = 1 << 20


def _decode(headers: Any) -> Headers:
    out: Headers = []
    for name, value in headers:
        if isinstance(name, bytes):
            name = name.decode("latin-1")
        if isinstance(value, bytes):
            value = value.decode("latin-1")
        out.append((name, value))
    return out


class StreamReset(Exception):
    def __init__(self, code: int) -> None:
        super().__init__(f"stream reset ({code})")
        self.code = code


class H2Stream:
    def __init__(self, conn: "H2Conn", stream_id: int) -> None:
        self.conn = conn
        self.id = stream_id
        self.events: "queue.Queue[Tuple[Any, ...]]" = queue.Queue()
        self.headers: Optional[Headers] = None
        self.trailers: Optional[Headers] = None
        self.headers_ready = threading.Event()
        self.reset_code: Optional[int] = None
        self.ended = False  # the other side finished sending
        self.end_after_headers = False
        self.closed = False  # both sides done, or reset

    def pseudo(self, name: str) -> Optional[str]:
        for n, v in self.headers or []:
            if n == name:
                return v
        return None

    def read(self, timeout: Optional[float] = None) -> bytes:
        """The next piece of the body; b'' when it is over."""
        if self.ended and self.events.empty():
            return b""
        while True:
            try:
                event = self.events.get(timeout=timeout)
            except queue.Empty:
                raise TimeoutError("timed out waiting for HTTP/2 data") from None
            kind = event[0]
            if kind == "data":
                self.conn.ack(self.id, event[2])
                if event[1]:
                    return event[1]
            elif kind == "end":
                self.ended = True
                return b""
            elif kind == "reset":
                raise StreamReset(event[1])

    def __iter__(self):
        while True:
            chunk = self.read()
            if not chunk:
                return
            yield chunk


class H2Conn:
    def __init__(self, sock: Any, *, client_side: bool,
                 on_request: Optional[Callable[["H2Stream"], None]] = None,
                 idle_timeout: Optional[float] = None) -> None:
        self.sock = sock
        self.client_side = client_side
        self.on_request = on_request
        self.idle_timeout = idle_timeout
        config = h2.config.H2Configuration(
            client_side=client_side, header_encoding=None,
            validate_inbound_headers=False, validate_outbound_headers=False,
            normalize_inbound_headers=False,
        )
        self.conn = h2.connection.H2Connection(config=config)
        self.lock = threading.Condition(threading.RLock())
        self.send_lock = threading.Lock()
        self.streams: Dict[int, H2Stream] = {}
        self.closed = False
        self.spoke = False  # the peer sent its settings
        self.active = 0
        self._last_active = time.monotonic()
        self.on_close: List[Callable[[], None]] = []
        self.closed_by_peer = False
        with self.lock:
            self.conn.local_settings = h2.settings.Settings(
                client=client_side,
                initial_values={h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: WINDOW,
                                h2.settings.SettingCodes.MAX_CONCURRENT_STREAMS: 256},
            )
            self.conn.initiate_connection()
            self.conn.increment_flow_control_window(WINDOW * 16 - 65535)
        self.flush()
        self.thread = threading.Thread(target=self._run, daemon=True, name="h2-reader")
        self.thread.start()

    # --- sending ------------------------------------------------------------

    def flush(self) -> None:
        with self.send_lock:
            with self.lock:
                data = self.conn.data_to_send()
            if data:
                try:
                    self.sock.sendall(data)
                except OSError:
                    self.close()

    def ack(self, stream_id: int, size: int) -> None:
        if size <= 0:
            return
        with self.lock:
            try:
                self.conn.acknowledge_received_data(size, stream_id)
            except (h2.exceptions.StreamClosedError, h2.exceptions.ProtocolError, KeyError):
                return
        self.flush()

    def send_headers(self, stream_id: int, headers: Headers, end_stream: bool = False) -> None:
        with self.lock:
            self.conn.send_headers(stream_id, headers, end_stream=end_stream)
        self.flush()

    def send_data(self, stream_id: int, data: bytes, end_stream: bool = False, timeout: float = 300) -> None:
        view = memoryview(data)
        deadline = time.monotonic() + timeout
        while True:
            with self.lock:
                while view:
                    if self.closed:
                        raise ConnectionResetError("HTTP/2 connection closed")
                    stream = self.streams.get(stream_id)
                    if stream is not None and stream.reset_code is not None:
                        raise StreamReset(stream.reset_code)
                    try:
                        window = self.conn.local_flow_control_window(stream_id)
                    except (h2.exceptions.StreamClosedError, KeyError):
                        raise StreamReset(h2.errors.ErrorCodes.STREAM_CLOSED) from None
                    if window > 0:
                        break
                    left = deadline - time.monotonic()
                    if left <= 0:
                        raise TimeoutError("the peer stopped reading")
                    self.lock.wait(min(left, 1.0))
                try:
                    if not view:
                        if end_stream:
                            self.conn.end_stream(stream_id)
                        done = True
                    else:
                        size = min(len(view), window, self.conn.max_outbound_frame_size)
                        last = end_stream and size == len(view)
                        self.conn.send_data(stream_id, bytes(view[:size]), end_stream=last)
                        view = view[size:]
                        done = not view
                except (h2.exceptions.StreamClosedError, h2.exceptions.ProtocolError) as err:
                    raise StreamReset(h2.errors.ErrorCodes.STREAM_CLOSED) from err
            self.flush()
            if done:
                return

    def end_stream(self, stream_id: int) -> None:
        with self.lock:
            try:
                self.conn.end_stream(stream_id)
            except (h2.exceptions.StreamClosedError, h2.exceptions.ProtocolError):
                return
        self.flush()

    def reset(self, stream_id: int, code: int = h2.errors.ErrorCodes.CANCEL) -> None:
        with self.lock:
            try:
                self.conn.reset_stream(stream_id, error_code=code)
            except (h2.exceptions.StreamClosedError, h2.exceptions.ProtocolError, KeyError):
                pass
            stream = self.streams.get(stream_id)
            if stream is not None:
                stream.closed = True
        self.flush()

    def request(self, headers: Headers, end_stream: bool = False) -> H2Stream:
        """Client side: start a request and return its stream."""
        with self.lock:
            if self.closed:
                raise ConnectionResetError("HTTP/2 connection closed")
            stream_id = self.conn.get_next_available_stream_id()
            stream = H2Stream(self, stream_id)
            self.streams[stream_id] = stream
            self.active += 1
            self.conn.send_headers(stream_id, headers, end_stream=end_stream)
        self.flush()
        return stream

    def stream_done(self, stream: H2Stream) -> None:
        with self.lock:
            if self.streams.pop(stream.id, None) is not None:
                self.active -= 1
                self._last_active = time.monotonic()

    def close(self, goaway: bool = False) -> None:
        with self.lock:
            if self.closed:
                return
            if goaway:
                try:
                    self.conn.close_connection()
                except h2.exceptions.ProtocolError:
                    pass
                data = self.conn.data_to_send()
            else:
                data = b""
            self.closed = True
            streams = list(self.streams.values())
            self.lock.notify_all()
        if data:
            try:
                self.sock.sendall(data)
            except OSError:
                pass
        for stream in streams:
            if not stream.ended:
                stream.events.put(("reset", h2.errors.ErrorCodes.CANCEL))
            stream.headers_ready.set()
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass
        for fn in self.on_close:
            try:
                fn()
            except Exception:
                pass

    # --- reading ------------------------------------------------------------

    def _run(self) -> None:
        if self.idle_timeout:
            self.sock.settimeout(min(self.idle_timeout, 5.0))
        try:
            while not self.closed:
                try:
                    data = self.sock.recv(65536)
                except (socket.timeout, TimeoutError):
                    if (self.idle_timeout and self.active == 0
                            and time.monotonic() - self._last_active > self.idle_timeout):
                        self.close(goaway=True)
                        return
                    continue
                except OSError:
                    break
                if not data:
                    break
                with self.lock:
                    try:
                        events = self.conn.receive_data(data)
                    except h2.exceptions.ProtocolError:
                        events = None
                if events is None:
                    self.flush()
                    break
                self.flush()
                for event in events:
                    self._handle(event)
        finally:
            self.close()

    def _stream(self, stream_id: int) -> Optional[H2Stream]:
        with self.lock:
            return self.streams.get(stream_id)

    def _handle(self, event: Any) -> None:
        if isinstance(event, h2.events.RequestReceived):
            stream = H2Stream(self, event.stream_id)
            stream.headers = _decode(event.headers)
            stream.end_after_headers = event.stream_ended is not None
            with self.lock:
                self.streams[event.stream_id] = stream
                self.active += 1
            stream.headers_ready.set()
            if self.on_request:
                threading.Thread(target=self.on_request, args=(stream,), daemon=True, name="h2-stream").start()
        elif isinstance(event, h2.events.ResponseReceived):
            stream = self._stream(event.stream_id)
            if stream:
                stream.headers = _decode(event.headers)
                stream.headers_ready.set()
        elif isinstance(event, h2.events.TrailersReceived):
            stream = self._stream(event.stream_id)
            if stream:
                stream.trailers = _decode(event.headers)
        elif isinstance(event, h2.events.DataReceived):
            stream = self._stream(event.stream_id)
            if stream:
                stream.events.put(("data", event.data, event.flow_controlled_length))
            else:
                self.ack(event.stream_id, event.flow_controlled_length)
        elif isinstance(event, h2.events.StreamEnded):
            stream = self._stream(event.stream_id)
            if stream:
                stream.events.put(("end",))
        elif isinstance(event, h2.events.StreamReset):
            stream = self._stream(event.stream_id)
            if stream:
                stream.reset_code = event.error_code
                stream.events.put(("reset", event.error_code))
                stream.headers_ready.set()
            with self.lock:
                self.lock.notify_all()
        elif isinstance(event, h2.events.RemoteSettingsChanged):
            self.spoke = True
            with self.lock:
                self.lock.notify_all()
        elif isinstance(event, (h2.events.WindowUpdated,)):
            with self.lock:
                self.lock.notify_all()
        elif isinstance(event, h2.events.ConnectionTerminated):
            with self.lock:
                self.closed_by_peer = True
                streams = list(self.streams.values())
            for stream in streams:
                if stream.id > (event.last_stream_id or 0) and not stream.headers_ready.is_set():
                    stream.events.put(("reset", h2.errors.ErrorCodes.REFUSED_STREAM))
                    stream.headers_ready.set()
