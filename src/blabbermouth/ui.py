"""The live dashboard: a page on 127.0.0.1 that updates as requests go by.

It is reachable only from this machine, only under a random path, and only
when asked for by its literal address, so another site open in the browser
cannot find it or read it. Deleting a saved run also takes a header that a
page on another site cannot send.

Without a session it only shows the runs saved on this computer."""

from __future__ import annotations

import json
import os
import queue
import secrets
import signal
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Mapping, Optional, Set
from urllib.parse import parse_qs, urlsplit

from . import __version__
from .page import render_page
from .store import delete_runs, list_runs, load_run, public_record

CSP = ("default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; "
       "base-uri 'none'; form-action 'none'")


class Ui:
    def __init__(self, session: Any = None, *, command: str = "", port: int = 0,
                 env: Optional[Mapping[str, str]] = None) -> None:
        self.session = session
        self.command = command
        self.env = env
        self.token = secrets.token_hex(12)
        self._clients: Set["queue.Queue[Optional[str]]"] = set()
        self._dirty: Dict[int, Dict[str, Any]] = {}
        self._lock = threading.Lock()
        self._final: Optional[Dict[str, Any]] = None
        self._timer: Optional[threading.Timer] = None
        self._closed = threading.Event()
        if session is not None:
            session.proxy.on("start", self._schedule)
            session.proxy.on("record", self._schedule)

        ui = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            server_version = "blabbermouth"
            sys_version = ""

            def log_message(self, *args: Any) -> None:  # quiet
                pass

            def _send(self, status: int, body: bytes, headers: Dict[str, str]) -> None:
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _json(self, status: int, value: Any) -> None:
                self._send(status, json.dumps(value).encode(), {"content-type": "application/json",
                                                                "cache-control": "no-store",
                                                                "x-content-type-options": "nosniff"})

            def _refuse(self, status: int, text: str) -> None:
                self._send(status, f"{text}\n".encode(), {"content-type": "text/plain", "cache-control": "no-store"})

            def _route(self) -> Optional[str]:
                port = self.server.server_address[1]
                if self.headers.get("host") not in (f"127.0.0.1:{port}", f"localhost:{port}") or \
                        not self.path.startswith(f"/{ui.token}/"):
                    self._send(404, b"not found\n", {"content-type": "text/plain"})
                    return None
                return self.path[len(ui.token) + 2:].split("?")[0]

            def do_GET(self) -> None:  # noqa: N802
                route = self._route()
                if route is None:
                    return
                if route == "":
                    page = render_page(ui.current_summary(), ui.current_records(), live=ui.session is not None,
                                       server=True, version=__version__)
                    self._send(200, page.encode("utf-8"), {
                        "content-type": "text/html; charset=utf-8", "cache-control": "no-store",
                        "content-security-policy": CSP, "x-content-type-options": "nosniff",
                        "referrer-policy": "no-referrer"})
                    return
                if route == "runs":
                    self._json(200, list_runs(ui.env))
                    return
                if route == "run":
                    run_id = (parse_qs(urlsplit(self.path).query).get("id") or [""])[0]
                    try:
                        run = load_run(run_id, ui.env)
                    except Exception:
                        self._refuse(500, "the file is damaged")
                        return
                    if run:
                        self._json(200, {"summary": run["summary"], "records": run["records"]})
                    else:
                        self._refuse(404, "there is no such saved run")
                    return
                if route == "events" and ui.session is not None:
                    self._events()
                    return
                if route == "delete":
                    self._refuse(403, "refused")
                    return
                self._send(404, b"not found\n", {"content-type": "text/plain"})

            def do_POST(self) -> None:  # noqa: N802
                route = self._route()
                if route is None:
                    return
                if route != "delete":
                    self._send(404, b"not found\n", {"content-type": "text/plain"})
                    return
                origin = self.headers.get("origin")
                same_origin = not origin or origin == f"http://{self.headers.get('host')}"
                if self.headers.get("x-blabbermouth") != "delete" or not same_origin:
                    self._refuse(403, "refused")
                    return
                try:
                    length = int(self.headers.get("content-length") or 0)
                except ValueError:
                    length = 0
                if length > 1000:
                    self._refuse(400, "bad request")
                    return
                try:
                    data = json.loads(self.rfile.read(length).decode("utf-8") or "null")
                    run_id = data.get("id") if isinstance(data, dict) else None
                except (ValueError, UnicodeDecodeError):
                    self._refuse(400, "bad request")
                    return
                try:
                    deleted = delete_runs(run_id, ui.env) if isinstance(run_id, str) else 0
                except OSError as err:
                    self._refuse(500, f"the file could not be deleted: {err.strerror or err}")
                    return
                if not deleted and run_id != "all":
                    self._refuse(404, "there is no such saved run")
                    return
                self._json(200, {"deleted": deleted})

            def do_OPTIONS(self) -> None:  # noqa: N802
                # No cross-origin preflight is ever allowed.
                self._refuse(403, "refused")

            def do_HEAD(self) -> None:  # noqa: N802
                self._send(405, b"", {})

            def _events(self) -> None:
                self.send_response(200)
                self.send_header("content-type", "text/event-stream")
                self.send_header("cache-control", "no-store")
                self.send_header("connection", "keep-alive")
                self.end_headers()
                self.close_connection = True
                inbox: "queue.Queue[Optional[str]]" = queue.Queue()
                first = json.dumps({"summary": ui.current_summary(), "running": ui._final is None,
                                    "records": ui.current_records()})
                try:
                    self.wfile.write(f"event: update\ndata: {first}\n\n".encode("utf-8"))
                    self.wfile.flush()
                    with ui._lock:
                        ui._clients.add(inbox)
                    while True:
                        try:
                            item = inbox.get(timeout=15)
                        except queue.Empty:
                            item = ": keep-alive\n\n"
                        if item is None:
                            return
                        self.wfile.write(item.encode("utf-8"))
                        self.wfile.flush()
                except OSError:
                    return
                finally:
                    with ui._lock:
                        ui._clients.discard(inbox)

        class Server(ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = True

            def handle_error(self, request: Any, client_address: Any) -> None:
                # A browser that closes a tab or cancels a request mid-answer
                # is normal; the default prints a traceback into the terminal.
                err = sys.exc_info()[1]
                if isinstance(err, OSError):
                    return
                sys.stderr.write(f"blabbermouth: dashboard error (carrying on): {err!r}\n")

        self._server = Server(("127.0.0.1", port), Handler)
        self.port = self._server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/{self.token}/"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True, name="blab-ui")
        self._thread.start()

    # --- data ---------------------------------------------------------------

    def current_summary(self) -> Optional[Dict[str, Any]]:
        if self._final is not None:
            return self._final
        s = self.session
        if s is None:
            return None
        from .run import summarize_session

        return summarize_session(s, {"command": self.command})

    def current_records(self) -> List[Dict[str, Any]]:
        return [public_record(r) for r in list(self.session.proxy.records)] if self.session is not None else []

    def _schedule(self, record: Optional[Dict[str, Any]] = None) -> None:
        with self._lock:
            if record is not None:
                self._dirty[record["id"]] = record
            if self._timer is None:
                self._timer = threading.Timer(0.15, self._push)
                self._timer.daemon = True
                self._timer.start()

    def _push(self) -> None:
        with self._lock:
            self._timer = None
            dirty = list(self._dirty.values())
            self._dirty.clear()
            clients = list(self._clients)
        if not clients:
            return
        try:
            payload = json.dumps({"summary": self.current_summary(), "running": self._final is None,
                                  "records": [public_record(r) for r in dirty]})
        except Exception:
            return
        for inbox in clients:
            inbox.put(f"event: update\ndata: {payload}\n\n")

    # --- control ------------------------------------------------------------

    def open(self) -> None:
        if sys.platform == "darwin":
            args = ["open", self.url]
        elif sys.platform == "win32":
            args = ["cmd", "/c", "start", "", self.url]
        else:
            args = ["xdg-open", self.url]
        try:
            subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True)
        except OSError:
            pass  # no browser to open; the URL was printed

    def finish(self, summary: Dict[str, Any]) -> None:
        self._final = summary
        self._schedule()

    def until_closed(self) -> None:
        """Block until Ctrl-C or SIGTERM, then close."""
        stop = threading.Event()
        previous = {}
        if threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGINT, signal.SIGTERM):
                previous[sig] = signal.signal(sig, lambda *_: stop.set())
        try:
            while not stop.is_set() and not self._closed.is_set():
                stop.wait(0.2)
        except KeyboardInterrupt:
            pass
        finally:
            for sig, handler in previous.items():
                signal.signal(sig, handler)
        self.close()

    def close(self) -> None:
        if self._closed.is_set():
            return
        self._closed.set()
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
            clients = list(self._clients)
        for inbox in clients:
            inbox.put(None)
        self._server.shutdown()
        self._server.server_close()


def start_ui(session: Any = None, *, command: str = "", port: int = 0,
             env: Optional[Mapping[str, str]] = None) -> Ui:
    return Ui(session, command=command, port=port, env=env)
