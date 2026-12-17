"""Runs a command with its network traffic routed through the proxy, then
reports what it sent."""

from __future__ import annotations

import os
import re
import signal
import subprocess
import sys
import threading
import time
import traceback
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, TextIO

from . import __version__
from .ca import EphemeralCA
from .env import CaFiles, build_child_env, trusted_roots, write_ca_files
from .homes import configured_homes
from .procs import ProcessResolver
from .proxy import BlabProxy
from .report import Aggregator, plural, render_line, render_terminal
from .scan import Scanner
from .store import load_untrusting, public_record, remember_untrusting, save_run
from .tripwires import collect_tripwires
from .upstream import upstream_from_env


@dataclass
class Session:
    proxy: BlabProxy
    aggregator: Aggregator
    scanner: Scanner
    wires: List[Any]
    resolver: ProcessResolver
    files: Optional[CaFiles]
    child_env: Dict[str, str]
    intercept: bool
    upstream_proxy: Optional[str]
    upstream_errors: List[str]
    started_at: float = field(default_factory=time.time)
    internal_errors: int = 0

    def stop(self) -> None:
        self.proxy.close()
        if self.files:
            self.files.cleanup()


def _iso(seconds: float) -> str:
    when = datetime.fromtimestamp(seconds, timezone.utc)
    return when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond // 1000:03d}Z"


def start_session(options: Optional[Dict[str, Any]] = None) -> Session:
    """Start the proxy and everything around it. Used by both ``run`` and ``proxy``."""
    options = options or {}
    env = dict(options.get("env") or os.environ)
    wires = collect_tripwires(
        cwd=options.get("cwd") or os.getcwd(),
        env=env,
        watch=options.get("watch") or [],
        identity=options.get("identity", True) is not False,
        device=options.get("device", True) is not False,
        secrets=options.get("secrets", True) is not False,
    )
    scanner = Scanner(wires, homes={"configured": configured_homes(env), "trust": options.get("trust") or []})
    intercept = options.get("intercept", True) is not False
    h2 = options.get("h2", True) is not False
    # Offer HTTP/2 to the watched program unless --no-h2 says not to.
    ca = EphemeralCA(alpn=("h2", "http/1.1") if h2 else ("http/1.1",)) if intercept else None
    roots = trusted_roots(env)
    proxy_options = options.get("proxy_options") or {}
    # The proxy this machine already goes through, if any: the command's own
    # proxy variables are about to point at us, so we take that one over.
    upstream = upstream_from_env(env, options.get("upstream_proxy"))

    proxy = BlabProxy(
        ca=ca,
        scanner=scanner,
        intercept=intercept,
        h2=h2,
        insecure=bool(options.get("insecure")),
        trusted_roots=roots,
        upstream_ca=proxy_options.get("extra_upstream_ca"),
        connect_override=proxy_options.get("connect_override"),
        upstream=upstream,
        passthrough=options.get("passthrough") or [],
        keep_bodies=options.get("keep_bodies") or 0,
        policy={"redact": bool(options.get("redact")), "block": bool(options.get("block")),
                "allow": options.get("allow") or None, "deny": options.get("deny") or None},
    )
    # Totals are kept as requests finish, so they never depend on how many
    # requests are still held in memory.
    aggregator = Aggregator()
    session_box: Dict[str, Session] = {}

    def on_record(record: Dict[str, Any]) -> None:
        try:
            aggregator.add(record)
        except Exception:
            if "s" in session_box:
                session_box["s"].internal_errors += 1

    proxy.on("record", on_record)
    proxy.listen(options.get("port") or 0)
    # Pointed at ourselves (HTTPS_PROXY exported for `blabbermouth proxy` in
    # the same shell, say): that would be a loop, not a way out.
    if upstream:
        def is_self(p: Any) -> bool:
            return bool(p) and p.port == proxy.port and bool(re.match(r"^(127\.0\.0\.1|localhost|::1)$", p.host, re.I))

        if is_self(upstream.https):
            upstream.https = None
        if is_self(upstream.http):
            upstream.http = None
    chosen = upstream and (upstream.https or upstream.http)
    upstream_proxy = chosen.shown if chosen else None

    resolver = ProcessResolver(proxy_port=proxy.port or 0, path_env=env.get("PATH"))
    untrusting = {} if options.get("save") is False else load_untrusting(env)
    proxy.resolve_client = resolver.lookup

    def should_bypass(client: Any, host: str) -> Optional[str]:
        if not client:
            return None
        # Go programs on macOS verify through the system keychain and ignore
        # the CA variables, so decrypting would only break them.
        if sys.platform == "darwin" and client.get("go"):
            return f"{client['name']} is a Go program, which on macOS ignores CA environment variables"
        # A program that refused our certificate for this host on an earlier run.
        exe = client.get("exe")
        if exe and host in (untrusting.get(exe) or []):
            return (f"{client['name']} does not accept the interception certificate for this host "
                    "(remembered from an earlier run)")
        return None

    proxy.should_bypass_client = should_bypass

    def on_rejected(event: Dict[str, Any]) -> None:
        client = event.get("client")
        if event.get("learned") and client and client.get("exe") and options.get("save") is not False:
            remember_untrusting(client["exe"], event["host"], env)

    proxy.on("rejected", on_rejected)

    files = write_ca_files(ca.ca_cert_pem, env=env, roots=roots) if ca else None
    child_env = build_child_env(env, proxy_url=proxy.url or "", ca_path=files.ca_path if files else None,
                                bundle_path=files.bundle_path if files else None, intercept=intercept)
    session = Session(proxy=proxy, aggregator=aggregator, scanner=scanner, wires=wires, resolver=resolver,
                      files=files, child_env=child_env, intercept=intercept, upstream_proxy=upstream_proxy,
                      upstream_errors=list(upstream.errors) if upstream else [])
    session_box["s"] = session
    return session


def summarize_session(session: Session, info: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return session.aggregator.result({
        "version": __version__,
        "startedAt": _iso(session.started_at),
        "durationMs": int((time.time() - session.started_at) * 1000),
        "tripwires": len(session.wires),
        "intercepting": session.intercept,
        "recordsKept": len(session.proxy.records),
        "recordsDropped": session.proxy.dropped_records,
        "internalErrors": session.internal_errors + session.proxy.internal_errors,
        "upstreamProxy": session.upstream_proxy,
        **(info or {}),
    })


def install_safety_net(session: Session, stderr: TextIO) -> Callable[[], None]:
    """While a command is being watched, its network goes through this process.
    An unexpected error in a worker thread must not take the session down; it
    is counted, mentioned once, and survived. The report says how many."""
    previous = threading.excepthook

    def hook(args: Any) -> None:
        session.internal_errors += 1
        if session.internal_errors == 1:
            text = "".join(traceback.format_exception_only(args.exc_type, args.exc_value)).strip()
            stderr.write(f"blabbermouth: internal error (carrying on; please report it): {text}\n")

    def on_proxy_error(err: Any) -> None:
        if session.proxy.internal_errors == 1 and session.internal_errors == 0:
            stderr.write(f"blabbermouth: internal error (carrying on; please report it): {err!r}\n")

    threading.excepthook = hook
    session.proxy.on("internal-error", on_proxy_error)

    def remove() -> None:
        threading.excepthook = previous

    return remove


def settle(proxy: BlabProxy, max_seconds: float = 1.5) -> None:
    """Give exchanges that are finishing a moment to finish, so the report is
    not missing the last response of a command that exited right after
    reading it."""
    deadline = time.time() + max_seconds
    while proxy._open_records and time.time() < deadline:
        time.sleep(0.02)


def _color_for(stream: TextIO) -> bool:
    if os.environ.get("FORCE_COLOR"):
        return os.environ["FORCE_COLOR"] != "0"
    return bool(getattr(stream, "isatty", lambda: False)()) and not os.environ.get("NO_COLOR")


def _columns(stream: TextIO) -> int:
    try:
        return os.get_terminal_size(stream.fileno()).columns
    except (OSError, AttributeError, ValueError):
        return 100


@dataclass
class RunResult:
    exit_code: int
    summary: Optional[Dict[str, Any]]
    records: List[Dict[str, Any]]


def run_command(command: Sequence[str], options: Optional[Dict[str, Any]] = None,
                stderr: Optional[TextIO] = None) -> RunResult:
    options = options or {}
    stderr = stderr or sys.stderr
    color = options["color"] if options.get("color") is not None else _color_for(stderr)

    def say(text: str) -> None:
        if not options.get("quiet"):
            stderr.write(f"{text}\n")
            stderr.flush()

    session = start_session(options)
    proxy = session.proxy
    remove_safety_net = install_safety_net(session, stderr)
    # The command line is printed and saved, so it goes through the same
    # masking as everything else that is kept.
    display = options.get("display") or session.scanner.mask_command(list(command))

    if options.get("live"):
        def live(record: Dict[str, Any]) -> None:
            try:
                stderr.write(f"{render_line(record, color=color)}\n")
                stderr.flush()
            except Exception:
                session.internal_errors += 1

        proxy.on("record", live)
    if options.get("on_session"):
        options["on_session"](session)

    for problem in session.upstream_errors:
        say(f"blabbermouth: not using the proxy in the environment: {problem}; connecting directly")
    mode = ", ".join(x for x in [
        "redacting" if options.get("redact") else "",
        "blocking leaks" if options.get("block") else "",
        "not decrypting" if not session.intercept else "",
        f"out through {session.upstream_proxy}" if session.upstream_proxy else "",
    ] if x)
    dim, reset = ("\x1b[2m", "\x1b[0m") if color else ("", "")
    say(f"{dim}blabbermouth: watching {display} ({plural(len(session.wires), 'tripwire')} armed"
        f"{'; ' + mode if mode else ''}){reset}")

    code: Optional[int] = None
    signal_name: Optional[str] = None
    error: Optional[BaseException] = None
    try:
        child = subprocess.Popen(list(command), env=session.child_env, shell=False)
    except BaseException as err:  # noqa: BLE001
        child = None
        error = err

    if child is not None:
        session.resolver.root_pid = child.pid
        # Ctrl-C reaches the child directly (same terminal). We only need to
        # stay alive long enough to report; signals sent to us alone are
        # passed on.
        previous: Dict[int, Any] = {}
        in_main = threading.current_thread() is threading.main_thread()

        def forward(signum: int, _frame: Any) -> None:
            if signum == signal.SIGINT and sys.stdin is not None and sys.stdin.isatty():
                return
            try:
                child.send_signal(signum)
            except OSError:
                pass

        if in_main:
            for name in ("SIGINT", "SIGTERM", "SIGHUP"):
                sig = getattr(signal, name, None)
                if sig is not None:
                    try:
                        previous[sig] = signal.signal(sig, forward)
                    except (OSError, ValueError):
                        pass
        try:
            while True:
                try:
                    returncode = child.wait()
                    break
                except KeyboardInterrupt:
                    continue
        finally:
            for sig, handler in previous.items():
                try:
                    signal.signal(sig, handler)
                except (OSError, ValueError):
                    pass
        if returncode < 0:
            try:
                signal_name = signal.Signals(-returncode).name
            except ValueError:
                signal_name = f"SIG{-returncode}"
        else:
            code = returncode

    if error is not None:
        remove_safety_net()
        session.stop()
        missing = isinstance(error, FileNotFoundError)
        reason = f"command not found: {command[0]}" if missing else f"could not start {command[0]}: {error}"
        stderr.write(f"blabbermouth: {reason}\n")
        return RunResult(127 if missing else 126, None, [])

    settle(proxy)
    proxy.flush()
    summary = summarize_session(session, {"command": display, "exitCode": code, "signal": signal_name})
    records = [public_record(r) for r in proxy.records]

    if not options.get("quiet"):
        stderr.write(f"{render_terminal(summary, color=color, width=_columns(stderr))}\n")
        stderr.flush()
    if options.get("save") is not False:
        try:
            save_run(summary, proxy.records, options.get("env"))
        except Exception:
            pass  # a read-only home directory should not fail the run
    if options.get("on_finish"):
        options["on_finish"](summary, records, session)
    session.stop()
    remove_safety_net()

    if code is not None:
        exit_code = code
    elif signal_name:
        try:
            exit_code = 128 + int(getattr(signal, signal_name))
        except (AttributeError, TypeError, ValueError):
            exit_code = 128
    else:
        exit_code = 1
    if options.get("fail_on_leak") and any(l["active"] and l["severity"] != "low" for l in summary["leaks"]):
        exit_code = exit_code or 3
    return RunResult(exit_code, summary, records)
