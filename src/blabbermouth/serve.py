"""``blabbermouth proxy``: run only the proxy, for programs you start yourself
(an editor, a long-lived shell, something launched by another tool)."""

from __future__ import annotations

import os
import signal
import threading
from typing import Any, Callable, Dict, TextIO

from .report import plural, render_line, render_terminal
from .run import install_safety_net, settle, start_session, summarize_session, _columns, _color_for
from .store import public_record, save_run


def quote(value: Any) -> str:
    return "'" + str(value).replace("'", "'\\''") + "'"


def serve_proxy(settings: Dict[str, Any], options: Dict[str, Any], stdout: TextIO, stderr: TextIO,
                write_outputs: Callable[..., None]) -> int:
    session = start_session(settings)
    proxy = session.proxy
    remove_safety_net = install_safety_net(session, stderr)
    color = _color_for(stderr) and settings.get("color") is not False

    # Everything the wrapper would have set, as a file to source.
    exports_text = "\n".join(f"export {name}={quote(value)}" for name, value in session.child_env.items()
                             if os.environ.get(name) != value)
    env_file = None
    if session.files:
        env_file = os.path.join(session.files.dir, "env.sh")
        fd = os.open(env_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(exports_text + "\n")

    ui = None
    if options.get("ui"):
        from .ui import start_ui

        ui = start_ui(session, command="blabbermouth proxy")
        if not os.environ.get("BLABBERMOUTH_NO_OPEN"):
            ui.open()

    lines = [
        "",
        f"  blabbermouth proxy is listening on {proxy.url}  ({plural(len(session.wires), 'tripwire')} armed)",
        f"  It reaches the internet through {session.upstream_proxy}." if session.upstream_proxy else None,
        *[f"  Not using the proxy in the environment ({p}); connecting directly." for p in session.upstream_errors],
        "",
        "  In the shell that will start the program you want to watch:",
        "",
        f"      source {quote(env_file)}" if env_file else f"      export HTTPS_PROXY={proxy.url} HTTP_PROXY={proxy.url}",
        "",
        f"  Live dashboard: {ui.url}" if ui else None,
        "  Press Ctrl-C here to stop and see the report.",
        "",
        "",
    ]
    stderr.write("\n".join(line for line in lines if line is not None))
    stderr.flush()

    if not settings.get("quiet"):
        def live(record: Dict[str, Any]) -> None:
            try:
                stderr.write(f"{render_line(record, color=color)}\n")
                stderr.flush()
            except Exception:
                session.internal_errors += 1

        proxy.on("record", live)

    stop = threading.Event()
    previous = {}
    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous[sig] = signal.signal(sig, lambda *_: stop.set())
    try:
        while not stop.is_set():
            stop.wait(0.25)
    except KeyboardInterrupt:
        pass
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)

    settle(proxy, 0.2)
    proxy.flush()
    summary = summarize_session(session, {"command": "blabbermouth proxy", "exitCode": None})
    records = [public_record(r) for r in proxy.records]
    if not settings.get("quiet"):
        stderr.write(f"\n{render_terminal(summary, color=color, width=_columns(stderr))}\n")
    if settings.get("save") is not False:
        try:
            save_run(summary, proxy.records)
        except Exception:
            pass  # not being able to save is not a failure
    write_outputs(options, summary, records, stdout)
    if ui:
        ui.close()
    session.stop()
    remove_safety_net()
    return 3 if settings.get("fail_on_leak") and any(
        l["active"] and l["severity"] != "low" for l in summary["leaks"]) else 0
