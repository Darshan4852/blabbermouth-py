"""The ``blabbermouth`` command."""

from __future__ import annotations

import errno
import json
import os
import re
import sys
import traceback
from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence, TextIO, Tuple

from . import __version__

HELP = f"""blabbermouth {__version__}
See everything a command sends to the internet, and catch it leaking your
email, your keys or your device ID.

Usage
  blabbermouth [options] -- <command> [args...]
  blabbermouth demo                                   watch a deliberately leaky pretend tool (stays on 127.0.0.1)
  blabbermouth last [--json <file>] [--html <file>]   show the previous report again
  blabbermouth runs                                   list the saved reports
  blabbermouth dashboard                              read the saved reports in the browser
  blabbermouth delete <number> | all                  delete saved reports (asks first; --yes does not)
  blabbermouth tripwires                              list what is being watched for
  blabbermouth forget                                 retry decrypting programs that refused it before
  blabbermouth proxy [options]                        run only the proxy, for apps you start yourself

Stop leaks
  --redact               replace your email, name, hostname and device IDs before they leave
  --block                refuse requests that would leak personal data or a secret
  --allow <hosts>        only these hosts may be contacted (comma-separated, *.example.com)
  --deny <hosts>         never contact these hosts
  --trust <hosts>        secrets may be sent to these hosts (a gateway or mirror you use)

What to watch
  --watch <text>         also watch for this exact text (repeatable)
  --no-identity          do not watch for your email, name, username, hostname, repo
  --no-device            do not watch for hardware and MAC identifiers
  --no-secrets           do not watch for secrets from the environment and credential files
  --passthrough <hosts>  never decrypt traffic to these hosts
  --no-intercept         decrypt nothing: only report who was contacted and how much

Output
  --live                 print each request as it happens
  --ui                   live dashboard in the browser
  --json <file>          write the report as JSON ("-" for stdout)
  --html <file>          write a self-contained HTML report
  --har <file>           write a HAR file (values masked, no bodies)
  --quiet                no banner and no report
  --fail-on-leak         exit with status 3 if personal data or a secret leaked
  --no-save              do not keep this run in ~/.blabbermouth

Other
  --no-h2                offer only HTTP/1.1 to the command
  --insecure             do not verify the certificates of the servers contacted
  --port <n>             proxy port (default: a free one)
  --upstream-proxy <url> reach the internet through this HTTP proxy (default: HTTPS_PROXY,
                         HTTP_PROXY or ALL_PROXY from your environment, minus NO_PROXY)
  --no-upstream-proxy    connect to servers directly, even if those variables are set
  -h, --help   -v, --version

Examples
  blabbermouth -- pip install requests
  blabbermouth --redact -- claude
  blabbermouth --fail-on-leak --quiet -- ./build.sh
"""

VALUE_FLAGS = {"allow", "deny", "trust", "watch", "passthrough", "json", "html", "har", "port", "upstream-proxy"}
BOOLEAN_FLAGS = {
    "redact", "block", "live", "ui", "quiet", "fail-on-leak", "insecure", "help", "version",
    "no-identity", "no-device", "no-secrets", "no-intercept", "no-save", "no-h2", "no-color", "yes",
    "no-upstream-proxy",
}
# Subcommands take their options after the name too (`blabbermouth last --html
# report.html`). Without this, the options ended option parsing and the whole
# line ran as a command: the system's own `last`, for one.
SUBCOMMANDS = {"demo", "last", "runs", "dashboard", "delete", "tripwires", "forget", "proxy"}


class UsageError(Exception):
    pass


def parse_args(argv: Sequence[str]) -> Tuple[Dict[str, Any], List[str], bool]:
    """Options come first; everything from the first word that is not an
    option (or after "--") is the command, flags and all. Returns (options,
    rest, explicit), where explicit says whether there was a "--"."""
    argv = list(argv)
    options: Dict[str, Any] = {"watch": []}
    explicit = False
    words: List[str] = []  # a subcommand and its arguments
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--":
            if words:
                return options, words + argv[i:], False
            explicit = True
            i += 1
            break
        if arg == "-h":
            options["help"] = True
        elif arg == "-v":
            options["version"] = True
        elif arg.startswith("--"):
            name, eq, inline = arg[2:].partition("=")
            if name in BOOLEAN_FLAGS:
                options[name] = True
            elif name in VALUE_FLAGS:
                if eq:
                    value: Optional[str] = inline
                else:
                    i += 1
                    value = argv[i] if i < len(argv) else None
                if value is None:
                    raise UsageError(f"--{name} needs a value")
                if name == "watch":
                    options["watch"].append(value)
                else:
                    options[name] = value
            else:
                raise UsageError(f"unknown option {arg}")
        elif arg.startswith("-") and len(arg) > 1:
            raise UsageError(f"unknown option {arg}")
        elif words or arg in SUBCOMMANDS:
            words.append(arg)
        else:
            break
        i += 1
    if words:
        return options, words + argv[i:], explicit
    return options, argv[i:], explicit


def _list(value: Optional[str]) -> Optional[List[str]]:
    if not value:
        return None
    items = [s.strip() for s in str(value).split(",") if s.strip()]
    return items or None


def session_options(options: Dict[str, Any]) -> Dict[str, Any]:
    raw_port = options.get("port")
    try:
        port = 0 if raw_port is None else int(raw_port)
        if str(port) != str(raw_port).strip() and raw_port is not None:
            raise ValueError
    except ValueError:
        port = -1
    if port < 0 or port > 65535:
        raise UsageError("--port must be a number between 0 and 65535")
    return {
        "redact": bool(options.get("redact")),
        "block": bool(options.get("block")),
        "allow": _list(options.get("allow")),
        "deny": _list(options.get("deny")),
        "trust": _list(options.get("trust")) or [],
        "passthrough": _list(options.get("passthrough")) or [],
        "watch": options.get("watch") or [],
        "identity": not options.get("no-identity"),
        "device": not options.get("no-device"),
        "secrets": not options.get("no-secrets"),
        "intercept": not options.get("no-intercept"),
        "h2": not options.get("no-h2"),
        "insecure": bool(options.get("insecure")),
        "upstream_proxy": False if options.get("no-upstream-proxy") else (options.get("upstream-proxy") or None),
        "port": port,
        "live": bool(options.get("live")),
        "quiet": bool(options.get("quiet")),
        "save": not options.get("no-save"),
        "fail_on_leak": bool(options.get("fail-on-leak")),
        "color": False if options.get("no-color") else None,
    }


def _write_file(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def write_outputs(options: Dict[str, Any], summary: Dict[str, Any], records: List[Dict[str, Any]],
                  stdout: TextIO) -> None:
    if options.get("json"):
        text = json.dumps({"summary": summary, "records": records}, indent=2, ensure_ascii=False)
        if options["json"] == "-":
            stdout.write(text + "\n")
            stdout.flush()
        else:
            _write_file(options["json"], text)
    if options.get("html"):
        from .page import render_html

        _write_file(options["html"], render_html(summary, records))
    if options.get("har"):
        from .har import to_har

        _write_file(options["har"], json.dumps(to_har(summary, records), indent=2, ensure_ascii=False))


def mask(value: str, kind: str) -> str:
    if kind == "secret":
        return f"{'•' * 8} ({len(value)} characters)"
    if kind == "email" and "@" in value:
        user, domain = value.split("@", 1)
        return f"{user[:1]}{'•' * max(1, len(user) - 1)}@{domain}"
    if len(value) <= 4:
        return "•" * len(value)
    return f"{value[:2]}{'•' * min(12, len(value) - 4)}{value[-2:]}"


def describe_run(run: Dict[str, Any]) -> str:
    if run.get("requests") is None:
        return f"{run['id']}  (damaged)"
    when = ""
    if run.get("startedAt"):
        try:
            when = datetime.fromisoformat(run["startedAt"].replace("Z", "+00:00")).astimezone().strftime(
                "%Y-%m-%d %H:%M:%S")
        except ValueError:
            when = str(run["startedAt"])
    return f"{when.ljust(24)} {str(run.get('verdictWord')).ljust(13)} {run.get('command') or ''}"


def _delete_saved(which: str, options: Dict[str, Any], stdout: TextIO, stderr: TextIO, stdin: Any) -> int:
    """``blabbermouth delete 3``, numbered as ``blabbermouth runs`` lists them."""
    from .store import delete_runs, list_runs

    runs = list_runs()
    run = None
    if which != "all":
        index = int(which) - 1
        run = runs[index] if 0 <= index < len(runs) else None
    if (not runs) if which == "all" else (run is None):
        stderr.write("blabbermouth: no saved runs\n" if which == "all"
                     else f"blabbermouth: there is no saved run {which} (see: blabbermouth runs)\n")
        return 1
    stderr.write(f"  {describe_run(run)}\n" if run else f"  all {len(runs)} saved runs\n")
    if not options.get("yes"):
        if stdin is None or not stdin.isatty():
            stderr.write("blabbermouth: not deleted; there is nobody to ask (use --yes)\n")
            return 1
        stderr.write("Delete for good? [y/N] ")
        stderr.flush()
        answer = stdin.readline()
        if not re.match(r"^y(es)?$", answer.strip(), re.I):
            stderr.write("Kept.\n")
            return 1
    # By name, not by number: the list may have changed while we were asking.
    gone = delete_runs(run["id"] if run else "all")
    stdout.write(f"Deleted {gone} saved {'run' if gone == 1 else 'runs'}.\n")
    return 0


def _watch(command: List[str], settings: Dict[str, Any], options: Dict[str, Any], stdout: TextIO,
           stderr: TextIO) -> int:
    """Run a command under watch, with the optional dashboard and file outputs."""
    from .run import run_command

    box: Dict[str, Any] = {}
    if options.get("ui"):
        def on_session(session: Any) -> None:
            from .ui import start_ui

            ui = start_ui(session, command=settings.get("display") or " ".join(command))
            box["ui"] = ui
            stderr.write(f"blabbermouth: live dashboard at {ui.url}\n")
            if not os.environ.get("BLABBERMOUTH_NO_OPEN"):
                ui.open()

        settings["on_session"] = on_session

    def on_finish(summary: Dict[str, Any], records: List[Dict[str, Any]], _session: Any) -> None:
        write_outputs(options, summary, records, stdout)
        if box.get("ui"):
            box["ui"].finish(summary)

    settings["on_finish"] = on_finish
    result = run_command(command, settings, stderr=stderr)
    if box.get("ui"):
        stderr.write(f"blabbermouth: the dashboard stays up at {box['ui'].url}  (Ctrl-C to quit)\n")
        box["ui"].until_closed()
    return result.exit_code


def main(argv: Optional[Sequence[str]] = None, stdout: Optional[TextIO] = None, stderr: Optional[TextIO] = None,
         stdin: Any = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    stdin = sys.stdin if stdin is None else stdin
    try:
        options, rest, explicit = parse_args(argv)
    except UsageError as err:
        stderr.write(f"blabbermouth: {err}\nTry: blabbermouth --help\n")
        return 64

    if options.get("version"):
        stdout.write(f"{__version__}\n")
        return 0
    if options.get("help") or (not rest and not argv):
        stdout.write(HELP)
        return 0

    try:
        if rest == ["last"]:
            from .report import render_terminal
            from .store import load_last_run

            run = load_last_run()
            if not run:
                stderr.write("blabbermouth: no saved run yet\n")
                return 1
            write_outputs(options, run["summary"], run["records"], stdout)
            if options.get("json") != "-":
                color = stdout.isatty() and not os.environ.get("NO_COLOR") and not options.get("no-color")
                from .run import _columns

                stdout.write(f"{render_terminal(run['summary'], color=bool(color), width=_columns(stdout))}\n")
            return 0

        if rest == ["runs"]:
            from .store import list_runs

            runs = list_runs()
            if not runs:
                stdout.write("No saved runs.\n")
            for i, run in enumerate(runs):
                stdout.write(f"{str(i + 1).rjust(3)}  {describe_run(run)}\n")
            return 0

        if len(rest) == 2 and rest[0] == "delete" and re.match(r"^(all|\d+)$", rest[1]) and not explicit:
            return _delete_saved(rest[1], options, stdout, stderr, stdin)

        if rest == ["dashboard"]:
            from .ui import start_ui

            ui = start_ui(None)
            stderr.write(f"blabbermouth: saved runs at {ui.url}  (Ctrl-C to quit)\n")
            if not os.environ.get("BLABBERMOUTH_NO_OPEN"):
                ui.open()
            ui.until_closed()
            return 0

        if rest == ["tripwires"]:
            from .tripwires import collect_tripwires

            wires = collect_tripwires(watch=options.get("watch") or [], identity=not options.get("no-identity"),
                                      device=not options.get("no-device"), secrets=not options.get("no-secrets"))
            stdout.write(f"{len(wires)} tripwires. Values stay on this machine and are shown masked.\n\n")
            for wire in wires:
                stdout.write(f"  {wire['severity'].ljust(7)} {wire['label'].ljust(46)} {mask(wire['value'], wire['kind'])}\n")
            return 0

        if rest == ["demo"]:
            from .demo import INTRO, demo_setup

            demo = demo_setup()
            if not options.get("quiet"):
                stderr.write(f"\n{INTRO}\n")
            try:
                settings = {**session_options(options), "save": False, "env": demo.env, "display": demo.display,
                            "proxy_options": demo.proxy_options}
                _watch(demo.command, settings, options, stdout, stderr)
            finally:
                demo.internet.close()
            if not options.get("quiet"):
                stderr.write("That was a pretend tool talking to a pretend internet. Now try a real one:\n\n"
                             "    blabbermouth -- <your command>\n\n")
            return 0

        if rest == ["forget"]:
            from .store import forget_untrusting

            forget_untrusting()
            stdout.write("Forgot which programs refused interception. They will be tried again.\n")
            return 0

        if rest == ["proxy"]:
            from .serve import serve_proxy

            return serve_proxy(session_options(options), options, stdout, stderr, write_outputs)

        if not rest:
            stderr.write("blabbermouth: no command given\nTry: blabbermouth -- <command>\n")
            return 64

        return _watch(rest, session_options(options), options, stdout, stderr)
    except UsageError as err:
        stderr.write(f"blabbermouth: {err}\n")
        return 64
    except OSError as err:
        if err.errno == errno.EADDRINUSE:
            stderr.write(f"blabbermouth: port {options.get('port')} is already in use; choose another with --port, "
                         "or leave --port out to use a free one\n")
            return 69
        raise


def entry() -> int:
    """The console script."""
    try:
        return main()
    except KeyboardInterrupt:
        return 130
    except Exception:  # noqa: BLE001
        sys.stderr.write(f"blabbermouth: {traceback.format_exc()}")
        return 70
