from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote

import pytest

from blabbermouth.cli import UsageError, parse_args, session_options

from helpers import clean_env

SRC = str(Path(__file__).resolve().parent.parent / "src")
CLIENT = str(Path(__file__).resolve().parent / "fixtures" / "client.py")
NEEDLE = "Project Nightingale"
# Nothing about the machine running the tests may influence them.
ISOLATED = ["--no-identity", "--no-device", "--no-secrets"]
PY = sys.executable


@pytest.fixture(scope="module")
def origin():
    seen = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def handle_one(self):
            length = int(self.headers.get("content-length") or 0)
            body = self.rfile.read(length).decode() if length else ""
            seen.append({"url": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body})
            out = f"origin saw {self.path}".encode()
            self.send_response(200)
            self.send_header("content-type", "text/plain")
            self.send_header("content-length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        do_GET = do_POST = handle_one

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield {"base": f"http://127.0.0.1:{server.server_address[1]}", "seen": seen}
    server.shutdown()


@pytest.fixture(scope="module")
def tmp(tmp_path_factory):
    return tmp_path_factory.mktemp("blab-cli")


def env_for(tmp, extra=None):
    env = clean_env()
    env.update({"BLABBERMOUTH_HOME": str(tmp / "home"), "NO_COLOR": "1", "PYTHONPATH": SRC})
    env.update(extra or {})
    return env


def blab(tmp, args, extra=None, timeout=60):
    done = subprocess.run([PY, "-m", "blabbermouth", *args], env=env_for(tmp, extra), stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=timeout, stdin=subprocess.DEVNULL)
    return done.returncode, done.stdout.decode(), done.stderr.decode()


def test_argument_parsing():
    options, rest, _ = parse_args(["--redact", "--watch", "a", "--watch=b", "--json", "out.json", "npm", "install", "--save-dev", "--json"])
    assert rest == ["npm", "install", "--save-dev", "--json"]
    assert options == {"watch": ["a", "b"], "redact": True, "json": "out.json"}
    assert parse_args(["--block", "--", "--weird-command", "-x"])[1] == ["--weird-command", "-x"]
    with pytest.raises(UsageError):
        parse_args(["--nope"])
    with pytest.raises(UsageError, match="needs a value"):
        parse_args(["--json"])
    with pytest.raises(UsageError, match="--port"):
        session_options({"watch": [], "port": "abc"})
    assert session_options({"watch": [], "allow": "a.com, *.b.com", "no-intercept": True})["allow"] == ["a.com", "*.b.com"]


def test_help_version_and_usage_errors(tmp):
    assert re.search(r"Usage\n\s+blabbermouth \[options\] -- <command>", blab(tmp, ["--help"])[1])
    assert re.fullmatch(r"\d+\.\d+\.\d+\n", blab(tmp, ["--version"])[1])
    code, _, err = blab(tmp, ["--definitely-not-an-option"])
    assert code == 64 and "unknown option" in err
    code, _, err = blab(tmp, [*ISOLATED, "--", "this-command-does-not-exist-anywhere"])
    assert code == 127 and "command not found" in err


def test_watched_command_runs_and_is_reported(tmp, origin):
    base = origin["base"]
    out = tmp / "run.json"
    code, stdout, stderr = blab(tmp, [*ISOLATED, "--watch", NEEDLE, "--json", str(out), "--", PY, CLIENT,
                                      f"{base}/notify?topic={quote(NEEDLE)}", f"{base}/plain"], {"CLIENT_EXIT": "7"})
    assert code == 7, stderr
    assert re.search(r"200 origin saw /notify", stdout)
    assert re.search(r"watching .* \(1 tripwire armed\)", stderr)
    assert re.search(r'BLABBERMOUTH {2}watched value "Project Nightingale" went to 1 host', stderr), stderr
    assert "URL ?topic" in stderr
    data = json.loads(out.read_text())
    summary, records = data["summary"], data["records"]
    assert summary["verdict"] == "blabbermouth"
    assert summary["exitCode"] == 7
    assert summary["totals"]["requests"] == 2
    assert records[0]["path"] == '/notify?topic=‹watched value "Project Nightingale"›'
    assert records[0]["client"]["name"].lower().startswith("python")
    dumped = json.dumps(records)
    assert "Nightingale%20" not in dumped and "topic=Project" not in dumped


def test_fail_on_leak_exit_status(tmp, origin):
    base = origin["base"]
    code, _, err = blab(tmp, [*ISOLATED, "--quiet", "--no-save", "--fail-on-leak", "--watch", NEEDLE, "--", PY, CLIENT, f"{base}/x?q={quote(NEEDLE)}"])
    assert code == 3
    assert err == ""
    code, _, _ = blab(tmp, [*ISOLATED, "--quiet", "--no-save", "--fail-on-leak", "--watch", NEEDLE, "--", PY, CLIENT, f"{base}/x?q=nothing"])
    assert code == 0


def test_block_redact_and_deny(tmp, origin):
    base, seen = origin["base"], origin["seen"]
    before = len(seen)
    _, stdout, stderr = blab(tmp, [*ISOLATED, "--no-save", "--block", "--watch", NEEDLE, "--", PY, CLIENT, f"{base}/x"],
                             {"CLIENT_UA": f"agent ({NEEDLE})"})
    assert stdout.startswith("403 blabbermouth blocked this request: request would leak watched value")
    assert len(seen) == before
    assert "TIGHT-LIPPED" in stderr and "1 blocked" in stderr

    _, stdout, stderr = blab(tmp, [*ISOLATED, "--no-save", "--redact", "--watch", NEEDLE, "--", PY, CLIENT, f"{base}/y"],
                             {"CLIENT_UA": f"agent ({NEEDLE})", "CLIENT_METHOD": "POST", "CLIENT_BODY": json.dumps({"about": NEEDLE})})
    assert stdout.startswith("200 ")
    last = seen[-1]
    assert last["headers"]["user-agent"] == "agent (REDACTED)"
    assert json.loads(last["body"]) == {"about": "REDACTED"}
    assert "redacted before sending" in stderr

    _, stdout, _ = blab(tmp, [*ISOLATED, "--no-save", "--deny", "127.0.0.1", "--", PY, CLIENT, f"{base}/z"])
    assert stdout.startswith("403 blabbermouth blocked this request: host 127.0.0.1 is on the deny list")


def test_live_lines_and_html_har_exports(tmp, origin):
    base = origin["base"]
    html_path, har_path = tmp / "run.html", tmp / "run.har"
    _, _, stderr = blab(tmp, [*ISOLATED, "--no-save", "--live", "--html", str(html_path), "--har", str(har_path), "--watch", NEEDLE,
                              "--", PY, CLIENT, f"{base}/live?a={quote(NEEDLE)}&token=abc123"])
    assert re.search(r'blabbermouth GET 127\.0\.0\.1:\d+/live\?a=‹watched value "Project Nightingale"›&token=‹secret› {2}200', stderr), stderr
    html = html_path.read_text()
    assert html.startswith("<!doctype html>")
    assert '"verdict":"blabbermouth"' in html
    assert "abc123" not in html and "a=Project" not in html
    stripped = re.sub(r'"records":.*?</script>', "", html, flags=re.S).replace("'http://www.w3.org/2000/svg'", "")
    assert not re.search(r"<script[^>]+src=|<link[^>]+href=|https?://(?!127\.0\.0\.1)", stripped)
    har = json.loads(har_path.read_text())
    assert har["log"]["version"] == "1.2"
    assert len(har["log"]["entries"]) == 1
    assert re.match(r"http://127\.0\.0\.1:\d+/live\?a=", har["log"]["entries"][0]["request"]["url"])


def test_runs_are_saved_and_last_shows_them(tmp, origin):
    home = tmp / "home-last"
    extra = {"BLABBERMOUTH_HOME": str(home)}
    blab(tmp, [*ISOLATED, "--quiet", "--", PY, CLIENT, f"{origin['base']}/saved"], extra)
    files = os.listdir(home / "runs")
    assert len(files) == 1
    assert "user-agent" not in (home / "runs" / files[0]).read_text()
    assert re.search(r"TIGHT-LIPPED {2}nothing personal in 1 request", blab(tmp, ["last"], extra)[1])
    assert "no saved run yet" in blab(tmp, ["last"], {"BLABBERMOUTH_HOME": str(tmp / "empty-home")})[2]
    html = tmp / "last-after.html"
    code, stdout, _ = blab(tmp, ["last", "--html", str(html)], extra)
    assert code == 0 and "TIGHT-LIPPED" in stdout
    assert "<html" in html.read_text()
    assert len(os.listdir(home / "runs")) == 1
    assert "unknown option --bogus" in blab(tmp, ["last", "--bogus"], extra)[2]
    assert re.match(r"\s+1 {2}", blab(tmp, ["runs", "--no-color"], extra)[1])


def test_subcommands_read_their_own_options():
    assert parse_args(["last", "--json", "out.json"])[1] == ["last"]
    assert parse_args(["last", "--json", "out.json"])[0]["json"] == "out.json"
    assert parse_args(["delete", "2", "--yes"])[1] == ["delete", "2"]
    assert parse_args(["delete", "2", "--yes"])[0]["yes"] is True
    assert parse_args(["proxy", "--port", "8080"])[1] == ["proxy"]
    assert parse_args(["proxy", "--port", "8080"])[0]["port"] == "8080"
    assert parse_args(["curl", "--json", "x"])[1] == ["curl", "--json", "x"]
    assert parse_args(["--", "last", "--json", "x"])[1] == ["last", "--json", "x"]
    assert parse_args(["--", "last"])[2] is True


def test_tripwires_listed_without_revealing(tmp):
    _, stdout, _ = blab(tmp, ["--no-identity", "--no-device", "tripwires"], {"ACME_DEPLOY_TOKEN": "tok-0123456789-abcdefghij"})
    assert re.search(r"ACME_DEPLOY_TOKEN \(env\)\s+•+ \(25 characters\)", stdout), stdout
    assert "tok-0123456789" not in stdout


def test_demo_finds_the_leaks_offline(tmp):
    out = tmp / "demo.json"
    code, stdout, stderr = blab(tmp, ["--no-identity", "--no-device", "--json", str(out), "demo"])
    assert code == 0, stderr
    assert re.search(r"[✓·] looking up the error online", stdout)
    summary = json.loads(out.read_text())["summary"]
    assert summary["verdict"] == "blabbermouth"
    assert summary["command"] == "acme deploy"
    leaked = [re.sub(r" #.*", "", l["label"]) for l in summary["leaks"]]
    for expected in ["ACME_TOKEN (env)", "STRIPE_KEY (env)", "AWS access key ID"]:
        assert expected in leaked
    creds = {c["label"]: c for c in summary["credentials"]}
    assert creds["ANTHROPIC_API_KEY (env)"]["leaked"] is False
    assert creds["ACME_TOKEN (env)"]["leaked"] is True
    assert len(summary["hosts"]) >= 5
    assert all(h["errors"] == 0 for h in summary["hosts"])
    assert next(h for h in summary["hosts"] if h["host"] == "api.anthropic.com")["category"] == "llm"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_command_killed_by_a_signal(tmp):
    child = subprocess.Popen([PY, "-m", "blabbermouth", *ISOLATED, "--no-save", "--", PY, "-c",
                              "import time; print('ready', flush=True); time.sleep(30)"],
                             env=env_for(tmp), stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL)
    try:
        assert child.stdout.readline().strip() == b"ready"
        child.send_signal(signal.SIGTERM)
        _, stderr = child.communicate(timeout=20)
    finally:
        if child.poll() is None:
            child.kill()
    assert child.returncode == 143
    text = stderr.decode()
    assert "killed by SIGTERM" in text
    assert "SILENT" in text
