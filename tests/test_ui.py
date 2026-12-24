from __future__ import annotations

import http.client
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from blabbermouth.page import render_page
from blabbermouth.report import summarize
from blabbermouth.store import delete_runs, list_runs, load_run, save_run
from blabbermouth.ui import start_ui

from helpers import clean_env

SRC = str(Path(__file__).resolve().parent.parent / "src")
PAGE_JS = (Path(SRC) / "blabbermouth" / "assets" / "page.js").read_text()


def home_with(tmp_path, count):
    env = {"BLABBERMOUTH_HOME": str(tmp_path)}
    for i in range(count):
        started = datetime(2026, 1, 1 + i, tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        save_run(summarize([], {"command": f"run {i}", "startedAt": started, "version": "x"}), [], env)
    return env


def request(url, method="GET", headers=None, body=None):
    parts = urlsplit(url)
    conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=10)
    path = parts.path + (f"?{parts.query}" if parts.query else "")
    headers = dict(headers or {})
    skip_host = "host" in {k.lower() for k in headers}
    conn.putrequest(method, path, skip_host=skip_host, skip_accept_encoding=True)
    data = body.encode() if isinstance(body, str) else body
    for k, v in headers.items():
        conn.putheader(k, v)
    if data is not None:
        conn.putheader("content-length", str(len(data)))
    conn.endheaders(data)
    res = conn.getresponse()
    text = res.read().decode()
    conn.close()
    return res.status, text, {k.lower(): v for k, v in res.getheaders()}


def delete(ui, run_id, headers=None):
    return request(f"{ui.url}delete", "POST", {"content-type": "application/json", "x-blabbermouth": "delete", **(headers or {})},
                   json.dumps({"id": run_id}))


def test_saved_runs_listed_read_and_deleted(tmp_path):
    env = home_with(tmp_path, 3)
    runs = list_runs(env)
    assert [r["command"] for r in runs] == ["run 2", "run 1", "run 0"]
    assert load_run(runs[1]["id"], env)["summary"]["command"] == "run 1"
    assert delete_runs(runs[1]["id"], env) == 1
    assert delete_runs(runs[1]["id"], env) == 0
    assert [r["command"] for r in list_runs(env)] == ["run 2", "run 0"]
    (tmp_path / "runs" / "2020-01-01.json").write_text("{bad")
    assert list_runs(env)[2]["requests"] is None
    assert delete_runs("all", env) == 3
    assert list_runs(env) == []


def test_old_runs_described_as_new_ones_would_be(tmp_path):
    env = {"BLABBERMOUTH_HOME": str(tmp_path)}
    summary = summarize([{
        "id": 1, "t0": 1, "protocol": "https", "host": "api.llm.example", "port": 443, "category": "llm", "inspected": True,
        "reqBytes": 1, "resBytes": 1,
        "findings": [{"wire": "w1", "label": "your git email", "kind": "email", "class": "prompt", "severity": "high", "where": "body",
                      "detail": "$.a", "encoding": "plain", "count": 1}],
    }], {"startedAt": "2026-01-01T00:00:00.000Z"})
    old = {**summary, "verdictDetail": "nothing personal in 1 request"}
    old.pop("quiet", None)
    save_run(old, [], env)
    [run] = list_runs(env)
    assert run["quiet"] is False
    assert load_run(run["id"], env)["summary"]["verdictDetail"].startswith("your git email was inside AI prompts")


def test_no_id_reaches_outside_the_runs_folder(tmp_path):
    env = home_with(tmp_path, 1)
    outside = tmp_path / "keep.json"
    outside.write_text("{}")
    os.symlink(outside, tmp_path / "runs" / "link.json")
    for run_id in ["../keep", "..%2fkeep", str(outside)[:-5], "", ".", "link", "ALL", None]:
        assert delete_runs(run_id, env) == 0, run_id
        assert load_run(run_id, env) is None, run_id
    assert outside.exists()
    assert len(list_runs(env)) == 1


def test_dashboard_lists_opens_and_deletes(tmp_path):
    env = home_with(tmp_path, 3)
    ui = start_ui(None, env=env)
    try:
        status, _, headers = request(ui.url)
        assert status == 200
        assert "default-src 'none'" in headers["content-security-policy"]
        runs = json.loads(request(f"{ui.url}runs")[1])
        assert len(runs) == 3
        assert json.loads(request(f"{ui.url}run?id={runs[0]['id']}")[1])["summary"]["command"] == "run 2"
        assert request(f"{ui.url}run?id=nope")[0] == 404
        assert request(f"{ui.url}events")[0] == 404
        assert json.loads(delete(ui, runs[0]["id"])[1]) == {"deleted": 1}
        assert delete(ui, runs[0]["id"])[0] == 404
        assert delete(ui, 5)[0] == 404
        assert json.loads(delete(ui, "all")[1]) == {"deleted": 2}
        assert list_runs(env) == []
    finally:
        ui.close()


def test_another_site_cannot_delete_through_the_browser(tmp_path):
    env = home_with(tmp_path, 2)
    ui = start_ui(None, env=env)
    try:
        run_id = list_runs(env)[0]["id"]
        port = urlsplit(ui.url).port
        refused = [
            request(f"{ui.url}delete?id={run_id}"),
            request(f"{ui.url}delete", "POST", {"content-type": "text/plain"}, json.dumps({"id": run_id})),
            delete(ui, run_id, {"origin": "https://evil.test"}),
            delete(ui, run_id, {"origin": "null"}),
            request(f"{ui.url}delete", "OPTIONS", {"origin": "https://evil.test"}),
        ]
        assert [r[0] for r in refused] == [403, 403, 403, 403, 403]
        assert all("access-control-allow-origin" not in r[2] for r in refused)
        assert delete(ui, run_id, {"host": f"evil.test:{port}"})[0] == 404
        assert request(f"http://127.0.0.1:{port}/runs")[0] == 404
        assert request(f"{ui.url}delete", "POST", {"x-blabbermouth": "delete"}, "x")[0] == 400
        assert len(list_runs(env)) == 2
        assert delete(ui, run_id, {"origin": f"http://127.0.0.1:{port}"})[0] == 200
    finally:
        ui.close()


def test_a_client_that_hangs_up_prints_no_traceback(tmp_path, capsys):
    import socket
    import time
    ui = start_ui(None, env=home_with(tmp_path, 1))
    try:
        port = urlsplit(ui.url).port
        for junk in [b"\x16\x03\x01 not http\r\n\r\n", b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"]:
            sock = socket.create_connection(("127.0.0.1", port))
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
            sock.sendall(junk)
            sock.close()
        time.sleep(0.5)
        assert request(ui.url)[0] == 200
    finally:
        ui.close()
    assert "Traceback" not in capsys.readouterr().err


def test_page_menu_and_no_markup_writes():
    pages_line = PAGE_JS[PAGE_JS.index("const PAGES"):].split(";")[0]
    ids = re.findall(r"\['(\w+)', '", pages_line)
    assert ids == ["overview", "data", "servers", "fix", "messages", "runs"]
    page = render_page(None, server=True)
    for page_id in ids:
        assert f'id="page-{page_id}"' in page, page_id
    for page_id in [x for x in ids if x != "data"]:
        assert f'id="{page_id}"' not in page, page_id
    for used in set(re.findall(r"\$\('([\w-]+)'\)", PAGE_JS)):
        assert f'id="{used}"' in page, f"#{used} is used and is there"
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write", PAGE_JS)


def test_report_page_cannot_list_or_break_out():
    page = render_page(summarize([], {"command": "</script><b>&", "version": "x"}))
    assert '"server":false' in page
    assert "</script><b>" not in page
    assert re.search(r"<title>saved runs", render_page(None, server=True))


def test_runs_and_delete_commands(tmp_path):
    env = home_with(tmp_path, 2)

    def blab(*args):
        e = clean_env()
        e.update(env)
        e["PYTHONPATH"] = SRC
        done = subprocess.run([sys.executable, "-m", "blabbermouth", *args], env=e, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              stdin=subprocess.DEVNULL, timeout=60)
        return done.stdout.decode(), done.stderr.decode()

    assert re.search(r" 1 .*run 1\n +2 .*run 0\n", blab("runs")[0])
    assert "not deleted" in blab("delete", "1")[1]
    assert len(list_runs(env)) == 2
    assert "no saved run 9" in blab("--yes", "delete", "9")[1]
    assert "Deleted 1 saved run." in blab("--yes", "delete", "1")[0]
    assert [r["command"] for r in list_runs(env)] == ["run 0"]
    blab("--yes", "--no-save", "--quiet", "--", "delete", "all")
    assert len(list_runs(env)) == 1
    assert "Deleted 1 saved run." in blab("--yes", "delete", "all")[0]
    assert "No saved runs" in blab("runs")[0]
