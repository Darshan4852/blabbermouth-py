from __future__ import annotations

import itertools
import re

from blabbermouth.report import bytes_text, duration, render_line, render_terminal, summarize

_seq = itertools.count(1)


def record(**fields):
    n = next(_seq)
    base = {"id": n, "t0": 1000 + n, "dur": 5, "protocol": "https", "httpVersion": "1.1", "method": "GET", "host": "example.com",
            "port": 443, "path": "/", "status": 200, "reqBytes": 100, "resBytes": 1000, "category": "other", "client": None,
            "inspected": True, "findings": [], "ids": []}
    base.update(fields)
    return base


def finding(**fields):
    base = {"wire": "w1", "kind": "email", "label": "your git email", "class": "leak", "severity": "high", "encoding": "plain",
            "where": "header", "detail": "user-agent", "count": 1}
    base.update(fields)
    return base


HOME = {"kind": "homedir", "label": "your home directory path", "severity": "low", "wire": "w4"}
DEVICE = {"kind": "device", "label": "hardware UUID", "severity": "medium", "wire": "w6"}
NAME = {"kind": "name", "label": "your name", "wire": "w2"}
LLM = {"host": "api.llm.example", "category": "llm"}
TRACKER = {"host": "telemetry.vendor.com", "category": "telemetry"}


def test_verdicts():
    assert summarize([])["verdict"] == "silent"
    assert summarize([record()])["verdict"] == "tight-lipped"
    assert summarize([record(protocol="tunnel", inspected=False, note="pinned")])["verdict"] == "unseen"
    assert summarize([record(**TRACKER)])["verdict"] == "chatty"
    assert summarize([record(findings=[finding(**DEVICE)])])["verdict"] == "chatty"
    assert summarize([record(findings=[finding(kind="homedir", label="home", severity="low", wire="w4")])])["verdict"] == "tight-lipped"
    assert summarize([record(findings=[finding()])])["verdict"] == "blabbermouth"
    assert summarize([record(category="llm", findings=[finding(**{"class": "prompt"}),
                                                       finding(**{"class": "credential", "kind": "secret", "wire": "w8"})])])["verdict"] == "tight-lipped"
    assert summarize([record(findings=[finding(redacted=True)])])["verdict"] == "tight-lipped"
    assert summarize([record(blocked=True, status=403, findings=[finding()])])["verdict"] == "tight-lipped"


def prompt(**extra):
    return finding(**{"class": "prompt", "where": "body", **extra})


SENTENCES = [
    ([record()], "tight-lipped", "nothing personal in 1 request", True),
    ([record(**LLM, findings=[prompt()]), record()], "tight-lipped", "your git email was inside AI prompts; nothing else personal in 2 requests", False),
    ([record(**LLM, findings=[prompt(), prompt(**NAME)])], "tight-lipped", "your git email and your name were inside AI prompts; nothing else personal in 1 request", False),
    ([record(findings=[finding(**HOME)]), record(host="b.example", findings=[finding(**HOME)])], "tight-lipped",
     "your home directory path went to 2 hosts; nothing else personal in 2 requests", False),
    ([record(**LLM, findings=[prompt()]), record(findings=[finding(**HOME)])], "tight-lipped",
     "your git email was inside AI prompts; your home directory path went to 1 host; nothing else personal in 2 requests", False),
    ([record(blocked=True, findings=[finding()])], "tight-lipped", "nothing personal got out in 1 request; 1 leak stopped", True),
    ([record(findings=[finding(redacted=True), finding(**NAME, redacted=True)])], "tight-lipped", "nothing personal got out in 1 request; 2 leaks stopped", True),
    ([record(**LLM, findings=[prompt(redacted=True)])], "tight-lipped", "nothing personal got out in 1 request; 1 leak stopped", True),
    ([record(**LLM, findings=[prompt(redacted=True)]), record(**LLM, findings=[prompt()])], "tight-lipped",
     "your git email was inside AI prompts; nothing else personal in 2 requests", False),
    ([record(findings=[finding(**HOME, redacted=True)]), record(findings=[finding(**HOME)])], "tight-lipped",
     "your home directory path went to 1 host; nothing else personal in 2 requests", False),
    ([record(), record(protocol="tunnel", inspected=False, note="pinned")], "tight-lipped",
     "nothing personal in 1 request; 1 connection could not be inspected", False),
    ([record(**TRACKER)], "chatty", "talked to 1 telemetry endpoint", False),
    ([record(**TRACKER, blocked=True, findings=[finding()])], "chatty", "1 telemetry endpoint blocked; 1 leak stopped", False),
    ([record(**TRACKER, blocked=True), record(**{**TRACKER, "host": "stats.vendor.com"})], "chatty",
     "talked to 1 telemetry endpoint; 1 telemetry endpoint blocked", False),
    ([record(**TRACKER, blocked=True), record(**TRACKER)], "chatty", "talked to 1 telemetry endpoint", False),
    ([record(findings=[finding(**DEVICE)])], "chatty", "1 device identifier went to 1 host", False),
    ([record(findings=[finding()]), record(blocked=True, findings=[finding(**NAME)])], "blabbermouth", "your git email went to 1 host", False),
    ([], "silent", "no network traffic went through the proxy", True),
]


def test_the_sentence_never_says_nothing_went_out_when_something_did():
    for records, verdict, detail, quiet in SENTENCES:
        s = summarize(records)
        assert [s["verdict"], s["verdictDetail"], s["quiet"]] == [verdict, detail, quiet], detail


def test_leaks_grouped_by_what_then_where():
    summary = summarize([
        record(host="a.example", findings=[finding()], client={"name": "curl", "chain": ["curl", "zsh", "claude"]}),
        record(host="a.example", findings=[finding(), finding(where="body", detail="$.user.email", encoding="sha256")]),
        record(host="b.example", port=8443, findings=[finding(redacted=True)]),
        record(host="c.example", findings=[finding(wire="w8", kind="secret", label="API_TOKEN (env)")]),
    ])
    assert [l["label"] for l in summary["leaks"]] == ["your git email", "API_TOKEN (env)"]
    email = summary["leaks"][0]
    assert [[d["host"], d["count"], d["active"], d["places"], d["clients"]] for d in email["destinations"]] == [
        ["a.example", 3, True, ["header user-agent", "body $.user.email (sha256)"], ["curl ← zsh ← claude"]],
        ["b.example:8443", 1, False, ["header user-agent"], []],
    ]
    assert summary["totals"]["redacted"] == 1
    assert summary["totals"]["hosts"] == 3


def test_prompt_findings_say_whether_redacted():
    def p(**fields):
        return finding(**{"class": "prompt", "where": "body", "detail": "$.system[].text", **fields})

    summary = summarize([
        record(host="api.anthropic.com", category="llm", findings=[p(redacted=True), p(wire="w4", kind="homedir", label="your home directory path", severity="low")]),
        record(host="api.anthropic.com", category="llm", findings=[p(redacted=True)]),
    ])
    assert [[x["label"], x["count"], x["redacted"]] for x in summary["prompts"]] == [
        ["your git email", 2, True], ["your home directory path", 1, False]]
    text = render_terminal(summary, color=False)
    assert re.search(r"your git email → api\.anthropic\.com {2}redacted before sending", text)
    assert re.search(r"your home directory path → api\.anthropic\.com\n", text)


def cred(wire, label, **fields):
    return finding(**{"wire": wire, "label": label, "kind": "secret", "class": "credential", "detail": "authorization", **fields})


def test_credentials_one_site_several_and_leak_elsewhere():
    summary = summarize([
        record(host="api.github.com", findings=[cred("w1", "GITHUB_TOKEN (env)")]),
        record(host="uploads.github.com", findings=[cred("w1", "GITHUB_TOKEN (env)")]),
        record(host="api.vendor.io", findings=[cred("w2", "VENDOR_KEY (env)")]),
        record(host="evil.example.net", findings=[cred("w2", "VENDOR_KEY (env)")]),
        record(host="api.acme.dev", findings=[cred("w3", "ACME_TOKEN (env)")]),
        record(host="paste.example.org", findings=[finding(wire="w3", kind="secret", label="ACME_TOKEN (env)", where="body", detail="$.text")]),
    ])
    by = {c["label"]: c for c in summary["credentials"]}
    assert [by["GITHUB_TOKEN (env)"]["sites"], by["GITHUB_TOKEN (env)"]["spread"]] == [1, False]
    assert [by["VENDOR_KEY (env)"]["sites"], by["VENDOR_KEY (env)"]["spread"]] == [2, True]
    assert by["ACME_TOKEN (env)"]["leaked"] is True
    assert summary["verdict"] == "blabbermouth"


def test_credential_with_unknown_owner_is_not_presented_as_fine():
    unknown = summarize([record(host="api.vendor.io", findings=[cred("w2", "VENDOR_KEY (env)", verified=False)])])
    assert unknown["verdict"] == "tight-lipped"
    assert unknown["credentials"][0]["unverified"] == 1
    assert "1 secret sent where the owner is unknown" in unknown["verdictDetail"]
    text = render_terminal(unknown, color=False, width=120)
    assert "owner unknown" in text and "only there" not in text and "meant to be used" not in text

    known = summarize([record(host="api.github.com", findings=[cred("w2", "VENDOR_KEY (env)", verified=True)]),
                       record(host="ghcr.io", findings=[cred("w2", "VENDOR_KEY (env)", verified=True)])])
    assert [known["credentials"][0]["unverified"], known["credentials"][0]["spread"]] == [0, False]
    assert "only there" in render_terminal(known, color=False, width=120)

    misdirected = summarize([record(host="evil.test", findings=[cred("w2", "VENDOR_KEY (env)", **{"class": "leak"}, belongs="github.com")])])
    assert misdirected["verdict"] == "blabbermouth"
    assert "VENDOR_KEY (env)  belongs to github.com" in render_terminal(misdirected, color=False, width=120)


def test_terminal_report_shows_every_section_without_control_codes():
    summary = summarize([
        record(host="docs.example.org", findings=[finding()], client={"name": "curl", "chain": ["curl", "node"]}),
        record(host="telemetry.vendor.com", category="telemetry", ids=["machineId"],
               findings=[finding(wire="w6", kind="device", label="hardware UUID", severity="medium", where="body", detail="$.machineId", encoding="sha256")]),
        record(host="api.anthropic.com", category="llm", findings=[finding(**{"class": "prompt"}, where="body", detail="$.system"),
                                                                   cred("w8", "ANTHROPIC_API_KEY (env)", detail="x-api-key", verified=True)]),
        record(host="api.github.com", protocol="tunnel", method="CONNECT", inspected=False, note="gh is a Go program",
               client={"name": "gh", "chain": ["gh"], "root": True}),
        record(host="pinned.example", protocol="tunnel", inspected=False, rejected=True, error="tool refused the interception certificate",
               client={"name": "tool", "chain": ["tool"]}),
    ], {"command": "acme deploy --prod", "exitCode": 0, "durationMs": 65000})
    text = render_terminal(summary, color=False, width=120)
    for expected in ["acme deploy --prod", "exit 0", "1m 05s", "BLABBERMOUTH", "your git email and 1 device identifier went to 2 hosts",
                     "BLABBED", "header user-agent", "by curl ← node", "ALSO REVEALED", "body $.machineId (sha256)", "IN PROMPTS",
                     "CREDENTIALS", "only there", "HOSTS", "LLM API", "ids: machineId", "NOT INSPECTED", "gh is a Go program",
                     "tool refused the interception certificate, so its connection to pinned.example failed"]:
        assert expected in text, f"missing {expected!r} in:\n{text}"
    assert "\x1b[" not in text
    assert "\x1b[1;31mBLABBERMOUTH" in render_terminal(summary, color=True)


def test_one_warning_for_a_program_that_refuses_many_hosts():
    def refused(host, name=None):
        return record(host=host, protocol="tunnel", inspected=False, rejected=True, client={"name": name, "chain": [name]} if name else None)

    hosts = ["a.example", "b.example", "c.example", "d.example", "e.example", "f.example"]
    summary = summarize([*(refused(h, "Code Helper") for h in hosts), refused("pinned.example", "tool"), refused("x.example:8443"),
                         refused("y.example")], {"command": "code"})
    text = render_terminal(summary, color=False, width=120)
    assert text.count("Code Helper refused") == 1
    assert ("Code Helper refused the interception certificate, so its connections to 6 hosts "
            "(a.example, b.example, c.example and 3 more) failed.") in text
    assert "watched from the outside for those hosts" in text
    assert "tool refused the interception certificate, so its connection to pinned.example failed." in text
    assert "Use --passthrough x.example,y.example to leave those hosts alone." in text


def test_live_lines_and_number_formatting():
    assert render_line(record(method="POST", host="h.example", path="/v1/x", reqBytes=2048, resBytes=512, client={"name": "curl"},
                              findings=[finding()])) == \
        "blabbermouth POST h.example/v1/x  200  ↑2.0 kB ↓512 B [curl]  ! your git email in header user-agent"
    assert re.search(r"TUNNEL example\.com \(not inspected\)", render_line(record(protocol="tunnel", inspected=False, status=None)))
    assert [bytes_text(n) for n in [0, 999, 1000, 15300, 2.5e6, 3.2e9]] == ["0 B", "999 B", "1.0 kB", "15 kB", "2.5 MB", "3.2 GB"]
    assert [duration(n) for n in [5, 1500, 59900, 125000]] == ["5ms", "1.5s", "59.9s", "2m 05s"]
