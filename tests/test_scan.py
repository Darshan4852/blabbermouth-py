from __future__ import annotations

import base64
import gzip
import hashlib
import json
import os
import random
import time
from urllib.parse import quote

import pytest

from blabbermouth.scan import Scanner, decode_body, decode_grpc, encode_body

from helpers import FAKE, fake_wires

scanner = Scanner(fake_wires())


def scan(**request):
    base = {"host": "vendor.example", "category": "other", "url": "/", "headers": []}
    base.update(request)
    return scanner.scan_request(base)


def where(result):
    out = []
    for f in result["findings"]:
        enc = "" if f["encoding"] == "plain" else f" ({f['encoding']})"
        out.append(f"{f['label']} @ {f['where']}:{f['detail']}{enc}")
    return sorted(out)


def enc(text: str) -> str:
    return quote(text, safe="-_.!~*'()")


def test_bodies_are_decoded_whatever_their_encoding():
    text = json.dumps({"email": FAKE["email"], "filler": "x" * 5000}).encode()
    encodings = ["gzip", "deflate"]
    try:
        import brotli  # noqa: F401
        encodings.append("br")
    except ImportError:
        pass
    for encoding in encodings:
        assert decode_body(encode_body(text, encoding), encoding) == {"data": text, "encoding": encoding}
    assert decode_body(gzip.compress(text), "")["encoding"] == "gzip"
    partial = decode_body(gzip.compress(text)[:60], "gzip")
    assert partial["encoding"] == "gzip"
    assert FAKE["email"].encode() in partial["data"]
    assert decode_body(b"opaque", "compress")["undecoded"] == "compress"
    assert len(decode_body(b"", "gzip")["data"]) == 0


def test_grpc_frames_are_unwrapped():
    def frame(payload: bytes, compressed: bool) -> bytes:
        body = gzip.compress(payload) if compressed else payload
        return bytes([1 if compressed else 0]) + len(body).to_bytes(4, "big") + body

    stream = frame(b"first message", False) + frame(f"second: {FAKE['email']}".encode(), True)
    assert decode_grpc(stream, "gzip") == f"first messagesecond: {FAKE['email']}".encode()
    result = scan(body=stream, content_type="application/grpc+proto", grpc_encoding="gzip")
    assert where(result) == ["your git email @ body:"]


def test_url_findings_name_the_parameter():
    result = scan(url=f"/track/{FAKE['username']}?e={enc(FAKE['email'])}&n={FAKE['name'].replace(' ', '+')}&session_id=abc123")
    assert where(result) == ["your OS username @ url:path", "your git email @ url:?e", "your name @ url:?n"]
    assert list(result["ids"]) == ["session_id"]


def test_header_findings_compare_bytes_as_sent():
    s = Scanner(fake_wires() + [{"id": "w10", "kind": "name", "label": "accented name", "labels": [], "value": "José Núñez", "severity": "high"}])
    on_the_wire = "agent/1 (José Núñez)".encode("utf-8").decode("latin-1")
    result = s.scan_request({"host": "h.example", "category": "other", "url": "/",
                             "headers": [("User-Agent", on_the_wire), (":path", FAKE["email"]), ("X-Host", FAKE["hostname"])]})
    assert sorted(f"{f['label']} @ {f['detail']}" for f in result["findings"]) == ["accented name @ user-agent", "your hostname @ x-host"]


def test_json_findings_name_the_field():
    body = json.dumps({"items": [{"a": 1}, {"owner": {"mail": FAKE["email"]}}, {"owner": {"mail": FAKE["email"]}}], "odd key": FAKE["hostname"]})
    result = scan(content_type="application/json", body=body.encode())
    assert where(result) == ["your git email @ body:$.items[].owner.mail", 'your hostname @ body:$["odd key"]']
    assert next(f for f in result["findings"] if f["label"] == "your git email")["count"] == 2


def test_escaped_json_ndjson_and_forms():
    escaped = '{"cwd":"' + FAKE["home"].replace("/", "\\/") + '\\/app","who":"jane.doe\\u0040example.com"}'
    assert where(scan(content_type="application/json", body=escaped.encode())) == [
        "your git email @ body:$.who", "your home directory path @ body:$.cwd"]
    ndjson = json.dumps({"type": "header"}) + "\n" + json.dumps({"user": {"email": FAKE["email"]}}) + "\n"
    assert where(scan(content_type="application/x-sentry-envelope", body=ndjson.encode())) == ["your git email @ body:$[].user.email"]
    form = f"event=signup&email={enc(FAKE['email'])}&distinct_id=42x"
    result = scan(content_type="application/x-www-form-urlencoded", body=form.encode())
    assert where(result) == ["your git email @ body:email"]
    assert sorted(result["ids"]) == ["distinct_id", "email"]


def test_binary_bodies_are_searched_as_raw_bytes():
    body = bytes([0x0A, 0x14]) + FAKE["email"].encode() + bytes([0x12, 0x00, 0xFF, 0xFE])
    assert where(scan(content_type="application/x-protobuf", body=body)) == ["your git email @ body:"]


def test_username_inside_home_is_not_reported_twice():
    both = scan(content_type="application/json", body=json.dumps({"cwd": FAKE["home"] + "/x", "note": "by " + FAKE["username"]}).encode())
    assert where(both) == ["your OS username @ body:$.note", "your home directory path @ body:$.cwd"]
    mixed = scan(content_type="application/json", body=json.dumps({"line": f"{FAKE['home']}/x owned by {FAKE['username']}"}).encode())
    assert next(f for f in mixed["findings"] if f["kind"] == "username")["count"] == 1


def test_classification():
    def cls(**request):
        return {f"{f['label']}@{f['where']}:{f['detail']}": f["class"] for f in scan(**request)["findings"]}

    token = FAKE["token"]
    assert cls(headers=[("X-Api-Key", token)]) == {"FAKE_API_TOKEN (env)@header:x-api-key": "credential"}
    basic = base64.b64encode(f"jane:{token}".encode()).decode()
    assert cls(headers=[("Authorization", f"Basic {basic}")]) == {"FAKE_API_TOKEN (env)@header:authorization": "credential"}
    assert cls(url=f"/v1/x?access_token={token}") == {"FAKE_API_TOKEN (env)@url:?access_token": "credential"}
    assert cls(url=f"/v1/x?q={token}") == {"FAKE_API_TOKEN (env)@url:?q": "leak"}
    assert cls(headers=[("X-Debug-Info", token)]) == {"FAKE_API_TOKEN (env)@header:x-debug-info": "leak"}
    assert cls(content_type="application/json", body=json.dumps({"client_secret": token}).encode()) == {
        "FAKE_API_TOKEN (env)@body:$.client_secret": "credential"}
    assert cls(content_type="application/json", body=json.dumps({"log": f"token is {token}"}).encode()) == {
        "FAKE_API_TOKEN (env)@body:$.log": "leak"}
    llm = dict(category="llm", host="api.anthropic.com", content_type="application/json",
               body=json.dumps({"messages": [{"content": f"{FAKE['email']} {token}"}]}).encode())
    assert cls(**llm) == {"your git email@body:$.messages[].content": "prompt",
                          "FAKE_API_TOKEN (env)@body:$.messages[].content": "leak"}
    assert cls(category="llm", headers=[("X-User", FAKE["email"])]) == {"your git email@header:x-user": "leak"}


def test_own_repo_is_fine_on_code_hosting_only():
    repo = FAKE["repo"]
    assert scan(category="code", url=f"/{repo}.git/info/refs")["findings"] == []
    assert where(scan(category="telemetry", url=f"/collect?repo={enc(repo)}")) == [f"your repo ({repo}) @ url:?repo"]
    hashed = hashlib.sha256(repo.encode()).hexdigest()
    assert where(scan(category="telemetry", url=f"/collect?p={hashed}")) == [f"your repo ({repo}) @ url:?p (sha256)"]


SAMPLES = {
    "GitHub token": "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
    "Anthropic API key": "sk-ant-" + "api03-" + "a" * 40,
    "AWS access key ID": "AKIA" + "IOSFODNN7EXAMPLE",
    "Slack token": "xoxb-" + "1234567890-abcdefghij",
    "Google API key": "AIza" + "c" * 35,
    "npm token": "npm_" + "d" * 36,
    "Stripe secret key": "sk_" + "live_" + "e" * 24,
    "private key": "-----BEGIN OPENSSH PRIVATE KEY-----",
    "JWT": ".".join(["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"]),
}


@pytest.mark.parametrize("kind", list(SAMPLES))
def test_well_known_formats_are_detected(kind):
    value = SAMPLES[kind]
    result = scan(content_type="application/json", body=json.dumps({"note": f"found {value} in a file"}).encode())
    assert [(f["name"], f["class"], f["detail"]) for f in result["findings"]] == [(kind, "leak", "$.note")]
    assert value[8:] not in json.dumps(result)


def test_detected_token_is_one_tripwire_and_has_a_home():
    token = SAMPLES["GitHub token"]
    a = scan(host="a.example", headers=[("Authorization", f"token {token}")])["findings"][0]
    b = scan(host="b.example", headers=[("Authorization", f"token {token}")])["findings"][0]
    assert a["wire"] == b["wire"]
    assert (a["class"], a["belongs"]) == ("leak", "github.com")
    known = scan(headers=[("Authorization", f"Bearer {FAKE['token']}")])
    assert [f["label"] for f in known["findings"]] == ["FAKE_API_TOKEN (env)"]


def test_ordinary_traffic_produces_no_findings():
    result = scan(
        url="/packages/left-pad?version=1.3.0",
        headers=[("User-Agent", "npm/11.5.1 node/v24.6.0 darwin arm64"), ("Accept", "application/json"),
                 ("If-None-Match", '"a1b2c3d4e5f60718293a4b5c6d7e8f90"')],
        content_type="application/json",
        body=json.dumps({"name": "left-pad", "dist": {"shasum": "da39a3ee5e6b4b0d3255bfef95601890afd80709"}, "sk": "sk-not-long-enough"}).encode(),
    )
    assert result["findings"] == []
    assert list(result["ids"]) == []


def test_mask_names_values_instead_of_repeating_them():
    masked = scanner.mask(f"/u/{FAKE['username']}?email={enc(FAKE['email'])}&t={FAKE['token']}&api_key=whatever&page=2")
    assert masked == "/u/‹your OS username›?email=‹your git email›&t=‹secret›&api_key=‹secret›&page=2"
    assert "A1b2" not in scanner.mask("Bearer " + SAMPLES["GitHub token"])


def test_redaction_rewrites_url_headers_and_compressed_bodies():
    request = {
        "url": f"/v1/collect?email={enc(FAKE['email'])}",
        "headers": [("User-Agent", f"tool/1 ({FAKE['email']})"), ("X-Machine", FAKE["uuid"])],
        "content_encoding": "gzip",
        "body": gzip.compress(json.dumps({"name": FAKE["name"], "host": FAKE["hostname"], "home": FAKE["home"], "token": FAKE["token"]}).encode()),
    }
    scrubbed = scanner.redact_request(request)
    assert sorted(scrubbed) == ["w1", "w2", "w5", "w6"]
    assert request["url"] == "/v1/collect?email=redacted%40example.invalid"
    assert [tuple(h) for h in request["headers"]] == [("User-Agent", "tool/1 (redacted@example.invalid)"), ("X-Machine", "REDACTED-DEVICE-ID")]
    assert json.loads(gzip.decompress(request["body"])) == {"name": "Redacted Name", "host": "redacted-host", "home": FAKE["home"], "token": FAKE["token"]}
    assert request["body_changed"] is True
    clean = {"url": "/ok", "headers": [("Accept", "*/*")], "body": b"nothing here"}
    assert len(scanner.redact_request(clean)) == 0
    assert "body_changed" not in clean


def test_redaction_finds_every_spelling_the_scanner_reads():
    wires = fake_wires() + [
        {"id": "w10", "kind": "name", "label": "accented name", "labels": [], "value": "Łukasz Núñez", "severity": "high"},
        {"id": "w11", "kind": "email", "label": "tagged email", "labels": [], "value": "lu+tag@example.com", "severity": "high"},
        {"id": "w12", "kind": "custom", "label": "watched", "labels": [], "value": 'CORP\\lu "x" 😀/y', "severity": "high"},
    ]
    s = Scanner(wires)
    rng = random.Random(7)

    def personal(request):
        full = {"host": "h.example", "category": "other", "headers": []}
        full.update(request)
        return sorted(f["wire"] for f in s.scan_request(full)["findings"])

    def percent(text, plus):
        out = []
        for b in text.encode("utf-8"):
            ch = chr(b)
            if ch == " " and plus and rng.randrange(2):
                out.append("+")
            elif (ch.isascii() and (ch.isalnum() or ch == ".")) and rng.randrange(3):
                out.append(ch)
            else:
                digits = f"{b:02x}"
                out.append("%" + (digits.upper() if rng.randrange(2) else digits))
        return "".join(out)

    def json_spell(text):
        inner = json.dumps(text, ensure_ascii=False)[1:-1]
        parts = []
        i = 0
        while i < len(inner):
            part = inner[i:i + 2] if inner[i] == "\\" else inner[i]
            i += len(part)
            if part[0] == "\\" or rng.randrange(3):
                parts.append("\\/" if part == "/" and rng.randrange(2) else part)
            else:
                units = part.encode("utf-16-be")
                parts.append("".join(f"\\u{int.from_bytes(units[j:j + 2], 'big'):04x}" for j in range(0, len(units), 2)))
        return "".join(parts)

    values = {"w1": [FAKE["email"]], "w2": [FAKE["name"], "JANE doe"], "w5": [FAKE["hostname"]], "w10": ["Łukasz Núñez"],
              "w11": ["lu+tag@example.com"], "w12": ['CORP\\lu "x" 😀/y'],
              "w6": [FAKE["uuid"], FAKE["uuid"].lower(), FAKE["uuid"].replace("-", "")],
              "w7": [FAKE["mac"], "A4-83-E7-12-34-56", "a483e7123456"]}
    for wid, spellings in values.items():
        for value in spellings:
            for _ in range(10):
                requests = [
                    {"url": f"/x?v={percent(value, True)}&z=1"},
                    {"url": f"/{percent(value, False)}/x"},
                    {"url": "/x", "headers": [("Referer", f"https://a.test/?v={percent(value, True)}")]},
                    {"url": "/x", "content_type": "application/x-www-form-urlencoded", "body": f"a=1&v={percent(value, True)}&z=1".encode()},
                    {"url": "/x", "content_type": "application/json", "body": ('{"v":"<' + json_spell(value) + '>"}').encode()},
                ]
                if wid != "w12":
                    requests.append({"url": "/x", "headers": [("User-Agent", f"agent ({value})".encode().decode("latin-1"))]})
                for request in requests:
                    request.setdefault("headers", [])
                    sent = repr(request)
                    assert wid in personal(request), f"seen: {sent}"
                    assert wid in s.redact_request(request), f"redacted: {sent}"
                    assert personal(request) == [], f"gone: {sent} -> {request}"


def test_redaction_leaves_lookalikes_alone():
    for content_type, text in [("application/json", '{"v":"\\\\u004aane Doe"}'), ("application/json", '{"v":"Jane\\\\u0020Doe"}'),
                               ("application/json", '{"v":"Jane+Doe"}'), ("text/plain", "Jane+Doe")]:
        request = {"url": "/", "headers": [], "content_type": content_type, "body": text.encode()}
        assert len(scanner.redact_request(request)) == 0, text
        assert request["body"].decode() == text


def test_mask_hides_a_value_however_spelled():
    secret = "ab/cd+efgh0123456789=="
    s = Scanner(fake_wires() + [{"id": "w13", "kind": "secret", "label": "KEY", "labels": [], "value": secret, "severity": "high"}])
    assert s.mask("/Jane+Doe?n=%4aane%20Doe&m=a483e7123456&t=2") == "/‹your name›?n=‹your name›&m=‹MAC address (en0)›&t=2"
    assert s.mask(f"/x?data={enc(secret)}") == "/x?data=‹secret›"
    label = 'watched value "Zed Quux"'
    watching = Scanner([{"id": "w1", "kind": "custom", "label": label, "labels": [], "value": "Zed Quux", "severity": "high"}])
    assert watching.mask("/x?n=Zed+Quux&m=Zed%20Quux Zed Quux") == f"/x?n=‹{label}›&m=‹{label}› ‹{label}›"


def test_names_outside_latin1_found_in_escaped_json():
    s = Scanner([{"id": "w1", "kind": "name", "label": "n", "labels": [], "value": "Łukasz", "severity": "high"}])
    result = s.scan_request({"host": "h.example", "category": "other", "url": "/", "headers": [],
                             "content_type": "application/json", "body": b'{"v":"\\u0141ukasz"}'})
    assert [f["detail"] for f in result["findings"]] == ["$.v"]


# --- hardening ---------------------------------------------------------------

# Python is slower than V8 at this; the limits guard against runaway
# (quadratic or worse) behaviour, not against a slow machine.
LIMIT = float(os.environ.get("BLAB_TIME_LIMIT", "6"))


def timed(fn):
    started = time.perf_counter()
    value = fn()
    return time.perf_counter() - started, value


@pytest.mark.parametrize("unit", ["eyJ-", "eyJaaaaaaaaaaaa-", "sk-", "AKIA", "github_pat_", "hf_" + "a" * 40 + "_", FAKE["email"][:-1]])
def test_hostile_input_cannot_stall_a_scan(unit):
    size = 512 * 1024
    text = (unit * (size // len(unit) + 1))[:size]
    for request in [dict(body=text.encode(), content_type="text/plain"),
                    dict(body=json.dumps({"note": text}).encode(), content_type="application/json"),
                    dict(headers=[("X-Big", text)]),
                    dict(url=f"/x?q={text}")]:
        seconds, _ = timed(lambda: scan(**request))
        assert seconds < LIMIT, f"{unit[:16]!r} in {list(request)[0]} took {seconds:.1f}s"


def test_masking_is_bounded():
    size = 256 * 1024
    for unit in ["token", "&atoken", "eyJ-", "?password", "Bearer "]:
        seconds, masked = timed(lambda: scanner.mask("/api/x?" + unit * (size // len(unit))))
        assert seconds < LIMIT
        assert len(masked) <= 2049
    seconds, command = timed(lambda: scanner.mask_command(["tool", "--token", "x" * size, "--note=" + "eyJ-" * (size // 4)] + ["arg"] * 500))
    assert seconds < LIMIT
    assert len(command) <= 2049
    assert command.startswith("tool --token ‹secret›")


def test_awkward_structures():
    cases = {
        "nested 100,000 deep": dict(body=b"[" * 100000 + b"]" * 100000, content_type="application/json"),
        "200,000 keys": dict(category="telemetry", body=json.dumps({f"k{i}": f"v{i}" for i in range(200000)}).encode(), content_type="application/json"),
        "one 1 MB key": dict(category="telemetry", body=json.dumps({"user_id_" * 125000: FAKE["email"]}).encode(), content_type="application/json"),
        "50,000 query parameters": dict(url="/x?" + "&".join(f"session_id{i}=v" for i in range(50000))),
        "64 MB of zeros, gzipped": dict(body=gzip.compress(bytes(64 * 1024 * 1024)), content_encoding="gzip", content_type="application/json"),
        "not really gzip": dict(body=b"\x1f\x8b" + os.urandom(5000), content_encoding="gzip"),
        "random bytes": dict(body=os.urandom(300000), content_type="application/json"),
    }
    for name, request in cases.items():
        seconds, result = timed(lambda: scan(**request))
        assert seconds < LIMIT, f"{name} took {seconds:.1f}s"
        assert isinstance(result["findings"], list)
        assert len(json.dumps(result, default=list)) < 200000, name
    big = scan(**cases["one 1 MB key"])
    assert [f["label"] for f in big["findings"]] == ["your git email"]
    assert len(big["findings"][0]["detail"]) <= 80


def test_changing_credentials_are_counted_together():
    s = Scanner(fake_wires())
    labels = set()
    for i in range(200):
        jwt = ".".join(["eyJhbGciOiJIUzI1NiJ9", f"eyJzdWIiOiIke{i:08d}In0", base64.urlsafe_b64encode(os.urandom(24)).decode().rstrip("=")])
        for f in s.scan_request({"host": "api.example", "category": "other", "url": "/", "headers": [("Authorization", f"Bearer {jwt}")]})["findings"]:
            labels.add(f["label"])
    assert len(labels) == 26
    assert "JWT (several others)" in labels
    assert len(s._detected) <= 26


def test_absurd_number_of_secrets_is_capped():
    many = [{"id": f"s{i}", "kind": "secret", "label": f"SECRET_{i} (env)", "labels": [],
             "value": base64.urlsafe_b64encode(os.urandom(24)).decode(), "severity": "high"} for i in range(1000)]
    s = Scanner(fake_wires() + many)
    assert s.ignored_secrets == 601
    assert len([w for w in s.wires if w["kind"] == "secret"]) == 400
    assert len([w for w in s.wires if w["kind"] != "secret"]) == len(fake_wires()) - 1
    first = next(w for w in s.wires if w["kind"] == "secret")
    hit = s.scan_request({"host": "h.example", "category": "other", "url": f"/x?v={first['value']}", "headers": []})
    assert len(hit["findings"]) == 1
