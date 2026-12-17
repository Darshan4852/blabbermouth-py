"""Scans one outgoing request (URL, headers, body) for tripwires and for
things that look like credentials, and says where each one was found."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import quote, unquote

from . import compression
from .homes import Homes
from .matcher import Hit, Matcher, Pattern
from .spelling import decode_percent, decodings, plain_forms, spelling_pattern
from .tokens import find_tokens
from .tripwires import build_patterns

MAX_INFLATED = 16 * 1024 * 1024
MAX_JSON_BYTES = 8 * 1024 * 1024
MAX_WALK_NODES = 50000
MAX_PATTERN_TEXT = 2 * 1024 * 1024
MAX_SECRETS = 400
MAX_DETECTED_PER_TYPE = 25  # distinct credentials of one format tracked individually
MAX_KEPT_TEXT = 2048  # longest path or command line kept in a record
MAX_MASK_INPUT = 16 * 1024

SECRET_PARAM = re.compile(r"token|secret|password|passwd|signature|credential|api[-_]?key|apikey|auth", re.I)
AUTH_HEADER = re.compile(
    r"(^|-)(authorization|auth|token|api-?key|apikey|key|secret|cookie|session|credentials?|password|signature|csrf|xsrf)(-|$)",
    re.I)
CREDENTIAL_KEY = re.compile(
    r"(^|[_.\-\[])(password|passwd|pwd|secret|token|api_?key|apikey|key|credentials?|refresh_token|access_token|"
    r"id_token|client_secret|assertion|code|auth|authorization|jwt|bearer|session|cookie)\]?$", re.I)
# The part of a request to an LLM API that the model reads.
PROMPT_PATH = re.compile(
    r"^\$(\.request)?\.(messages|input|contents?|system|systemInstruction|system_instruction|prompt|instructions)(?![\w$])",
    re.A)
ID_KEY = re.compile(
    r"^(.*[_.\-])?(anonymous_?id|anon_?id|distinct_?id|device_?id|machine_?id|install(ation)?_?id|client_?id|user_?id|"
    r"session_?id|visitor_?id|hardware_?id|host_?id|uuid|guid|fingerprint|mac_?address|hostname|host_?name|user_?name|"
    r"username|email|ip_?address|os_?user|project_?id|org(anization)?_?id|account_?id|tenant_?id)$", re.I | re.S)
_SIMPLE_KEY = re.compile(r"^[A-Za-z_$][\w$]*$", re.A)


def latin1(text: str) -> bytes:
    """A string that holds one char per byte, back to the bytes."""
    try:
        return text.encode("latin-1")
    except UnicodeEncodeError:
        return bytes(ord(c) & 0xFF for c in text)


def utf8(text: str) -> bytes:
    return text.encode("utf-8", "surrogatepass")


def decode_body(buf: Optional[bytes], content_encoding: str = "") -> Dict[str, Any]:
    """Undo Content-Encoding (or a sniffed compression format) so the body can be
    searched. Truncated input is tolerated: this only ever reads."""
    if not buf:
        return {"data": buf or b"", "encoding": ""}
    parts = [s.strip() for s in str(content_encoding or "").lower().split(",") if s.strip()]
    declared = parts[-1] if parts else ""
    if declared in ("gzip", "x-gzip") or buf[:2] == b"\x1f\x8b":
        out = compression.inflate(buf, 16 + 15, MAX_INFLATED)
        if out is not None:
            return {"data": out, "encoding": "gzip"}
    if declared == "deflate" or (buf[:1] == b"\x78" and len(buf) > 1 and buf[1] in (0x01, 0x5E, 0x9C, 0xDA)):
        out = compression.inflate(buf, 15, MAX_INFLATED)
        if out is None and declared == "deflate":
            out = compression.inflate(buf, -15, MAX_INFLATED)
        if out is not None:
            return {"data": out, "encoding": "deflate"}
    if declared == "br":
        out = compression.brotli_decompress(buf, MAX_INFLATED)
        if out is not None:
            return {"data": out, "encoding": "br"}
    if declared == "zstd" or buf[:4] == b"\x28\xb5\x2f\xfd":
        out = compression.zstd_decompress(buf, MAX_INFLATED)
        if out is not None:
            return {"data": out, "encoding": "zstd"}
    result: Dict[str, Any] = {"data": buf, "encoding": ""}
    if declared and declared != "identity":
        result["undecoded"] = declared
    return result


def encode_body(data: bytes, encoding: str) -> bytes:
    return compression.compress(data, encoding)


def decode_grpc(buf: bytes, grpc_encoding: Optional[str] = None) -> bytes:
    """gRPC bodies are length-prefixed messages, each optionally compressed."""
    parts = []
    offset = 0
    while offset + 5 <= len(buf):
        compressed = buf[offset] == 1
        length = int.from_bytes(buf[offset + 1:offset + 5], "big")
        end = min(len(buf), offset + 5 + length)
        message = buf[offset + 5:end]
        if compressed:
            message = decode_body(message, grpc_encoding or "gzip")["data"]
        parts.append(message)
        offset = end
    return b"".join(parts) if parts else buf


def safe_decode_uri_component(s: str) -> str:
    text = s.replace("+", " ")
    try:
        return unquote(text, errors="strict")
    except UnicodeDecodeError:
        # Decode what we can, byte by byte.
        return re.sub(r"%([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), text)


def encode_uri_component(s: str) -> str:
    return quote(s, safe="-_.!~*'()")


def _replace_outside_tags(text: str, pattern: "re.Pattern[str]", tag: str) -> str:
    """A tag such as ‹watched value "x"› can itself contain the value."""
    combined = re.compile("‹[^‹›]{0,200}›|" + pattern.pattern, pattern.flags)
    return combined.sub(lambda m: m.group(0) if m.group(0).startswith("‹") and m.group(0).endswith("›") else tag, text)


def _odd_backslashes_before(text: str, index: int) -> bool:
    start = index
    while start > 0 and text[start - 1] == "\\":
        start -= 1
    return (index - start) % 2 == 1


def format_path(path: str) -> str:
    """"$.messages[12].content[0].text" -> "$.messages[].content[].text"."""
    general = re.sub(r"\[\d+\]", "[]", path)
    return general[:28] + "…" + general[-28:] if len(general) > 60 else general


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


Record = Callable[..., None]


class Scanner:
    def __init__(self, wires: Optional[List[Dict[str, Any]]] = None, homes: Optional[Dict[str, Any]] = None) -> None:
        wires = list(wires or [])
        # A few hundred secrets is far more than a real environment holds;
        # beyond that the extra ones are left out.
        secrets = [w for w in wires if w["kind"] == "secret"]
        self.ignored_secrets = max(0, len(secrets) - MAX_SECRETS)
        if self.ignored_secrets:
            keep = {id(w) for w in secrets[:MAX_SECRETS]}
            wires = [w for w in wires if w["kind"] != "secret" or id(w) in keep]
        self.wires = wires
        self.matcher = Matcher(build_patterns(wires))
        self._known_secrets = {w["value"] for w in wires if w["kind"] == "secret"}
        self._detected: Dict[str, Dict[str, Any]] = {}
        self._detected_count: Dict[str, int] = {}
        self._redactors: Optional[List[Dict[str, Any]]] = None
        homes = homes or {}
        self.homes = Homes(configured=homes.get("configured"), trust=homes.get("trust") or [])
        self._homes_of: Dict[str, Optional[List[str]]] = {}
        self._values = {w["id"]: w["value"] for w in wires}
        for wire in wires:
            if wire["kind"] == "secret":
                self._homes_of[wire["id"]] = self.homes.of_wire(wire)

    # --- pattern-detected credentials ----------------------------------------

    def _detected_wire(self, kind: str, value: str) -> Dict[str, Any]:
        fingerprint = hashlib.sha256(utf8(value)).hexdigest()[:12]
        wire = self._detected.get(fingerprint)
        if wire is not None:
            return wire
        # Some services use a new token on every request. Past a point they are
        # counted together rather than one entry each.
        homes = self.homes.of_token(kind, value)
        seen = self._detected_count.get(kind, 0) + 1
        self._detected_count[kind] = seen
        if seen > MAX_DETECTED_PER_TYPE:
            key = f"others:{kind}:{homes[0] if homes else ''}"
            wire = self._detected.get(key)
            if wire is None:
                wire = {"id": f"dx{len(self._detected) + 1}", "kind": "secret", "detected": True,
                        "label": f"{kind} (several others)", "labels": [], "severity": "high", "name": kind}
                self._detected[key] = wire
                self._homes_of[wire["id"]] = homes
            return wire
        prefix = re.match(r"^[A-Za-z_-]{2,12}[_-]", value[:16])
        wire = {
            "id": f"d{len(self._detected) + 1}",
            "kind": "secret",
            "detected": True,
            "label": f"{kind}{' ' + prefix.group(0) + '…' if prefix else ''} #{fingerprint[:6]}",
            "labels": [],
            "severity": "high",
            "name": kind,
        }
        self._detected[fingerprint] = wire
        self._homes_of[wire["id"]] = homes
        return wire

    def _scan_tokens(self, text: str, add: Callable[[Dict[str, Any], str, int], None]) -> None:
        if not text or len(text) < 16:
            return
        for token in find_tokens(text):
            value = text[token["start"]:token["end"]]  # type: ignore[misc]
            if value in self._known_secrets:
                continue
            add(self._detected_wire(str(token["type"]), value), "plain", int(token["start"]))  # type: ignore[arg-type]

    # --- the scan ---------------------------------------------------------------

    def scan_request(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """request: {host, category, url, headers: [(name, value)], body, content_encoding,
        content_type, grpc_encoding, body_truncated}"""
        findings: Dict[str, Dict[str, Any]] = {}
        ids: Set[str] = set()
        category = request.get("category") or "other"
        host = request.get("host") or ""

        def record(wire: Dict[str, Any], encoding: str, where: str, detail: str, count: int = 1) -> None:
            if wire["kind"] == "project" and category in ("code", "llm"):
                return  # cloning your own repo is not a leak
            if wire["kind"] == "username" and category == "code" and where == "url":
                return  # nor is your account name in its own URL
            key = f"{wire['id']}|{encoding}|{where}|{detail}"
            existing = findings.get(key)
            if existing is not None:
                existing["count"] += count
                return
            fate = self.homes.judge(self._homes_of.get(wire["id"]), host, category) if wire["kind"] == "secret" else None
            cls = self._classify(wire, where, detail, category, fate)
            finding: Dict[str, Any] = {
                "wire": wire["id"],
                "kind": wire["kind"],
                "label": wire["label"],
            }
            if wire.get("name") is not None:
                finding["name"] = wire["name"]
            finding.update({
                "detected": bool(wire.get("detected")),
                "encoding": encoding,
                "where": where,
                "detail": detail,
                "count": count,
                "severity": wire["severity"],
                "class": cls,
            })
            if cls == "credential":
                finding["verified"] = fate == "home"
            if fate == "away":
                finding["belongs"] = (self._homes_of.get(wire["id"]) or [""])[0]
            findings[key] = finding

        def scan_text(text: str, where: str, detail: str) -> None:
            if not text:
                return
            hits = self.matcher.scan(latin1(text))
            if "%" in text or "+" in text:
                # The same occurrence can show up in both the raw and the decoded text; count it once.
                for decoded in decodings(text):
                    for pattern, hit in self.matcher.scan(latin1(decoded)).items():
                        raw = hits.get(pattern)
                        if raw is None or hit.count > raw.count:
                            hits[pattern] = hit
            for pattern, hit in hits.items():
                record(pattern.wire, pattern.encoding, where, detail, hit.count)
            self._scan_tokens(text, lambda wire, encoding, _i: record(wire, encoding, where, detail))

        # URL: path, then each query parameter.
        url = str(request.get("url") or "")
        query_at = url.find("?")
        scan_text(url if query_at == -1 else url[:query_at], "url", "path")
        if query_at != -1:
            for pair in url[query_at + 1:].split("&"):
                eq = pair.find("=")
                name = safe_decode_uri_component(pair if eq == -1 else pair[:eq])
                scan_text("" if eq == -1 else pair[eq + 1:], "url", f"?{name}")
                if len(name) <= 64 and ID_KEY.match(name):
                    ids.add(name)

        for name, value in request.get("headers") or []:
            if not name or name[0] == ":":
                continue
            scan_text(str(value), "header", name.lower())

        body_note = None
        if request.get("body"):
            body_note = self._scan_body(request, category, record, ids)

        # A home directory path (and often a repo name) contains the username;
        # reporting both for the same spot says one thing twice.
        for key in list(findings):
            finding = findings[key]
            if finding["kind"] != "username" or finding["encoding"] != "plain":
                continue
            username = (self._values.get(finding["wire"]) or "").lower()
            covered = 0
            for other in findings.values():
                if other["kind"] not in ("homedir", "project") or other["encoding"] != "plain":
                    continue
                if other["where"] != finding["where"] or other["detail"] != finding["detail"]:
                    continue
                if username in (self._values.get(other["wire"]) or "").lower():
                    covered += other["count"]
            if covered >= finding["count"]:
                del findings[key]
            else:
                finding["count"] -= covered

        result: Dict[str, Any] = {"findings": list(findings.values()), "ids": sorted(ids)}
        if body_note:
            result["bodyNote"] = body_note
        return result

    def _scan_body(self, request: Dict[str, Any], category: str, record: Record, ids: Set[str]) -> Optional[str]:
        content_type = str(request.get("content_type") or "").lower()
        decoded = decode_body(request["body"], request.get("content_encoding") or "")
        data: bytes = decoded["data"]
        undecoded = decoded.get("undecoded")
        if content_type.startswith("application/grpc") or content_type.startswith("application/connect+"):
            data = decode_grpc(data, request.get("grpc_encoding"))

        raw_hits = self.matcher.scan(data)
        text = (data if len(data) <= MAX_PATTERN_TEXT else data[:MAX_PATTERN_TEXT]).decode("latin-1")
        token_hits: List[Tuple[Dict[str, Any], str, int]] = []
        self._scan_tokens(text, lambda wire, encoding, index: token_hits.append((wire, encoding, index)))

        looks_json = "json" in content_type or data[:1] in (b"{", b"[")
        has_escapes = looks_json and ("\\u" in text or "\\/" in text)
        want_ids = category != "llm" and looks_json
        attributed: Set[str] = set()

        if looks_json and len(data) <= MAX_JSON_BYTES and (raw_hits or token_hits or has_escapes or want_ids):
            parsed = self._parse_json(data)
            if parsed is not _NOTHING:
                def visit(path: str, key: str, value: Any) -> None:
                    if (want_ids and key and len(key) <= 64 and ID_KEY.match(key)
                            and (_is_number(value) or (isinstance(value, str) and len(value) >= 3))):
                        ids.add(key)
                    if not isinstance(value, str) or len(value) < 4:
                        return
                    if not raw_hits and not token_hits and not has_escapes:
                        return
                    for pattern, hit in self.matcher.scan(utf8(value)).items():
                        attributed.add(f"{pattern.wire['id']}|{pattern.encoding}")
                        record(pattern.wire, pattern.encoding, "body", format_path(path), hit.count)
                    if token_hits:
                        def add(wire: Dict[str, Any], encoding: str, _i: int) -> None:
                            attributed.add(f"{wire['id']}|{encoding}")
                            record(wire, encoding, "body", format_path(path))
                        self._scan_tokens(value, add)

                self._walk(parsed, visit)
        elif "x-www-form-urlencoded" in content_type and len(data) <= MAX_PATTERN_TEXT:
            for pair in text.split("&"):
                eq = pair.find("=")
                if eq == -1:
                    continue
                name = safe_decode_uri_component(pair[:eq])
                value = decode_percent(pair[eq + 1:])
                if len(name) <= 64 and ID_KEY.match(name) and len(value) >= 3:
                    ids.add(name)
                for pattern, hit in self.matcher.scan(latin1(value)).items():
                    attributed.add(f"{pattern.wire['id']}|{pattern.encoding}")
                    record(pattern.wire, pattern.encoding, "body", name, hit.count)

                def add_form(wire: Dict[str, Any], encoding: str, _i: int, name: str = name) -> None:
                    attributed.add(f"{wire['id']}|{encoding}")
                    record(wire, encoding, "body", name)
                self._scan_tokens(value, add_form)

        # Anything found in the raw bytes that could not be pinned to a field.
        for pattern, hit in raw_hits.items():
            if f"{pattern.wire['id']}|{pattern.encoding}" not in attributed:
                record(pattern.wire, pattern.encoding, "body", "", hit.count)
        for wire, encoding, _index in token_hits:
            if f"{wire['id']}|{encoding}" not in attributed:
                record(wire, encoding, "body", "")

        if undecoded:
            return f"body is {undecoded}-encoded and could not be decoded"
        if request.get("body_truncated"):
            return "body was larger than the scan limit; only the first part was scanned"
        return None

    @staticmethod
    def _parse_json(data: bytes) -> Any:
        text = data.decode("utf-8", "replace")
        try:
            direct = json.loads(text)
            if direct is not None:
                return direct
        except (ValueError, RecursionError):
            pass
        # Newline-delimited JSON (analytics batches, Sentry envelopes).
        lines = [line for line in text.split("\n") if line.strip()]
        if 1 < len(lines) <= 5000:
            parsed = []
            for line in lines:
                try:
                    value = json.loads(line)
                except (ValueError, RecursionError):
                    continue
                if value is not None:
                    parsed.append(value)
            if parsed:
                return parsed
        return _NOTHING

    @staticmethod
    def _walk(root: Any, visit: Callable[[str, str, Any], None]) -> None:
        nodes = 0
        stack: List[Tuple[Any, str, str]] = [(root, "$", "")]
        while stack and nodes < MAX_WALK_NODES:
            value, path, key = stack.pop()
            nodes += 1
            if not isinstance(value, (dict, list)):
                visit(path, key, value)
                continue
            # Children beyond the budget are never visited, so they are not queued either.
            room = MAX_WALK_NODES - nodes - len(stack)
            if room <= 0:
                continue
            if isinstance(value, list):
                for i in range(min(len(value), room) - 1, -1, -1):
                    stack.append((value[i], f"{path}[{i}]", key))
            else:
                keys = list(value)
                for i in range(min(len(keys), room) - 1, -1, -1):
                    k = keys[i]
                    if len(k) <= 64 and _SIMPLE_KEY.match(k):
                        child = f"{path}.{k}"
                    else:
                        shown = k if len(k) <= 64 else k[:61] + "..."
                        child = f"{path}[{json.dumps(shown, ensure_ascii=False)}]"
                    stack.append((value[k], child, k))

    # leak        personal data or a secret going somewhere it has no business going
    # credential  a secret used the way credentials are used, on a server it
    #             belongs to or one that cannot be checked
    # prompt      personal data inside a request to an LLM API
    @staticmethod
    def _classify(wire: Dict[str, Any], where: str, detail: str, category: str, fate: Optional[str]) -> str:
        if wire["kind"] == "secret":
            # What the field is called says nothing about who is reading it.
            if fate == "away":
                return "leak"
            if category == "llm" and where == "body" and PROMPT_PATH.match(detail):
                return "leak"
            if where == "header" and AUTH_HEADER.search(detail):
                return "credential"
            if where == "url" and detail.startswith("?") and CREDENTIAL_KEY.search(detail[1:]):
                return "credential"
            if where == "body" and detail and CREDENTIAL_KEY.search(re.sub(r"\[\d+\]$", "", detail)):
                return "credential"
            if wire.get("detected") and wire.get("name") == "JWT" and where != "body":
                return "credential"
            return "leak"
        if category == "llm" and where in ("body", "ws"):
            return "prompt"
        return "leak"

    # --- masking -----------------------------------------------------------------

    def mask(self, text: Optional[str]) -> Optional[str]:
        """Text that is kept (request paths in the report and the saved run) must
        not become a copy of what was watched for. Secrets are replaced outright;
        personal values by the name of their tripwire."""
        if not text:
            return text
        out = str(text)
        clipped = len(out) > MAX_MASK_INPUT
        if clipped:
            out = out[:MAX_MASK_INPUT]

        tokens = find_tokens(out)
        if tokens:
            rebuilt = []
            last = 0
            for token in tokens:
                rebuilt.append(out[last:token["start"]] + "‹secret›")  # type: ignore[misc]
                last = int(token["end"])  # type: ignore[arg-type]
            out = "".join(rebuilt) + out[last:]

        for wire in self.wires:
            value = wire.get("value")
            if not value or len(value) < 4:
                continue
            if wire["kind"] == "secret":
                if value in out:
                    out = out.replace(value, "‹secret›")
            elif wire["kind"] != "project":
                tag = f"‹{wire['label']}›"
                for form in dict.fromkeys([value, encode_uri_component(value)]):
                    if form.lower() in out.lower():
                        out = _replace_outside_tags(out, re.compile(re.escape(form), re.I), tag)

        # The rest of what the scanner can read: "+" for a space, and characters
        # percent-encoded one by one. Only values that are there are looked for.
        if re.search(r"[%+]", out):
            present: Dict[str, Dict[str, Any]] = {}
            for decoded in decodings(out):
                for pattern in self.matcher.scan(latin1(decoded)):
                    if pattern.encoding == "plain":
                        present[pattern.wire["id"]] = pattern.wire
            for wire in present.values():
                if wire["kind"] == "project" or len(wire["value"]) < 4:
                    continue
                secret = wire["kind"] == "secret"
                for form in plain_forms(wire):
                    out = _replace_outside_tags(out, spelling_pattern(form, plus=True, ignore_case=not secret),
                                                "‹secret›" if secret else f"‹{wire['label']}›")

        # Query parameters that are credentials by name (the name has a bounded length).
        out = re.sub(r"([?&])([^=&#\s\"']{1,128})=([^&#\s\"']*)",
                     lambda m: f"{m.group(1)}{m.group(2)}=‹secret›" if SECRET_PARAM.search(m.group(2)) else m.group(0),
                     out)
        if len(out) > MAX_KEPT_TEXT or clipped:
            out = out[:MAX_KEPT_TEXT] + "…"
        return out

    _SECRET_FLAG = re.compile(
        r"^--?[\w-]{0,40}(token|password|passwd|secret|api[-_]?key|apikey|auth|credential|bearer)[\w-]{0,40}$", re.I | re.A)

    def mask_command(self, argv: List[str]) -> str:
        """A command line made safe to print and store."""
        out = []
        argv = [str(a)[:4096] for a in list(argv)[:64]]
        for i, arg in enumerate(argv):
            previous = argv[i - 1] if i > 0 else ""
            assignment = re.match(r"^(--?[\w-]{1,80})=", arg, re.A)
            if self._SECRET_FLAG.match(previous) and not arg.startswith("-"):
                arg = "‹secret›"
            elif assignment and self._SECRET_FLAG.match(assignment.group(1)):
                arg = f"{assignment.group(1)}=‹secret›"
            elif re.match(r"^(authorization|proxy-authorization|cookie|x-api-key|api-key|x-auth-token)\s*:", arg, re.I):
                arg = f"{arg[:arg.index(':') + 1]} ‹secret›"
            elif previous in ("-u", "--user") and ":" in arg:
                arg = f"{arg[:arg.index(':') + 1]}‹secret›"
            out.append(json.dumps(arg, ensure_ascii=False) if re.search(r"[\s\"']", arg) else arg)
        joined = re.sub(r"\b(bearer|token)\s+[A-Za-z0-9._~+/=-]{12,}", lambda m: f"{m.group(1)} ‹secret›",
                        " ".join(out), flags=re.I)
        return self.mask(joined) or ""

    # --- redaction ---------------------------------------------------------------

    _REPLACEMENT = {
        "email": "redacted@example.invalid",
        "name": "Redacted Name",
        "hostname": "redacted-host",
        "device": "REDACTED-DEVICE-ID",
        "custom": "REDACTED",
    }

    def _build_redactors(self) -> List[Dict[str, Any]]:
        redactors = []
        for wire in self.wires:
            replacement = self._REPLACEMENT.get(wire["kind"])
            if not replacement:
                continue
            for value in plain_forms(wire):
                redactors.append({
                    "wire": wire,
                    "length": len(value),
                    "replacement": replacement,
                    "text": spelling_pattern(value),
                    "form": spelling_pattern(value, plus=True) if " " in value else None,
                })
        redactors.sort(key=lambda r: -r["length"])
        return redactors

    def redact_text(self, text: str, form: bool = False) -> Tuple[str, Set[str]]:
        """Replace personal values in a latin-1 string, however they are spelled.
        ``form`` says that "+" may stand for a space."""
        if self._redactors is None:
            self._redactors = self._build_redactors()
        wires: Set[str] = set()
        out = text
        for r in self._redactors:
            if len(out) < r["length"]:
                continue
            pattern = (form and r["form"]) or r["text"]

            def replace(m: "re.Match[str]", r: Dict[str, Any] = r) -> str:
                found = m.group(0)
                # "\\\\u0041" in JSON is a backslash and "u0041", not an escape.
                if found[0] == "\\" and _odd_backslashes_before(m.string, m.start()):
                    return found
                wires.add(r["wire"]["id"])
                # Written the way the value was, so it stays valid where it is.
                if re.search(r"%[0-9a-f]{2}", found, re.I):
                    return encode_uri_component(r["replacement"])
                if form and "+" in found and "+" not in r["wire"]["value"]:
                    return r["replacement"].replace(" ", "+")
                return r["replacement"]

            out = pattern.sub(replace, out)
        return out, wires

    def redact_request(self, request: Dict[str, Any]) -> Set[str]:
        """Redact a request in place. Returns the ids of the wires scrubbed."""
        scrubbed: Set[str] = set()

        def apply(text: str, form: bool) -> str:
            out, wires = self.redact_text(text, form)
            scrubbed.update(wires)
            return out

        request["url"] = apply(request.get("url") or "", True)
        request["headers"] = [(name, value if name[:1] == ":" else apply(str(value), True))
                              for name, value in request.get("headers") or []]
        if request.get("body"):
            decoded = decode_body(request["body"], request.get("content_encoding") or "")
            if not decoded.get("undecoded"):
                before = decoded["data"].decode("latin-1")
                after = apply(before, "x-www-form-urlencoded" in str(request.get("content_type") or "").lower())
                if after != before:
                    request["body"] = encode_body(latin1(after), decoded["encoding"])
                    request["body_changed"] = True
        return scrubbed


class _Nothing:
    pass


_NOTHING = _Nothing()

__all__ = ["Scanner", "decode_body", "encode_body", "decode_grpc", "safe_decode_uri_component", "AUTH_HEADER",
           "CREDENTIAL_KEY", "ID_KEY", "Hit", "Pattern"]
