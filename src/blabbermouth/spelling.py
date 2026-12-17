"""The many ways one value can be written in a request.

"Jane Doe", "Jane+Doe", "%4Aane%20Doe", "Jane\\u0020Doe": the scanner undoes
these before it looks; redaction and masking have to find them in the text as
written. Texts here are "binary strings": one character per byte (latin-1).
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Pattern

_MAC_BARE = re.compile(r"^[0-9a-f]{12}$", re.I)
_UUID_BARE = re.compile(r"^[0-9a-f]{32}$", re.I)


def plain_forms(wire: Dict[str, Any]) -> List[str]:
    """MAC addresses and UUIDs are also written with other separators, or none."""
    value: str = wire["value"]
    forms: Dict[str, None] = {value: None}
    if wire.get("kind") == "device":
        bare = re.sub(r"[:-]", "", value)
        if wire.get("mac") and _MAC_BARE.match(bare):
            pairs = [bare[i:i + 2] for i in range(0, 12, 2)]
            for sep in (":", "-", ""):
                forms[sep.join(pairs)] = None
        elif _UUID_BARE.match(bare):
            forms[bare] = None
            forms[f"{bare[:8]}-{bare[8:12]}-{bare[12:16]}-{bare[16:20]}-{bare[20:]}"] = None
    elif wire.get("kind") == "homedir" and "\\" in value:
        forms[value.replace("\\", "\\\\")] = None
    return list(forms)


def _hex_any_case(digits: str) -> str:
    return re.sub(r"[a-f]", lambda m: f"[{m.group(0)}{m.group(0).upper()}]", digits)


def _utf16_units(c: str) -> List[int]:
    data = c.encode("utf-16-be", "surrogatepass")
    return [int.from_bytes(data[i:i + 2], "big") for i in range(0, len(data), 2)]


def _char_source(ch: str, plus: bool, ignore_case: bool) -> str:
    out: Dict[str, None] = {}
    cases = [ch.lower(), ch.upper()] if ignore_case and re.match(r"^[a-zA-Z]$", ch) else [ch]
    for c in cases:
        out[re.escape(c)] = None
        # As UTF-8 bytes, each one raw (one char per byte) or percent-encoded.
        data = c.encode("utf-8", "surrogatepass")
        parts = []
        for b in data:
            pct = "%" + _hex_any_case(f"{b:02x}")
            parts.append(pct if len(data) == 1 else f"(?:\\x{b:02x}|{pct})")
        out["".join(parts)] = None
        # As JSON escapes.
        out["".join("\\\\u" + _hex_any_case(f"{u:04x}") for u in _utf16_units(c))] = None
    if ch in ("/", '"'):
        out["\\\\" + re.escape(ch)] = None
    if ch == " " and plus:
        out["\\+"] = None
    return "(?:" + "|".join(out) + ")"


def spelling_pattern(value: str, *, plus: bool = False, ignore_case: bool = True) -> Pattern[str]:
    """A pattern that finds a value however it is spelled. With ``plus`` a
    space may also be a "+", as in query strings and form bodies."""
    source = []
    for part in re.findall(r"\\+|[^\\]", value, re.S):
        if part[0] == "\\":
            n = len(part)
            source.append(f"(?:\\\\{{{2 * n}}}|\\\\{{{n}}}|(?:%5[cC]){{{n}}}|(?:\\\\u005[cC]){{{n}}})")
        else:
            source.append(_char_source(part, plus, ignore_case))
    return re.compile("".join(source))


_PCT = re.compile(r"%([0-9a-fA-F]{2})")


def decode_percent(text: str, plus: bool = True) -> str:
    """Undo percent-encoding and "+" in text that holds one char per byte."""
    if plus:
        text = text.replace("+", " ")
    return _PCT.sub(lambda m: chr(int(m.group(1), 16)), text)


def decodings(text: str) -> List[str]:
    """A "+" outside a query string is just a "+": where both readings are possible, both are looked at."""
    out = [decode_percent(text)]
    if "+" in text and "%" in text:
        out.append(decode_percent(text, False))
    return out
