"""Recognises well-known credential formats in text.

Written by hand to be linear: one pass finds the places a token could start,
and each attempt either does a bounded amount of work or consumes what it
looked at. A regular expression for JSON Web Tokens took seconds on text like
"eyJ-eyJ-eyJ-..." in the Node version, which is why this exists.
"""

from __future__ import annotations

import re
from typing import Callable, Dict, List, Optional, Tuple

Accept = Callable[[int], bool]


def _digit(c: int) -> bool:
    return 48 <= c <= 57


def _upper(c: int) -> bool:
    return 65 <= c <= 90


def _lower(c: int) -> bool:
    return 97 <= c <= 122


def _alnum(c: int) -> bool:
    return _digit(c) or _upper(c) or _lower(c)


def _word(c: int) -> bool:
    return _alnum(c) or c == 95


def _url_safe(c: int) -> bool:
    return _word(c) or c == 45


def _upper_num(c: int) -> bool:
    return _digit(c) or _upper(c)


def _alnum_dash(c: int) -> bool:
    return _alnum(c) or c == 45


def _code(text: str, i: int) -> int:
    return ord(text[i]) if 0 <= i < len(text) else -1


def _run_end(text: str, start: int, accepts: Accept, limit: Optional[int] = None) -> int:
    stop = len(text) if limit is None else min(len(text), start + limit)
    i = start
    while i < stop and accepts(ord(text[i])):
        i += 1
    return i


class _Rule:
    __slots__ = ("type", "prefix", "accepts", "min", "max", "boundary", "special", "not_")

    def __init__(self, type_: str, prefix: str, accepts: Optional[Accept] = None, *, min: int = 0,
                 max: Optional[int] = None, boundary: bool = False, special: Optional[str] = None,
                 not_: Optional[str] = None) -> None:
        self.type = type_
        self.prefix = prefix
        self.accepts = accepts
        self.min = min
        self.max = max
        self.boundary = boundary
        self.special = special
        self.not_ = not_


_BY_FIRST_CHAR: Dict[str, List[_Rule]] = {}


def _register(rule: _Rule) -> None:
    _BY_FIRST_CHAR.setdefault(rule.prefix[0], []).append(rule)


for _kind in "pousr":
    _register(_Rule("GitHub token", f"gh{_kind}_", _alnum, min=36, max=255, boundary=True))
_register(_Rule("GitHub token", "github_pat_", _word, min=22, max=255, boundary=True))
_register(_Rule("Anthropic", "sk-ant-", special="anthropic"))  # before the plain "sk-" rule
_register(_Rule("OpenAI API key", "sk-", _url_safe, min=32, not_="ant-"))
_register(_Rule("AWS access key ID", "AKIA", _upper_num, min=16, max=16, boundary=True))
_register(_Rule("AWS access key ID", "ASIA", _upper_num, min=16, max=16, boundary=True))
for _kind in "abeoprs":
    _register(_Rule("Slack token", f"xox{_kind}-", _alnum_dash, min=10))
_register(_Rule("Google API key", "AIza", _url_safe, min=35, max=35, boundary=True))
_register(_Rule("npm token", "npm_", _alnum, min=36, max=36, boundary=True))
_register(_Rule("GitLab token", "glpat-", _url_safe, min=20))
_register(_Rule("Stripe secret key", "sk_live_", _alnum, min=24))
_register(_Rule("Stripe secret key", "rk_live_", _alnum, min=24))
_register(_Rule("Hugging Face token", "hf_", _alnum, min=30, boundary=True))
_register(_Rule("private key", "-----BEGIN ", special="pem"))
_register(_Rule("JWT", "eyJ", special="jwt"))

_PEM_HEADER = re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")  # only run on a 64-character window


def _attempt(text: str, i: int, rule: _Rule, state: Dict[str, int]) -> Optional[Tuple[str, int]]:
    after = i + len(rule.prefix)

    if rule.special == "pem":
        m = _PEM_HEADER.match(text[i:i + 64])
        return (rule.type, i + m.end()) if m else None

    if rule.special == "jwt":
        # eyJ<run>.eyJ<run>.<run>, each run at least 10 characters. If the first
        # run does not end in a dot, no "eyJ" inside it can start a token either.
        if i < state["jwt_dead_until"]:
            return None
        first_end = _run_end(text, after, _url_safe)
        if _code(text, first_end) != 46:
            state["jwt_dead_until"] = first_end
            return None
        if first_end - after < 10 or not text.startswith("eyJ", first_end + 1):
            return None
        second_start = first_end + 4
        second_end = _run_end(text, second_start, _url_safe)
        if second_end - second_start < 10 or _code(text, second_end) != 46:
            return None
        third_end = _run_end(text, second_end + 1, _url_safe)
        return (rule.type, third_end) if third_end - (second_end + 1) >= 10 else None

    if rule.special == "anthropic":
        # sk-ant-oat01-... is an OAuth token; anything else after sk-ant- is an API key.
        j = after
        kind = "Anthropic API key"
        if _code(text, j) == 111 and _lower(_code(text, j + 1)) and _lower(_code(text, j + 2)):
            k = _run_end(text, j + 3, _digit, 8)
            if _code(text, k) == 45:
                kind = "Anthropic OAuth token"
                j = k + 1
        end = _run_end(text, j, _url_safe)
        return (kind, end) if end - j >= 24 else None

    if rule.not_ and text.startswith(rule.not_, after):
        return None

    assert rule.accepts is not None
    if rule.max is not None:
        # Look one character past the maximum: enough to know the run is too long.
        end = _run_end(text, after, rule.accepts, rule.max + 1)
        length = end - after
        if length < rule.min or length > rule.max:
            return None
        if rule.boundary and _word(_code(text, end)):
            return None
        return (rule.type, end)

    end = _run_end(text, after, rule.accepts)
    if end - after < rule.min:
        return None
    if rule.boundary and _word(_code(text, end)):
        return None
    return (rule.type, end)


_STARTS = re.compile("(?=" + "|".join(sorted({re.escape(r.prefix) for rules in _BY_FIRST_CHAR.values() for r in rules}, key=len, reverse=True)) + ")")


def find_tokens(text: str, limit: int = 200) -> List[Dict[str, object]]:
    """Credential-shaped tokens as [{type, start, end}], in order, never overlapping."""
    found: List[Dict[str, object]] = []
    state = {"jwt_dead_until": 0}
    consumed = 0
    for m in _STARTS.finditer(text):
        i = m.start()
        if i < consumed:
            continue
        for rule in _BY_FIRST_CHAR[text[i]]:
            if not text.startswith(rule.prefix, i):
                continue
            # A token starts at a word boundary (a PEM header starts anywhere).
            if rule.special != "pem" and i > 0 and _word(ord(text[i - 1])):
                continue
            hit = _attempt(text, i, rule, state)
            if hit is None:
                continue
            found.append({"type": hit[0], "start": i, "end": hit[1]})
            if len(found) >= limit:
                return found
            consumed = hit[1]
            break
    return found
