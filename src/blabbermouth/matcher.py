"""Multi-pattern search over ASCII-case-folded bytes.

Every outgoing request is checked against a few hundred needles at once: each
personal value in several encodings (plain, base64 at three alignments,
md5/sha1/sha256 digests). The Node version builds an Aho-Corasick automaton;
in Python a ``bytes.find`` loop per needle runs in C and is faster for the
needle counts that occur here, while giving the same answers: every
occurrence counted (overlapping ones too) and the index of the first one.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

_UPPER = bytes(range(65, 91))
_LOWER = bytes(range(97, 123))
_FOLD = bytes.maketrans(_UPPER, _LOWER)


def fold(data: bytes) -> bytes:
    """ASCII lower-case, leaving every other byte as it is."""
    return data.translate(_FOLD)


def _is_word_byte(b: int) -> bool:
    return 48 <= b <= 57 or 65 <= b <= 90 or 97 <= b <= 122


class Pattern:
    """One needle. Extra attributes (wire, encoding, ...) ride along untouched."""

    __slots__ = ("bytes", "case_sensitive", "boundary", "wire", "encoding", "extra")

    def __init__(
        self,
        data: bytes,
        *,
        case_sensitive: bool = False,
        boundary: bool = False,
        wire: Any = None,
        encoding: Optional[str] = None,
        **extra: Any,
    ) -> None:
        self.bytes = data
        self.case_sensitive = case_sensitive
        self.boundary = boundary
        self.wire = wire
        self.encoding = encoding
        self.extra = extra

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"Pattern({self.bytes!r}, encoding={self.encoding!r})"


class Hit:
    __slots__ = ("count", "index")

    def __init__(self, count: int, index: int) -> None:
        self.count = count
        self.index = index

    def __repr__(self) -> str:  # pragma: no cover
        return f"Hit(count={self.count}, index={self.index})"


class Matcher:
    def __init__(self, patterns: Iterable[Pattern]) -> None:
        self.patterns: List[Pattern] = [p for p in patterns if p.bytes]
        self._folded = [fold(p.bytes) for p in self.patterns]

    def scan(self, buf: bytes, hits: Optional[Dict[Pattern, Hit]] = None) -> Dict[Pattern, Hit]:
        """Return pattern -> Hit(count, index of the first verified occurrence)."""
        if hits is None:
            hits = {}
        if not self.patterns or not buf:
            return hits
        if isinstance(buf, (bytearray, memoryview)):
            buf = bytes(buf)
        folded = fold(buf)
        size = len(buf)
        for p, needle in zip(self.patterns, self._folded):
            start = folded.find(needle)
            n = len(needle)
            while start != -1:
                ok = True
                if p.case_sensitive and buf[start:start + n] != p.bytes:
                    ok = False
                if ok and p.boundary:
                    if start > 0 and _is_word_byte(buf[start - 1]):
                        ok = False
                    elif start + n < size and _is_word_byte(buf[start + n]):
                        ok = False
                if ok:
                    hit = hits.get(p)
                    if hit is not None:
                        hit.count += 1
                    else:
                        hits[p] = Hit(1, start)
                start = folded.find(needle, start + 1)
        return hits

    def scan_string(self, text: str, hits: Optional[Dict[Pattern, Hit]] = None) -> Dict[Pattern, Hit]:
        return self.scan(text.encode("utf-8"), hits)
