from __future__ import annotations

import random

from blabbermouth.matcher import Matcher, Pattern


def P(text, **extra):
    data = text if isinstance(text, bytes) else text.encode()
    return Pattern(data, **extra)


def found(matcher, haystack):
    hay = haystack if isinstance(haystack, bytes) else haystack.encode()
    return {p.bytes.decode("latin-1"): hit.count for p, hit in matcher.scan(hay).items()}


def test_every_pattern_in_one_pass_including_overlaps():
    m = Matcher([P("he"), P("she"), P("his"), P("hers")])
    assert found(m, "ushers and his sheep") == {"she": 2, "he": 2, "hers": 1, "his": 1}


def test_case_insensitive_unless_asked():
    m = Matcher([P("Jane.Doe@Example.com"), P("QUJD", case_sensitive=True)])
    assert found(m, "JANE.DOE@EXAMPLE.COM qujd QUJD") == {"Jane.Doe@Example.com": 1, "QUJD": 1}


def test_boundary_patterns_match_whole_words():
    m = Matcher([P("alex", boundary=True)])
    assert found(m, "alexandria") == {}
    assert found(m, '/Users/alex/code and "alex", alex') == {"alex": 3}


def test_index_of_first_occurrence():
    pattern = P("needle")
    hit = Matcher([pattern]).scan(b"hay needle hay needle")[pattern]
    assert (hit.count, hit.index) == (2, 4)


def test_binary_data_and_empty_list():
    m = Matcher([P(bytes([0x00, 0xFF, 0x10]))])
    assert list(found(m, bytes([1, 0, 0xFF, 0x10, 2, 0, 0xFF, 0x10])).values()) == [2]
    assert len(Matcher([]).scan(b"anything")) == 0


def test_agrees_with_naive_search():
    rng = random.Random(42)

    def word(lo, hi):
        return "".join(rng.choice("abcAB") for _ in range(rng.randint(lo, hi)))

    for _ in range(300):
        texts = list(dict.fromkeys(word(1, 5) for _ in range(rng.randint(1, 8))))
        patterns = [P(t, case_sensitive=rng.random() < 0.5) for t in texts]
        haystack = word(0, 120)
        expected = {}
        for p in patterns:
            text = p.bytes.decode()
            hay, needle = (haystack, text) if p.case_sensitive else (haystack.lower(), text.lower())
            count = sum(1 for i in range(len(hay)) if hay.startswith(needle, i))
            if count:
                expected[text] = count
        assert found(Matcher(patterns), haystack) == expected, (texts, haystack)
