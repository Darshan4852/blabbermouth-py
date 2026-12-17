from __future__ import annotations

import os
import random
import re
import time

import pytest

from blabbermouth.tokens import find_tokens


def types(text):
    return [f"{t['type']}:{text[t['start']:t['end']]}" for t in find_tokens(text)]


# The expressions the scanner replaced: slow on hostile input but a precise
# statement of what should match.
REFERENCE = [
    ("GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b"),
    ("Anthropic OAuth token", r"\bsk-ant-o[a-z]{2}\d*-[A-Za-z0-9_-]{24,}"),
    ("Anthropic API key", r"\bsk-ant-(?!o[a-z]{2}\d*-)[A-Za-z0-9_-]{24,}"),
    ("OpenAI API key", r"\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}"),
    ("AWS access key ID", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("Slack token", r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}"),
    ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("GitLab token", r"\bglpat-[A-Za-z0-9_-]{20,}"),
    ("Stripe secret key", r"\b[sr]k_live_[0-9a-zA-Z]{24,}"),
    ("Hugging Face token", r"\bhf_[A-Za-z0-9]{30,}\b"),
    ("private key", r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
    ("JWT", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
]
COMPILED = [(t, re.compile(p, re.ASCII)) for t, p in REFERENCE]


def reference(text):
    out = []
    for kind, rx in COMPILED:
        for m in rx.finditer(text):
            out.append((m.start(), f"{kind}:{m.group(0)}"))
    return [s for _, s in sorted(out, key=lambda x: x[0])]


def A(n, ch="a"):
    return ch * n


SAMPLES = [
    ("GitHub token", f"ghp_{A(36, 'X')}"),
    ("GitHub token", f"ghs_{A(40, '9')}"),
    ("GitHub token", f"github_pat_{A(22)}_{A(59, 'Z')}"),
    ("Anthropic OAuth token", f"sk-ant-oat01-{A(30, 'q')}_-x"),
    ("Anthropic API key", f"sk-ant-api03-{A(30, 'q')}"),
    ("OpenAI API key", f"sk-{A(40, 'k')}"),
    ("OpenAI API key", f"sk-proj-{A(32, 'k')}"),
    ("AWS access key ID", f"AKIA{A(16, 'B')}"),
    ("AWS access key ID", "ASIA0123456789ABCDEF"),
    ("Slack token", "xoxb-1234567890-abcdefghij"),
    ("Google API key", f"AIza{A(35, 'g')}"),
    ("npm token", f"npm_{A(36, 'n')}"),
    ("GitLab token", f"glpat-{A(20, 'L')}"),
    ("Stripe secret key", f"sk_live_{A(24, 's')}"),
    ("Stripe secret key", f"rk_live_{A(30, 'r')}"),
    ("Hugging Face token", f"hf_{A(34, 'h')}"),
    ("private key", "-----BEGIN PRIVATE KEY-----"),
    ("private key", "-----BEGIN OPENSSH PRIVATE KEY-----"),
    ("JWT", f"eyJ{A(12, 'h')}.eyJ{A(20, 'p')}.{A(43, 's')}"),
]


@pytest.mark.parametrize("kind,token", SAMPLES)
def test_each_format_with_exact_extent(kind, token):
    for before, after in [("", ""), ('token: "', '"'), ("X=", "\n"), ("(", ")"), ("Bearer ", " trailing")]:
        assert types(f"{before}{token}{after}") == [f"{kind}:{token}"]


def test_near_misses_are_not_reported():
    for text in [
        f"ghp_{A(35, 'X')}", f"ghp_{A(256, 'X')}", f"ghp_{A(36, 'X')}_more", f"xghp_{A(36, 'X')}",
        f"AKIA{A(15, 'B')}", f"AKIA{A(17, 'B')}", f"AKIA{A(16, 'B')}lowercase", f"sk-{A(31, 'k')}", "sk-ant-short",
        f"sk-ant-oat01-{A(10, 'q')}", f"npm_{A(35, 'n')}", f"npm_{A(37, 'n')}", f"hf_{A(29, 'h')}", f"hf_{A(34, 'h')}_x",
        f"AIza{A(34, 'g')}", f"eyJ{A(12, 'h')}.eyJ{A(20, 'p')}", f"eyJ{A(5, 'h')}.eyJ{A(20, 'p')}.{A(43, 's')}",
        "-----BEGIN PUBLIC KEY-----", "-----BEGIN CERTIFICATE-----",
        "The skeleton key is in the task-force folder; ask-me-later.",
    ]:
        assert types(text) == [], text[:60]


def test_several_tokens_in_order_without_overlap():
    text = (f"export GH=ghp_{A(36, 'X')} AWS=AKIA{A(16, 'B')}\nauth: eyJ{A(12, 'h')}.eyJ{A(20, 'p')}.{A(43, 's')}\n"
            "-----BEGIN RSA PRIVATE KEY-----")
    found = find_tokens(text)
    assert [t["type"] for t in found] == ["GitHub token", "AWS access key ID", "JWT", "private key"]
    for a, b in zip(found, found[1:]):
        assert b["start"] >= a["end"]
    assert len(find_tokens(f"ghp_{A(36, 'X')} " * 500, 10)) == 10


def test_agrees_with_reference_on_generated_texts():
    rng = random.Random(7)
    pick = rng.choice

    def chars(alphabet, n):
        return "".join(rng.choice(alphabet) for _ in range(n))

    ALNUM, URLSAFE, UPPERNUM = "abcXYZ019", "abcXYZ019_-", "ABZ059"

    def near(n):
        return max(0, n + pick([-1, 0, 0, 0, 0, 0, 0, 1, 2, 30]))

    makers = [
        lambda: f"gh{pick('pousrx')}_{chars(ALNUM, near(36))}",
        lambda: f"github_pat_{chars(ALNUM + '_', near(22))}",
        lambda: f"sk-ant-{pick(['', 'api03-', 'oat01-', 'oat-', 'ort9-'])}{chars(URLSAFE, near(24))}",
        lambda: f"sk-{pick(['', 'proj-', 'svcacct-', 'admin-'])}{chars(URLSAFE, near(32))}",
        lambda: f"{pick(['AKIA', 'ASIA', 'AKIB'])}{chars(UPPERNUM, near(16))}",
        lambda: f"xox{pick('abpz')}-{chars(ALNUM + '-', near(10))}",
        lambda: f"AIza{chars(ALNUM + '_', near(35))}",
        lambda: f"npm_{chars(ALNUM, near(36))}",
        lambda: f"glpat-{chars(URLSAFE, near(20))}",
        lambda: f"{pick(['sk', 'rk', 'pk'])}_live_{chars(ALNUM, near(24))}",
        lambda: f"hf_{chars(ALNUM, near(30))}",
        lambda: f"-----BEGIN {pick(['', 'RSA ', 'EC ', 'OPENSSH ', 'rsa '])}{pick(['PRIVATE', 'PUBLIC'])} KEY-----",
        lambda: f"eyJ{chars(URLSAFE, near(10))}{pick(['.', '.', '.', ''])}eyJ{chars(URLSAFE, near(10))}{pick(['.', '.', ''])}{chars(URLSAFE, near(10))}",
        lambda: chars("abc xyz.,", rng.randint(1, 30)),
        lambda: chars(URLSAFE, rng.randint(1, 50)),
    ]
    delimiters = [" ", "\n", '"', "'", "=", ": ", ", ", "(", ")", "/", "?", "&", ";", "<", ">"]
    with_tokens = 0
    seen = set()
    for _ in range(4000):
        text = "".join(pick(makers)() + pick(delimiters) for _ in range(rng.randint(1, 5)))
        expected = reference(text)
        assert types(text) == expected, text
        if expected:
            with_tokens += 1
        seen.update(e.split(":", 1)[0] for e in expected)
    assert len(seen) == len(REFERENCE)
    assert with_tokens > 2000


@pytest.mark.parametrize("unit", [
    "eyJ-", "eyJaaaaaaaaaaaa-", f"eyJ{A(12)}.eyJ-", f"eyJ{A(12)}.eyJ{A(12)}-", "sk-", "sk-ant-", "sk-ant-oat0", "AKIA",
    "github_pat_", f"ghp_{A(300)} ", "xoxb-", f"hf_{A(40)}_", "AIza", "glpat-", "sk_live_", "-----BEGIN ", "npm_", "e", "s", "-",
])
def test_time_grows_with_size_not_shape(unit):
    size = 2 * 1024 * 1024
    text = (unit * (size // len(unit) + 1))[:size]
    started = time.perf_counter()
    find_tokens(text)
    assert time.perf_counter() - started < float(os.environ.get("BLAB_TIME_LIMIT", "6"))
