from __future__ import annotations

import base64
import hashlib
import os

from blabbermouth.matcher import Matcher
from blabbermouth.tripwires import (base64_fragments, build_patterns, collect_tripwires, looks_secret, parse_dotenv,
                                    repo_slug, url_password)

from helpers import FAKE, fake_wires

matcher = Matcher(build_patterns(fake_wires()))


def hits(text):
    data = text if isinstance(text, bytes) else text.encode()
    return sorted(f"{p.wire['label']}:{p.encoding}" for p in matcher.scan(data))


def test_base64_fragments_match_wherever_the_value_sits():
    for needle in ["jane.doe@example.com", "ab", "a-longer-secret-value-0123456789", "Jänë Dœ"]:
        fragments = base64_fragments(needle.encode())
        for before in range(7):
            for after in range(4):
                encoded = base64.b64encode(os.urandom(before) + needle.encode() + os.urandom(after)).decode()
                if fragments:
                    assert any(f in encoded for f in fragments), (needle, before, after)
    assert base64_fragments(b"ab") == []


def test_email_plain_any_case_base64_and_hashed():
    email = FAKE["email"]
    sha256 = hashlib.sha256(email.encode()).digest()
    assert hits(f"to: {email.upper()}") == ["your git email:plain"]
    assert hits(base64.b64encode(f'{{"user":"{email}"}}'.encode()).decode()) == ["your git email:base64"]
    assert hits(f"gravatar/{hashlib.md5(email.encode()).hexdigest()}") == ["your git email:md5"]
    assert hits(f"id={hashlib.sha1(email.encode()).hexdigest().upper()}") == ["your git email:sha1"]
    assert hits(f"em={sha256.hex()}") == ["your git email:sha256"]
    assert hits(f"em={base64.b64encode(sha256).decode()}") == ["your git email:sha256"]
    assert hits(f"em={base64.urlsafe_b64encode(sha256).decode().rstrip('=')}") == ["your git email:sha256"]
    assert hits("someone.else@example.com") == []


def test_device_identifiers_hashed_like_telemetry_libraries():
    uuid, mac = FAKE["uuid"], FAKE["mac"]
    assert hits(hashlib.sha256(uuid.lower().encode()).hexdigest()) == ["hardware UUID:sha256"]
    assert hits(hashlib.md5(uuid.encode()).hexdigest()) == ["hardware UUID:md5"]
    assert hits(f"serial {uuid.lower()}") == ["hardware UUID:plain"]
    assert hits(hashlib.sha256(mac.encode()).hexdigest()) == ["MAC address (en0):sha256"]
    assert hits(f"mac={mac.upper().replace(':', '-')}") == ["MAC address (en0):plain"]
    assert hits(f"mac={mac.replace(':', '')}") == ["MAC address (en0):plain"]
    assert hits(hashlib.sha256(mac.replace(":", "").upper().encode()).hexdigest()) == ["MAC address (en0):sha256"]


def test_word_boundaries_and_exact_secrets():
    assert hits(f"/Users/{FAKE['username']}/code") == sorted(["your OS username:plain", "your home directory path:plain"])
    assert hits(f"{FAKE['username']}son") == []
    assert hits(f"host={FAKE['hostname'].upper()}") == ["your hostname:plain"]
    assert hits(f"x{FAKE['token']}x") == ["FAKE_API_TOKEN (env):plain"]
    assert hits(FAKE["token"].upper()) == []
    assert hits(base64.b64encode(f"user:{FAKE['token']}".encode()).decode()) == ["FAKE_API_TOKEN (env):base64"]


def test_dotenv_parsing():
    text = "A=1\n# comment\nexport B=\"two words\"\nC='x#y' # trailing\nD=plain # note\n\nbad line\nE="
    assert [tuple(p) for p in parse_dotenv(text)] == [("A", "1"), ("B", "two words"), ("C", "x#y"), ("D", "plain"), ("E", "")]


def test_secret_detection_ignores_paths_flags_numbers_and_short_values():
    for no in ["true", "12345678901234", "/usr/local/bin/tool", "~/secrets/key.pem", "https://example.com/a/b/c", "short",
               "aaaaaaaaaaaaaaaa", "two words here ok"]:
        assert looks_secret(no) is False, no
    for yes in ["tok_live_9f8e7d6c5b4a39281706", "AbCdEf0123456789xyz", "wJalrXUtnFEMI/K7MDENG/bPxRfiCY"]:
        assert looks_secret(yes) is True, yes
    assert url_password("postgres://app:s3cr3t-pa55word@db.internal:5432/app") == "s3cr3t-pa55word"
    assert url_password("https://example.com/") is None
    assert url_password("redis://:short@h") is None


def test_repo_slugs():
    assert repo_slug("git@github.com:janedoe/secret-project.git") == "janedoe/secret-project"
    assert repo_slug("https://github.com/janedoe/secret-project") == "janedoe/secret-project"
    assert repo_slug("https://token@gitlab.com/group/sub/project.git") == "sub/project"
    assert repo_slug("ssh://git@example.com:2222/janedoe/secret-project.git/") == "janedoe/secret-project"


def test_secrets_from_env_and_credential_files_only(tmp_path):
    home = tmp_path / "home"
    cwd = tmp_path / "cwd"
    home.mkdir()
    cwd.mkdir()
    (cwd / ".env").write_text("DATABASE_URL=postgres://app:db-pa55word-123@db:5432/app\nSTRIPE_SECRET_KEY=\"rk_test_0123456789abcdefghij\"\nDEBUG=true\nPUBLIC_NAME=storefront\n")
    (cwd / ".env.example").write_text("STRIPE_SECRET_KEY=replace-me-with-a-real-key\n")
    (home / ".npmrc").write_text("//registry.npmjs.org/:_authToken=npmtok-0123456789abcdef\n//private.example/:_authToken=${NPM_TOKEN}\n")
    (home / ".netrc").write_text("machine api.example.com login jane password netrc-pa55word\n")
    (home / ".git-credentials").write_text("https://jane:gitcred-0123456789@git.example.com\n")
    (home / ".aws").mkdir()
    (home / ".aws" / "credentials").write_text("[default]\naws_access_key_id = AKIDEXAMPLE\naws_secret_access_key = awssecret0123456789abcdefABCDEF\n")
    wires = collect_tripwires(
        cwd=str(cwd), home=str(home), identity=False, device=False,
        env={"PATH": "/usr/bin", "HOME": str(home), "SSH_AUTH_SOCK": "/tmp/agent.sock", "TERM_SESSION_ID": "w0t0p0:ABCDEF0123456789",
             "ACME_API_KEY": "acme-key-0123456789abcdef", "GITHUB_TOKEN": "tok-0123456789abcdefghij", "SECRET_FILE": "/run/secrets/thing",
             "AWS_ACCESS_KEY_ID": "AKIDEXAMPLE0000000", "OPENAI_BASE_URL": "https://api.example.com/v1", "EMPTY_TOKEN": "",
             "REDIS_URL": "redis://:redis-pa55word@cache:6379"},
        watch=["Project Nightingale"],
    )
    assert {w["label"]: w["value"] for w in wires} == {
        'watched value "Project Nightingale"': "Project Nightingale",
        "ACME_API_KEY (env)": "acme-key-0123456789abcdef",
        "GITHUB_TOKEN (env)": "tok-0123456789abcdefghij",
        "password in REDIS_URL (env)": "redis-pa55word",
        "password in DATABASE_URL (.env)": "db-pa55word-123",
        "STRIPE_SECRET_KEY (.env)": "rk_test_0123456789abcdefghij",
        "npm authToken (~/.npmrc)": "npmtok-0123456789abcdef",
        "password for api.example.com (~/.netrc)": "netrc-pa55word",
        "git credential for git.example.com (~/.git-credentials)": "gitcred-0123456789",
        "aws_secret_access_key [default] (~/.aws/credentials)": "awssecret0123456789abcdefABCDEF",
    }
    assert all(w["kind"] in ("secret", "custom") for w in wires)
    assert {w["label"]: w["homes"][0] for w in wires if w.get("homes")} == {
        "password in REDIS_URL (env)": "cache",
        "npm authToken (~/.npmrc)": "registry.npmjs.org",
        "password for api.example.com (~/.netrc)": "api.example.com",
        "git credential for git.example.com (~/.git-credentials)": "git.example.com",
        "aws_secret_access_key [default] (~/.aws/credentials)": "amazonaws.com",
    }
    none = collect_tripwires(cwd=str(cwd), home=str(home), identity=False, device=False, secrets=False,
                             env={"ACME_API_KEY": "acme-key-0123456789abcdef"})
    assert none == []


def test_identity_collection_on_this_machine():
    wires = collect_tripwires(secrets=False, env={"PATH": os.environ.get("PATH", ""), "HOME": os.path.expanduser("~")})
    for wire in wires:
        assert wire["id"] and wire["label"] and wire["value"] and wire["severity"] in ("high", "medium", "low")
        assert wire["value"] not in wire["label"] or wire["kind"] == "project"
    assert any(w["kind"] in ("homedir", "device", "hostname") for w in wires)
    Matcher(build_patterns(wires))
