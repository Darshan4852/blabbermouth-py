"""Where does a secret belong?

A key in an Authorization header is only "used the way keys are meant to be
used" if the server on the other end is the one the key is for. A secret gets
homes when there is real evidence of who issued it: the host it is filed under
in a credential file, or a prefix only one service uses. Without evidence it
has none, and nothing is concluded from where it goes.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Sequence
from urllib.parse import urlsplit

from .hosts import categorize, is_ip, site
from .tokens import find_tokens

# Domains where anyone can get a subdomain. Two hosts under one of these have
# nothing to do with each other.
SHARED = set([
  'amazonaws.com', 'amazonaws.com.cn', 'on.aws', 'awsapprunner.com', 'cloudfront.net', 'elasticbeanstalk.com',
  'azure.com', 'azurewebsites.net', 'azurefd.net', 'azureedge.net', 'azurecontainerapps.io', 'azurestaticapps.net',
  'windows.net', 'visualstudio.com', 'googleapis.com', 'appspot.com', 'run.app', 'cloudfunctions.net', 'web.app',
  'firebaseapp.com', 'firebaseio.com', 'pkg.dev', 'googleusercontent.com', 'github.io', 'githubpreview.dev', 'gitlab.io', 'vercel.app',
  'netlify.app', 'pages.dev', 'workers.dev', 'r2.dev', 'cloudflarestorage.com', 'trycloudflare.com', 'herokuapp.com', 'fly.dev', 'fly.io',
  'onrender.com', 'railway.app', 'deno.dev', 'deno.net', 'supabase.co', 'neon.tech', 'ngrok.io', 'ngrok.app', 'ngrok.dev', 'ngrok-free.app',
  'ngrok-free.dev', 'loca.lt', 'serveo.net', 'hf.space', 'repl.co', 'replit.app', 'replit.dev', 'glitch.me', 'surge.sh',
  'jfrog.io', 'myjfrog.com', 'atlassian.net', 'cloudsmith.io', 'gitpod.io', 'app.github.dev', 'github.dev', 'ghe.com', 'onmicrosoft.com',
  'digitaloceanspaces.com', 'ondigitalocean.app', 'backblazeb2.com', 'duckdns.org', 'ddns.net', 'myftp.org', 'nip.io', 'sslip.io',
])

# Which hosts a credential of a known format is for. "env" names the variables
# by which a person points that service's tools somewhere else.
SERVICES: Dict[str, Dict[str, Any]] = {
    "github": {
        "homes": ["github.com", "githubusercontent.com", "githubcopilot.com", "ghcr.io", "ghe.com", "models.github.ai",
                  "models.inference.ai.azure.com"],
        "env": re.compile(r"^(GH|GITHUB)_"),
    },
    "anthropic": {"homes": ["anthropic.com", "claude.ai", "claude.com"], "env": re.compile(r"^(ANTHROPIC|CLAUDE)_")},
    "openai": {"homes": ["openai.com", "chatgpt.com"], "env": re.compile(r"^OPENAI_")},
    "openrouter": {"homes": ["openrouter.ai"], "env": re.compile(r"^OPENROUTER_")},
    "aws": {"homes": ["amazonaws.com", "amazonaws.com.cn", "api.aws", "on.aws"], "env": re.compile(r"^AWS_")},
    "slack": {"homes": ["slack.com", "slack-gov.com"], "env": re.compile(r"^SLACK_")},
    "google": {"homes": ["googleapis.com", "google.com", "youtube.com", "firebaseio.com", "pkg.dev", "gcr.io"],
               "env": re.compile(r"^(GOOGLE|GEMINI)_")},
    "npm": {"homes": ["npmjs.org", "npmjs.com", "yarnpkg.com"], "env": re.compile(r"^(NPM|YARN)_", re.I)},
    "stripe": {"homes": ["stripe.com"], "env": re.compile(r"^STRIPE_")},
    "huggingface": {"homes": ["huggingface.co", "hf.co", "endpoints.huggingface.cloud"],
                    "env": re.compile(r"^(HF|HUGGINGFACE)_")},
}


def service_of(kind: str, value: str) -> Optional[str]:
    """GitLab tokens are left out on purpose: every self-hosted GitLab uses the
    same prefix. So is a plain "sk-", which dozens of services use."""
    if kind == "GitHub token":
        return "github"
    if kind in ("Anthropic API key", "Anthropic OAuth token"):
        return "anthropic"
    if kind == "OpenAI API key":
        if re.match(r"^sk-(proj|svcacct|admin)-", value):
            return "openai"
        return "openrouter" if value.startswith("sk-or-") else None
    return {
        "AWS access key ID": "aws",
        "Slack token": "slack",
        "Google API key": "google",
        "npm token": "npm",
        "Stripe secret key": "stripe",
        "Hugging Face token": "huggingface",
    }.get(kind)


def service_of_value(value: str) -> Optional[str]:
    """The service a whole value belongs to, judged by its shape alone."""
    if re.match(r"^ya29\.[\w.-]{20,}$", value, re.A):
        return "google"  # Google access token
    tokens = find_tokens(value, 1)
    if tokens and tokens[0]["start"] == 0 and tokens[0]["end"] == len(value):
        return service_of(str(tokens[0]["type"]), value)
    return None


def clean_host(host: Any) -> str:
    h = str(host or "").lower()
    h = re.sub(r"^\[|\]$", "", h)
    return h[:-1] if h.endswith(".") else h


def belongs(host: str, homes: Iterable[str]) -> bool:
    h = clean_host(host)
    if not h:
        return False
    for raw in homes:
        home = clean_host(raw)
        if not home:
            continue
        if h == home:
            return True
        if is_ip(home) or "." not in home:
            continue
        if h.endswith("." + home):
            return True
        # git.example.com and api.example.com are run by the same people, unless
        # example.com rents out its subdomains. A very short name under a
        # country domain (id.au, me.uk) is probably a suffix, not a domain.
        parent = site(home)
        if parent in SHARED or re.match(r"^[^.]{1,3}\.[a-z]{2}$", parent):
            continue
        if site(h) == parent:
            return True
    return False


def configured_homes(env: Optional[Dict[str, str]] = None) -> Dict[str, List[str]]:
    """Hosts a person has pointed a service at, such as ANTHROPIC_BASE_URL. Read
    from the environment blabbermouth was started with, never from project files."""
    out: Dict[str, List[str]] = {}
    for name, value in (env or {}).items():
        if not value or not re.search(r"(HOST|URL|URI|ENDPOINT|BASE|REGISTRY|SERVER)$|^AWS_ENDPOINT_URL_", name, re.I):
            continue
        for service, spec in SERVICES.items():
            if not spec["env"].search(name):
                continue
            url = value if re.match(r"^[a-z][a-z0-9+.-]*://", value, re.I) else f"https://{value}"
            try:
                host = urlsplit(url).hostname or ""
            except ValueError:
                continue
            # A URL parser in a browser refuses a host with spaces or other
            # stray characters; so does this.
            if not re.match(r"^(?:[a-z0-9_-]+(?:\.[a-z0-9_-]+)*\.?|[0-9a-f:.]+)$", host, re.I):
                continue
            if not host or categorize(host) == "telemetry":
                continue
            out.setdefault(service, []).append(clean_host(host))
    return out


class Homes:
    """trust: hosts (or *.example.com) the user says any secret may be sent to."""

    def __init__(self, configured: Optional[Dict[str, List[str]]] = None, trust: Sequence[str] = ()) -> None:
        self.configured = configured or {}
        self.trust = [t for t in (clean_host(x) for x in (trust or [])) if t]

    def _of_service(self, service: Optional[str]) -> List[str]:
        return [*SERVICES[service]["homes"], *self.configured.get(service, [])] if service else []

    def of_wire(self, wire: Dict[str, Any]) -> Optional[List[str]]:
        """All the homes a watched secret has, or None when nothing is known."""
        homes = [*(wire.get("homes") or []), *self._of_service(service_of_value(wire.get("value") or ""))]
        # Keys in ~/.aws/credentials have no shape of their own, but they follow
        # AWS_ENDPOINT_URL (MinIO, R2 and others) like any AWS credential.
        if "amazonaws.com" in homes:
            homes.extend(self._of_service("aws"))
        return list(dict.fromkeys(homes)) if homes else None

    def of_token(self, kind: str, value: str) -> Optional[List[str]]:
        homes = self._of_service(service_of(kind, value))
        return homes or None

    def judge(self, homes: Optional[List[str]], host: str, category: str) -> str:
        """"home" (belongs there, stays local or is trusted), "away", or "unknown"."""
        h = clean_host(host)
        if category == "local":
            return "home"
        for t in self.trust:
            if (h.endswith(t[1:]) if t.startswith("*.") else h == t):
                return "home"
        if not homes:
            return "unknown"
        return "home" if belongs(h, homes) else "away"
