"""What kind of place is a request going to? Used to label the report and to
tell "your email is in the prompt you sent your LLM provider" apart from "your
email went to a telemetry endpoint"."""

from __future__ import annotations

import ipaddress
import re
from typing import Dict, List, Tuple

# [category, exact hosts or ".suffix" entries]
TABLE = [
  ['llm', [
    'api.anthropic.com', 'api.openai.com', 'chatgpt.com', 'generativelanguage.googleapis.com',
    'aiplatform.googleapis.com', 'cloudcode-pa.googleapis.com', 'api.githubcopilot.com', '.githubcopilot.com',
    '.openai.azure.com', '.cognitiveservices.azure.com', 'api.mistral.ai', 'api.groq.com', 'api.deepseek.com',
    'openrouter.ai', 'api.x.ai', 'api.together.xyz', 'api.fireworks.ai', 'api.cohere.com', 'api.cohere.ai',
    'api.perplexity.ai', 'api2.cursor.sh', '.cursor.sh', 'api.z.ai', 'dashscope.aliyuncs.com', 'api.moonshot.ai',
    'api.moonshot.cn', 'api.cerebras.ai', 'api.sambanova.ai', 'api.replicate.com', 'api-inference.huggingface.co',
    'router.huggingface.co', 'inference.ai.azure.com', 'models.inference.ai.azure.com', 'api.kilocode.ai',
    'api.novita.ai', 'api.hyperbolic.xyz', 'api.venice.ai', 'ampcode.com', 'opencode.ai', 'api.minimax.io',
  ]],
  ['telemetry', [
    'statsig.anthropic.com', 'api.statsig.com', 'statsigapi.net', '.statsigapi.net', 'featuregates.org',
    '.featuregates.org', 'prodregistryv2.org', 'featureassets.org', 'events.statsigapi.net',
    'sentry.io', '.sentry.io', '.ingest.sentry.io', '.ingest.us.sentry.io', '.ingest.de.sentry.io',
    'api.segment.io', 'cdn.segment.com', '.segment.io', '.segment.com',
    'posthog.com', '.posthog.com', 'api.mixpanel.com', '.mixpanel.com',
    'api.amplitude.com', 'api2.amplitude.com', '.amplitude.com',
    '.datadoghq.com', '.datadoghq.eu', '.ddog-gov.com',
    'www.google-analytics.com', 'google-analytics.com', 'analytics.google.com', 'ssl.google-analytics.com',
    '.applicationinsights.azure.com', 'dc.services.visualstudio.com', '.events.data.microsoft.com',
    'vortex.data.microsoft.com', 'mobile.events.data.microsoft.com',
    'notify.bugsnag.com', 'sessions.bugsnag.com', 'api.honeycomb.io', '.honeycomb.io',
    '.launchdarkly.com', 'cdn.growthbook.io', '.rudderstack.com', '.rudderlabs.com',
    'telemetry.nextjs.org', 'telemetry.astro.build', 'telemetry.nuxt.com', 'telemetry.vercel.com',
    'checkpoint.prisma.io', 'analytics.gatsbyjs.com', 'telemetry.gatsbyjs.com',
    '.newrelic.com', '.nr-data.net', '.logrocket.io', '.logrocket.com', '.fullstory.com', '.hotjar.com',
    '.intercom.io', '.customer.io', '.braze.com', '.heapanalytics.com', 'plausible.io', '.plausible.io',
    'static.cloudflareinsights.com', 'cloudflareinsights.com', '.influxdata.com', 'metrics.cocoapods.org',
    'api.wandb.ai', 'eu.i.posthog.com', 'us.i.posthog.com', 'app.posthog.com', '.i.posthog.com',
    'telemetry.elastic.co', 'telemetry.snowplow.io', '.snowplowanalytics.com', 'api.lightstep.com',
    'http-intake.logs.datadoghq.com', 'browser-intake-datadoghq.com', '.browser-intake-datadoghq.com',
    'flags.vercel.com', 'cli.codecov.io', 'telemetry.dagger.io', 'telemetry.buildkite.com', 'cli-telemetry.mintlify.com',
  ]],
  ['registry', [
    'registry.npmjs.org', 'registry.yarnpkg.com', 'registry.npmmirror.com', 'pypi.org', 'files.pythonhosted.org',
    'crates.io', 'static.crates.io', 'index.crates.io', 'rubygems.org', 'index.rubygems.org', 'proxy.golang.org',
    'sum.golang.org', 'repo.maven.apache.org', 'repo1.maven.org', 'plugins.gradle.org', 'registry-1.docker.io',
    'auth.docker.io', 'production.cloudflare.docker.com', '.docker.io', 'quay.io', 'ghcr.io', 'pkg-containers.githubusercontent.com',
    'formulae.brew.sh', 'nodejs.org', 'deno.land', 'jsr.io', 'npm.jsr.io', 'cdn.jsdelivr.net', 'unpkg.com', 'esm.sh',
    'conda.anaconda.org', 'repo.anaconda.com', 'download.pytorch.org', 'packagist.org', 'repo.packagist.org',
    'hex.pm', 'repo.hex.pm', 'pub.dev', 'cocoapods.org', 'cdn.cocoapods.org', 'api.nuget.org', 'www.nuget.org',
    'bun.sh', 'registry.bun.sh', 'dl.google.com', 'dl.k8s.io', 'releases.hashicorp.com', 'registry.terraform.io',
    'astral.sh', 'releases.astral.sh', 'mcr.microsoft.com',
  ]],
  ['code', [
    'github.com', 'api.github.com', 'codeload.github.com', 'raw.githubusercontent.com', 'objects.githubusercontent.com',
    '.githubusercontent.com', 'uploads.github.com', 'gist.github.com', 'gitlab.com', '.gitlab.com', 'bitbucket.org',
    'api.bitbucket.org', 'huggingface.co', 'cdn-lfs.huggingface.co', '.hf.co', 'dev.azure.com', 'codeberg.org',
    'sourcegraph.com', 'git.sr.ht',
  ]],
  ['auth', [
    'console.anthropic.com', 'claude.ai', 'platform.claude.com', 'auth.openai.com', 'accounts.google.com',
    'oauth2.googleapis.com', 'www.googleapis.com', 'login.microsoftonline.com', 'login.live.com', 'auth0.com',
    '.auth0.com', '.okta.com', 'sts.amazonaws.com', '.sts.amazonaws.com', 'securetoken.googleapis.com',
    'identitytoolkit.googleapis.com', 'api.workos.com', 'clerk.com', '.clerk.accounts.dev',
  ]],
]

EXACT: Dict[str, str] = {}
SUFFIXES: List[Tuple[str, str]] = []
for _category, _hosts in TABLE:
    for _host in _hosts:
        if _host.startswith("."):
            SUFFIXES.append((_host, _category))
        else:
            EXACT[_host] = _category
SUFFIXES.sort(key=lambda entry: -len(entry[0]))

_TELEMETRY_LABEL = re.compile(
    r"^(telemetry|analytics|metrics|stats|statsig|tracking|track|tracker|events|collector|collect|intake|ingest|beacon|"
    r"sentry|bugsnag|rum|usage|insights|otel|otlp|logs|logging|crash|crashes|crashlytics|diagnostics|experiments|flags)$"
)
_LLM_BEDROCK = re.compile(r"^bedrock(-runtime)?[.-].*\.amazonaws\.com$", re.S)


def is_ipv4(host: str) -> bool:
    if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        return False
    try:
        ipaddress.IPv4Address(host)
        return True
    except ValueError:
        return False


def is_ipv6(host: str) -> bool:
    if ":" not in host:
        return False
    try:
        ipaddress.IPv6Address(host)
        return True
    except ValueError:
        return False


def is_ip(host: str) -> int:
    """4 for an IPv4 address, 6 for IPv6, 0 for anything else."""
    return 4 if is_ipv4(host) else 6 if is_ipv6(host) else 0


def is_local_host(host: str) -> bool:
    h = host.lower()
    if h in ("localhost", "::1", "0.0.0.0") or h.endswith(".localhost"):
        return True
    if is_ipv4(h):
        a, b = (int(x) for x in h.split(".")[:2])
        return a == 127 or a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or (a == 169 and b == 254)
    if is_ipv6(h):
        return h.startswith("fe80:") or h.startswith("fc") or h.startswith("fd")
    return h.endswith(".local") or h.endswith(".internal") or h.endswith(".lan")


def categorize(host: str) -> str:
    h = str(host or "").lower()
    if h.endswith("."):
        h = h[:-1]
    if not h:
        return "other"
    if is_local_host(h):
        return "local"
    exact = EXACT.get(h)
    if exact:
        return exact
    for suffix, category in SUFFIXES:
        if h.endswith(suffix) or h == suffix[1:]:
            return category
    if _LLM_BEDROCK.match(h):
        return "llm"
    # Subdomains such as "telemetry.example.com" or "metrics-api.example.com".
    for label in h.split(".")[:-2]:
        for part in label.split("-"):
            if _TELEMETRY_LABEL.match(part):
                return "telemetry"
    return "other"


_TWO_PART_SUFFIX = re.compile(r"\.(co|com|org|net|gov|edu|ac|or|ne|go)\.[a-z]{2}$")


def site(host: str) -> str:
    """Approximate registrable domain (eTLD+1) without the public suffix list."""
    h = str(host or "").lower()
    if h.endswith("."):
        h = h[:-1]
    if is_ip(h):
        return h
    labels = h.split(".")
    if len(labels) <= 2:
        return h
    return ".".join(labels[-3:] if _TWO_PART_SUFFIX.search(h) else labels[-2:])


CATEGORY_LABEL = {
    "llm": "LLM API",
    "telemetry": "telemetry",
    "registry": "package registry",
    "code": "code hosting",
    "auth": "sign-in",
    "local": "local network",
    "other": "",
}
