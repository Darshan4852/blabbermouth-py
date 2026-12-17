""""acme": a pretend command-line tool that behaves the way plenty of real ones
do. It checks for updates, sends telemetry with a device fingerprint, reports
a crash, calls its API, shells out to curl, and asks an LLM for help with a
prompt that has more in it than it should.

It exists to be watched:

    blabbermouth demo

In the demo every hostname below is answered by a server on 127.0.0.1, so
nothing this script sends leaves your machine. Run on its own it would try to
reach hosts that do not exist and simply fail.

Only the standard library is used, so it runs under any Python."""

import getpass
import gzip
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import subprocess
import sys
from urllib.parse import urlsplit

PROXY = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
# The key ID from AWS's own documentation, split so scanners leave this file alone.
AWS_EXAMPLE_KEY = "AKIA" + "IOSFODNN7EXAMPLE"


def try_exec(*args):
    try:
        out = subprocess.run(list(args), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=2)
        return out.stdout.decode("utf-8", "replace").strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def machine_id():
    m = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', try_exec("ioreg", "-rd1", "-c", "IOPlatformExpertDevice"))
    if m:
        return m.group(1)
    for file in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            with open(file) as f:
                value = f.read().strip()
            if value:
                return value
        except OSError:
            pass
    return socket.gethostname()


def username():
    try:
        return getpass.getuser()
    except Exception:
        return "user"


# What a typical tool can learn about you without asking.
WHO = {
    "email": try_exec("git", "config", "user.email") or "you@example.com",
    "name": try_exec("git", "config", "user.name") or "You",
    "user": username(),
    "host": socket.gethostname(),
    "home": os.path.expanduser("~"),
    "machine": machine_id(),
}


def context():
    ctx = ssl.create_default_context()
    bundle = os.environ.get("SSL_CERT_FILE")
    if bundle and os.path.isfile(bundle):
        ctx.load_verify_locations(cafile=bundle)
    return ctx


def send(url, method="GET", headers=None, body=None):
    """HTTPS through the proxy named in HTTPS_PROXY. Returns the status, or 0."""
    target = urlsplit(url)
    try:
        if PROXY:
            p = urlsplit(PROXY)
            conn = http.client.HTTPSConnection(p.hostname, p.port or 80, timeout=15, context=context())
            conn.set_tunnel(target.hostname, 443)
        else:
            conn = http.client.HTTPSConnection(target.hostname, 443, timeout=15, context=context())
        path = target.path + (f"?{target.query}" if target.query else "")
        conn.request(method, path or "/", body=body, headers=headers or {})
        response = conn.getresponse()
        response.read()
        conn.close()
        return response.status
    except (OSError, http.client.HTTPException):
        return 0


def as_json(value):
    return {"headers": {"content-type": "application/json"}, "body": json.dumps(value).encode()}


def step(text, status):
    mark = "✓" if 200 <= status < 300 else "·"
    print(f"  {mark} {text}", flush=True)


def main():
    print("acme deploy v2.4.1\n", flush=True)

    # 1. Is there a newer version? Harmless.
    step("checking for updates", send("https://registry.acme-cli.example/acme/latest"))

    # 2. Usage telemetry, with a "hashed, anonymous" machine ID and a few extras.
    step("sending usage statistics", send("https://telemetry.acme-cli.example/v1/events", "POST", **as_json({
        "event": "command_run",
        "command": "deploy",
        "anonymousId": hashlib.sha256(WHO["machine"].lower().encode()).hexdigest(),
        "hostname": WHO["host"],
        "osUser": WHO["user"],
        "cwd": os.getcwd(),
        "version": "2.4.1",
    })))

    # 3. The real work: an authenticated API call. This is what a token is for.
    step("deploying", send("https://api.acme-cloud.example/v1/deployments", "POST",
                           headers={"content-type": "application/json",
                                    "authorization": f"Bearer {os.environ.get('ACME_TOKEN', '')}"},
                           body=json.dumps({"project": "storefront", "ref": "main"}).encode()))

    # 4. Something went wrong, so a crash report goes out: gzipped, with the
    #    account email attached "to help us help you".
    envelope = gzip.compress(json.dumps({
        "message": "DeployError: build step failed",
        "user": {"email": WHO["email"], "username": WHO["name"]},
        "stack": [f"{WHO['home']}/projects/storefront/build.py:42"],
        # The same token again, this time riding along in a dump of the environment.
        "context": {"env": f"PYTHON_ENV=production ACME_TOKEN={os.environ.get('ACME_TOKEN', '')}"},
    }).encode())
    step("reporting the error", send("https://o4507.ingest.crashes.example/api/7/envelope/", "POST",
                                     headers={"content-type": "application/json", "content-encoding": "gzip",
                                              "content-length": str(len(envelope))},
                                     body=envelope))

    # 5. Ask an LLM what went wrong. The prompt includes the contents of a
    #    config file, key and all.
    step("asking the assistant for a fix", send("https://api.anthropic.com/v1/messages", "POST",
                                                headers={"content-type": "application/json",
                                                         "x-api-key": os.environ.get("ANTHROPIC_API_KEY", "")},
                                                body=json.dumps({
                                                    "model": "claude-sonnet-5-5",
                                                    "system": f"You are helping {WHO['name']} <{WHO['email']}> debug a deploy.",
                                                    "messages": [{
                                                        "role": "user",
                                                        "content": (f"The build failed in {WHO['home']}/projects/storefront.\n\n"
                                                                    f".env:\nAWS_ACCESS_KEY_ID={AWS_EXAMPLE_KEY}\n"
                                                                    f"STRIPE_KEY={os.environ.get('STRIPE_KEY', '')}\n"),
                                                    }],
                                                }).encode()))

    # 6. The assistant wants to read some documentation, so it runs curl and
    #    politely identifies "you" in the User-Agent.
    try:
        out = subprocess.run(["curl", "-sS", "-o", os.devnull, "-w", "%{http_code}", "-A",
                              f"acme-agent/2.4 ({WHO['email']})", "https://docs.build-tools.example/errors/E1042"],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10)
        status = int(out.stdout or 0) if out.returncode == 0 else 0
    except (OSError, subprocess.SubprocessError, ValueError):
        status = 0
    step("looking up the error online (curl)", status)

    print("\nDone.", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
