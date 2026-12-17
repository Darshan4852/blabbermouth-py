# Security

blabbermouth sits in the middle of your own TLS traffic. This page says what
that involves, what it protects against, and what it does not.

## What it does

- Starts an HTTP proxy bound to `127.0.0.1` on a free port.
- Generates a certificate authority in memory. A new one for every run.
- Starts your command with environment variables that point it at the proxy
  and at the CA certificate. Only that process and its children are affected.
- Terminates TLS for those processes, reads the requests, and re-issues each
  one to the real server over a second TLS connection.

## Design decisions that matter

**The CA is ephemeral.** Its private key exists only in the memory of the
blabbermouth process and is gone when the process exits. It is never written
to disk. (Python's `ssl` module can only load a server certificate from a
file. On Linux the per-host certificate and its key are handed over through
an anonymous in-memory file; elsewhere they pass through a file created with
mode 0600 in a private 0700 temporary directory and deleted straight after
loading. That key signs nothing else and dies with the run. The CA's key is
never written anywhere.) Two files are written to a private temporary directory (mode 0700,
removed on exit): the CA's public certificate, and a bundle of the roots your
machine already trusts plus that certificate. Nothing is added to the system
keychain or any other trust store, so a program that was not started by
blabbermouth never trusts this CA.

**Upstream certificates are still verified.** The connection from the proxy
to the real server is checked against the system's certificate bundle,
`certifi` if it is installed, the macOS keychains, and any bundle already named in
`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` or
`CURL_CA_BUNDLE`. A server with a bad certificate gets a `502`, not a silent
pass. `--insecure` turns this off and should only be used for development
servers.

**Nothing leaves the machine because of blabbermouth.** It makes no network
requests of its own: no update check, no telemetry, no crash reports. Its two
dependencies, `cryptography` and `h2`, make none either. The requests it forwards go to the servers the
command asked for, through the upstream proxy named in `HTTPS_PROXY`,
`HTTP_PROXY` or `ALL_PROXY` (or `--upstream-proxy`) when there is one, as
they would have without blabbermouth. A password in that proxy URL is sent
only to that proxy, and is never printed or saved.

**What is kept is deliberately little.** A run is saved under
`~/.blabbermouth/runs` (the last 20, files mode 0600) as a summary and one
line per request: host, path, status, sizes, the process that made it, and
what was found. Header values and bodies are never stored, in memory or on
disk, beyond the moment they are scanned. Paths and the command line are
masked first: secrets are replaced, and personal values are replaced by the
name of their tripwire. `--no-save` keeps nothing.

**Secrets are read to be recognised, not kept.** To know your secrets when it
sees them, blabbermouth reads your environment, `.env` files in the working
directory, `~/.npmrc`, `~/.netrc`, `~/.git-credentials` and
`~/.aws/credentials`. The values stay in memory for the run. Reports refer to
them by name (`NPM_TOKEN (env)`); credentials recognised by format are
referred to by type and a short hash. `blabbermouth tripwires` shows what was
collected, masked. `--no-secrets`, `--no-identity` and `--no-device` switch
groups off.

**The dashboard is local and guarded.** `--ui` serves on `127.0.0.1` under a
random path, answers only requests whose `Host` header is its own address,
sends a content security policy that forbids loading anything external, and
writes every value from the network as text rather than markup. Deleting a
saved run also takes a header and an `Origin` that a page on another site
cannot send, and only files found in the folder of saved runs can be named.

**Hostile or broken traffic cannot take it down.** Whatever the watched
program sends passes through code that runs in the same process as the
report, so that code is written to stay fast and bounded on any input:

- Credential formats are recognised by a hand-written linear scanner, not
  regular expressions that can backtrack. The tests time it on 2 MB of
  crafted text.
- Compressed bodies are inflated to at most 16 MB, JSON is walked to at most
  50,000 nodes and 8 MB, and at most the first 2 MB of a body is searched.
- CONNECT targets that are not a host and a port are refused with `400`
  before anything is dialled.
- A connection that misbehaves costs that connection. An unexpected error
  while handling one is counted, the connection is closed, and the proxy
  carries on; during a run the same goes for any error that ends a worker
  thread. The report says how many there were.
- Everything held per host or per request has a ceiling: 10,000 requests kept
  in detail (totals still count every one), 5,000 hosts named individually,
  256 cached certificates, 2,000 remembered certificate refusals, 400 secrets
  watched. Silent HTTP/2 connections with nothing in flight are closed after
  60 seconds.

The tests cover the limits, nonsense CONNECT targets, abandoned uploads,
cancelled streams and idle HTTP/2 connections. The Node version's fuzz test
and stress harness have not been ported yet, so this version has not been
pushed as hard.

## What it is not

**It is not a sandbox.** It observes programs that cooperate with proxy
settings. A program that ignores them, opens raw sockets, or deliberately
checks for interception is not seen, and the report cannot tell you so. Do
not use this to judge software you believe is malicious; use it to see what
ordinary tools do.

**`--redact` and `--block` are best effort.** They act on what can be
decoded and recognised. Salted hashes, values encoded twice, encryption
inside the body, and formats this does not understand pass through, and so
does a secret whose owner is unknown when it is sent the way credentials are
sent (README, "Where a secret belongs"). Streaming requests and bodies over
32 MB are not held back.

**The proxy is open to the local machine while it runs.** Any local process
can connect to the port for the duration of the run. It gains nothing it
could not do directly, but its requests would appear in your report.

**A program that refuses the certificate fails once.** That is visible in the
report, the program and host are remembered in `~/.blabbermouth/untrusting.json`,
and later connections from that program to that host are tunnelled without
being decrypted.

## Reporting a vulnerability

Please open a private security advisory on the repository rather than a
public issue.
