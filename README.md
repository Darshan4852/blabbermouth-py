# blabbermouth (Python)

**See everything a command sends to the internet, and catch it leaking your
email, your keys or your device ID.**

```bash
blabbermouth -- claude
blabbermouth -- pip install requests
blabbermouth --redact -- <any command>
```

This is the Python port of [blabbermouth](https://github.com/Darshan4852/blabbermouth),
the Node.js tool. Same command line, same report, same saved runs and
dashboard, installed with `pip`.

It runs your command with its traffic routed through a local proxy, decrypts
HTTPS with a certificate authority that exists only for that run, and looks in
every outgoing request for things that are yours:

- your git email and name, OS username, hostname, home directory
- your hardware UUID, serial number and MAC addresses
- the secrets in your environment, your `.env` files, `~/.npmrc`, `~/.netrc`,
  `~/.git-credentials` and `~/.aws/credentials`
- anything shaped like a credential (GitHub, AWS, OpenAI, Anthropic, Slack,
  Stripe, npm, Hugging Face tokens, private keys, JWTs)

It finds them plain and, for most, base64-encoded. Your email, username,
hostname and device IDs are also found hashed with md5, sha1 or sha256. It
tells you which host received them, in which header or JSON field, and which
subprocess sent them (`curl ← zsh ← claude`).

Python 3.10 or newer, on macOS and Linux. Two dependencies:
[`cryptography`](https://pypi.org/project/cryptography/) for the certificate
authority and [`h2`](https://pypi.org/project/h2/) for HTTP/2.

## Install

```bash
pip install blabbermouth            # not on PyPI yet; until then:
pip install git+https://github.com/Darshan4852/blabbermouth-py
pip install "blabbermouth[full]"    # also reads brotli and zstd bodies
pipx install blabbermouth           # or keep it in its own environment
```

The command is `blabbermouth` (or the short `blab`); `python -m blabbermouth`
works too.

## Try it without sending anything anywhere

```bash
blabbermouth demo
```

This watches `acme`, a pretend command-line tool that does what plenty of real
ones do: checks for updates, sends telemetry with a "hashed, anonymous"
machine ID, uploads a crash report, calls an LLM with a config file pasted
into the prompt, and shells out to `curl` with your email in the User-Agent.
Every hostname it contacts is answered by a server on 127.0.0.1, so nothing
leaves your machine. The report is real, though: it is your own email and
your own hardware ID that get caught.

## What the report tells you

| Section | Meaning |
| --- | --- |
| **BLABBED** | Personal data or secrets that went somewhere they have no business going, including a secret sent to a server it does not belong to. |
| **ALSO REVEALED** | Hostname and device identifiers, raw or hashed. |
| **MINOR** | Username and home directory path. |
| **IN PROMPTS** | Personal data inside the body of a request to an LLM API. |
| **CREDENTIALS** | Secrets sent as secrets (an auth header, a token field) and where each one went: `only there` means a server it belongs to, `owner unknown` means that could not be checked. |
| **HOSTS** | Every destination, what kind it is, how much it was sent, and the identifier-like fields it received. |
| **NOT INSPECTED** | Connections that could not be decrypted, and why. |

The verdict at the top is one of `SILENT`, `TIGHT-LIPPED`, `UNSEEN`
(connected, but nothing could be decrypted), `CHATTY` (telemetry, a hostname
or device identifier, or one credential of unknown owner sent to more than
one site) and `BLABBERMOUTH`. Personal data in prompts, small details such as
your home directory path, and leaks that were stopped do not raise it; after
`TIGHT-LIPPED` the sentence mentions them, and the sections below always do.

## Stopping leaks, not just watching them

| Flag | Effect |
| --- | --- |
| `--redact` | Replaces your email, name, hostname, device IDs and anything given with `--watch` before the request leaves: in the URL, in headers, and in bodies, including gzip and deflate ones (brotli and zstd with the `full` extra). Hashed and base64 forms cannot be rewritten and are reported as still sent. Usernames and paths are left alone, because rewriting them would break the tool. |
| `--block` | Answers `403` instead of forwarding a request that would leak your email, name, hostname, a device ID or a secret. A secret whose owner is unknown is let through and reported. Personal data inside an LLM prompt is not blocked (use `--redact`). |
| `--allow`, `--deny` | Host allow and deny lists (`api.example.com`, `*.example.com`). |
| `--trust <hosts>` | Secrets may be sent to these hosts: a gateway, proxy or mirror you use. |
| `--watch <text>` | Also watch for a string of your choosing, such as a project code name. |
| `--fail-on-leak` | Exit with status 3 if anything leaked. |

A secret is judged by where it went. It has a known home when there is
evidence for one: the host it is filed under in `~/.npmrc`, `~/.netrc` or
`~/.git-credentials`, a format only one service uses (GitHub, Anthropic, AWS,
Slack, Google, npm, Stripe, Hugging Face, OpenAI and OpenRouter keys), or a
variable such as `ANTHROPIC_BASE_URL` in the environment you start
blabbermouth from. Anywhere else, it is a leak. Everything without such
evidence is `owner unknown`.

In CI, to keep a build from quietly growing a telemetry habit:

```bash
blabbermouth --quiet --fail-on-leak -- ./build.sh
```

## Other ways to look

```bash
blabbermouth --live -- <command>     # one line per request, as it happens
blabbermouth --ui -- <command>       # live dashboard on 127.0.0.1
blabbermouth --html report.html --har run.har --json run.json -- <command>
blabbermouth last                    # the previous report again
blabbermouth dashboard               # saved reports in the browser: open, delete
blabbermouth runs                    # the same list in the terminal
blabbermouth delete <number> | all   # delete saved reports (asks first)
blabbermouth tripwires               # what is being watched for (values masked)
blabbermouth proxy                   # only the proxy, for programs you start yourself
```

Saved runs live in `~/.blabbermouth` (or `$BLABBERMOUTH_HOME`), in the same
format as the Node version, so either one can read the other's.

## Behind a proxy

On a network where the only way out is an HTTP proxy (most corporate
networks, many CI runners and sandboxes), blabbermouth goes out through it.
It takes the proxy from `HTTPS_PROXY`, `HTTP_PROXY` or `ALL_PROXY` in the
environment you start it from, honours `NO_PROXY`, and says so in the first
line: `(… tripwires armed; out through http://proxy.corp:3128)`.

```bash
blabbermouth --upstream-proxy http://user:pass@proxy.corp:3128 -- <command>
blabbermouth --no-upstream-proxy -- <command>
```

Inside the watched command, every proxy setting that would let it go around
blabbermouth points at blabbermouth instead. If the network also inspects
TLS, point `SSL_CERT_FILE` or `REQUESTS_CA_BUNDLE` at its CA before starting
blabbermouth.

## How it works

1. A proxy starts on 127.0.0.1 and a certificate authority is generated in
   memory. Its private key is never written to disk, and nothing is added to
   any trust store.
2. Your command is started with `HTTPS_PROXY`, `SSL_CERT_FILE`,
   `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS` and some two dozen similar
   variables pointing at them. Those are the ones read by Python, Node.js,
   Bun, Deno, Ruby, Rust, curl, git and most tools built on them. Nothing
   outside that one process tree is changed.
3. Each request is decrypted, scanned and re-sent to the real server over a
   normally verified TLS connection. HTTP/1.1, HTTP/2 (including gRPC
   trailers) and WebSocket are handled. Anything else is tunnelled untouched.
4. The owner of each connection is looked up by source port (`ss`, `netstat`
   or `lsof`) and traced up the process tree.
5. What is kept is one line per request: destination, size, and what was
   found. Never header values, never bodies. Paths and the command line are
   masked before they are printed or saved.

blabbermouth makes no network requests of its own; it only forwards the
command's. See [SECURITY.md](SECURITY.md) for the threat model.

## What has actually been tested

On Linux (Ubuntu in a container whose only way out is an HTTP proxy,
Python 3.12), going out through that proxy:

| Program | Result |
| --- | --- |
| curl 8.5 (HTTP/2 and HTTP/1.1) | decrypted |
| pip 24.0 (`pip download`) | decrypted |
| Python `urllib` | decrypted |
| git 2.43 (`ls-remote` over HTTPS) | decrypted |
| Node.js 22 `fetch` | decrypted |
| npm 10.9 (`npm view`) | decrypted |
| gh 2.89 (a Go program, which on Linux reads `SSL_CERT_FILE`) | decrypted |
| curl with `--block` and a watched value in its User-Agent | blocked, nothing sent |

The test suite (196 tests, ported from the Node version's) passes on
Python 3.11, 3.12 and 3.13 there, and GitHub Actions runs it with the demo on
Ubuntu and macOS for Python 3.10 to 3.14. Not yet used by hand on macOS or
with interactive agent sessions. Reports of what works and what does not are
welcome.

## Limits

- **It only sees programs that honour proxy environment variables.** A
  program that ignores them is invisible, and the report cannot tell you it
  was there.
- **Go programs on macOS and anything with pinned certificates cannot be
  decrypted.** These are detected and tunnelled; you get destinations and
  sizes.
- **A program that refuses the certificate fails the first time.** The
  program and host are remembered, and from then on that pair is tunnelled.
  `blabbermouth forget` resets this.
- **Salted hashes cannot be recognised**, and encodings are undone only once.
- **Only HTTP proxies are chained to**, not SOCKS, NTLM or Kerberos.
- **Redaction needs the whole request body first**, so streaming RPCs and
  bodies over 32 MB are forwarded as they are and reported. Only the first
  few megabytes of a body are searched.
- **Very long sessions keep the most recent 10,000 requests in detail.** The
  totals, leaks and hosts in the report still count every request.

### Compared with the Node version

- The proxy uses a thread per connection rather than an event loop. Fine for
  a command's traffic; the Node version is faster under heavy load.
- The Node version's stress harness, fuzz test and the tests of the
  dashboard's graph drawing were not ported. The dashboard itself (the same
  page) is.
- On macOS, Python cannot load a certificate from memory, so each
  per-host certificate's key passes through a private temporary file for an
  instant (see [SECURITY.md](SECURITY.md)). The CA's own key never does.

## Development

```bash
pip install -e ".[test,full]"
pytest                               # offline, about a minute
blabbermouth demo
```

The proxy is [`src/blabbermouth/proxy.py`](src/blabbermouth/proxy.py),
[`ca.py`](src/blabbermouth/ca.py) mints the certificates, and
[`tripwires.py`](src/blabbermouth/tripwires.py) and
[`scan.py`](src/blabbermouth/scan.py) decide what counts as yours and where it
was found.

## License

MIT, © 2026 Darshan
