# Changelog

## 0.1.1 (2026-12-24)

- The `--ui` dashboard no longer prints a Python traceback into the terminal
  when a browser closes a connection or sends something that is not HTTP.
- Documentation and package metadata updates.

## 0.1.0 (2026-12-17)

The first version.

- Proxy with an ephemeral CA: HTTP/1.1, HTTP/2 with trailers, WebSocket,
  plain HTTP, opaque tunnels, upstream HTTP proxy chaining with `NO_PROXY`
  and proxy passwords.
- Tripwires for identity, device IDs, environment and credential-file secrets,
  and credentials recognised by format; plain, base64 and hashed matches;
  `--redact`, `--block`, `--allow`, `--deny`, `--trust`, `--fail-on-leak`.
- Terminal report, `--live`, `--ui` dashboard, HTML, HAR and JSON output,
  saved runs with `last`, `runs`, `dashboard`, `delete`, `tripwires`,
  `forget`, `proxy` and `demo`.
- 196 tests.

Fixed before the first release:

- An HTTP/2 request that arrived in the first instant of a connection could
  go unanswered, because the reader thread handed it over before the
  connection object was ready. It showed up as a hang on slow machines.
- HTTP/2 was never offered to the watched command; every program fell back
  to HTTP/1.1.
- A tunnel whose two ends had both closed stayed open for 30 seconds, so its
  record arrived late.
- A request whose sender left before the answer (a program flushing telemetry
  as it exits) was recorded as unfinished without saying why, when the client
  used TLS.
- A host such as `not a url` in a configured registry URL was accepted.
- A symlink in the folder of saved runs could be read or deleted by its name.
- The dashboard answered a `GET` or a CORS preflight on its delete address
  with `404` or `501` rather than refusing it.
