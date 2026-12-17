"""One self-contained page, used three ways: as the HTML report (data
embedded), as the live dashboard (data streamed over server-sent events), and
as a reader for saved runs. No external assets."""

from __future__ import annotations

import json
import re
from functools import lru_cache
from typing import Any, Dict, List, Optional

try:
    from importlib.resources import files as _files
except ImportError:  # Python < 3.9
    _files = None  # type: ignore[assignment]


@lru_cache(maxsize=None)
def _asset(name: str) -> str:
    if _files is not None:
        return (_files(__package__) / "assets" / name).read_text(encoding="utf-8")
    import os

    with open(os.path.join(os.path.dirname(__file__), "assets", name), encoding="utf-8") as f:
        return f.read()


def embed_json(value: Any) -> str:
    """JSON that is safe inside a <script> element."""
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return text.replace("<", "\\u003c").replace("\u2028", "").replace("\u2029", "")


def _plain(text: Any) -> str:
    return re.sub(r"[<&]", "", str(text or ""))


def render_page(summary: Optional[Dict[str, Any]] = None, records: Optional[List[Dict[str, Any]]] = None, *,
                live: bool = False, server: bool = False, version: str = "") -> str:
    """live: updates will follow. server: there is a blabbermouth behind the
    page that can list, open and delete saved runs. summary may be None then."""
    data = embed_json({"summary": summary, "records": records or [], "live": live, "server": server})
    if live:
        what = "live"
    elif summary:
        what = summary.get("verdictWord") or "report"
    else:
        what = "saved runs"
    title = f"{what} · blabbermouth"
    shown_version = (summary or {}).get("version") or version
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>{_plain(title)}</title>
<style>{_asset("page.css")}</style>
</head>
<body>
<a class="skip" href="#content">Skip to the report</a>
<header class="top">
  <div class="wrap">
    <a class="name" href="#overview"><span id="logo"></span>blabbermouth</a>
    <nav id="nav" aria-label="Pages"></nav>
    <button class="btn bell" id="bell" type="button" aria-expanded="false" aria-controls="notes-panel" hidden>Notes <span class="n" id="bell-n"></span></button>
    <button class="btn" id="theme" type="button">Theme</button>
  </div>
</header>
<aside class="panel" id="notes-panel" aria-labelledby="notes-title" hidden>
  <div class="panel-head"><h2 id="notes-title">Notes</h2><button class="btn" id="notes-close" type="button">Close</button></div>
  <p class="how">Things to know about this run. They do not change the report.</p>
  <div id="notes-list"></div>
</aside>
<div id="hero"></div>
<main class="wrap" id="content" tabindex="-1">
  <div id="back" hidden></div>
  <section id="page-overview" hidden></section>
  <section id="page-data" hidden></section>
  <section id="page-servers" hidden>
    <h1>Servers</h1>
    <p class="lead" id="servers-lead"></p>
    <div class="tools"><input type="search" id="find" placeholder="Find a server or a thing of yours" aria-label="Find a server" autocomplete="off" spellcheck="false"></div>
    <div id="server-list"></div>
  </section>
  <section id="page-fix" hidden></section>
  <section id="page-messages" hidden>
    <h1>Messages</h1>
    <p class="lead">Everything that was sent, in order. Select one for its details.</p>
    <div class="tools">
      <input type="search" id="filter" placeholder="Find a server, address or program" aria-label="Find messages" autocomplete="off" spellcheck="false">
      <label><input type="checkbox" id="flagged">only leaks</label>
      <span class="count" id="count"></span>
    </div>
    <div id="list"></div>
  </section>
  <section id="page-runs" hidden></section>
  <footer>Made on your computer by blabbermouth {_plain(shown_version)}. This page loads nothing from the internet, and the contents of messages are not kept.</footer>
</main>
<script id="data" type="application/json">{data}</script>
<script>{_asset("page.js")}</script>
</body>
</html>
"""


def render_html(summary: Dict[str, Any], records: List[Dict[str, Any]]) -> str:
    """The static HTML report: the dashboard page with the run embedded in it."""
    return render_page(summary, records, live=False)
