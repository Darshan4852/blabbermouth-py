"""HAR 1.2 export, for opening a run in browser devtools or any HAR viewer. It
is built from what a run keeps, so there are no header values and no bodies in
it: destinations, timings, sizes, and what was found."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List


def _iso(ms: int) -> str:
    when = datetime.fromtimestamp((ms or 0) / 1000, timezone.utc)
    return when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond // 1000:03d}Z"


def to_har(summary: Dict[str, Any], records: List[Dict[str, Any]]) -> Dict[str, Any]:
    entries = []
    for r in records:
        if not r.get("inspected"):
            continue
        scheme = "http" if r.get("protocol") in ("http", "ws") else "https"
        default_port = 80 if scheme == "http" else 443
        port = r.get("port")
        path = r.get("path") or "/"
        url = f"{scheme}://{r.get('host')}{':' + str(port) if port and port != default_port else ''}{path}"
        query = (r.get("path") or "").split("?")[1] if "?" in (r.get("path") or "") else ""
        version = "HTTP/2" if r.get("httpVersion") == "2" else f"HTTP/{r.get('httpVersion') or '1.1'}"
        entries.append({
            "startedDateTime": _iso(r.get("t0") or 0),
            "time": r.get("dur") or 0,
            "request": {
                "method": r.get("method"),
                "url": url,
                "httpVersion": version,
                "cookies": [],
                "headers": [{"name": "content-type", "value": r["reqContentType"]}] if r.get("reqContentType") else [],
                "queryString": [{"name": pair.split("=")[0], "value": "=".join(pair.split("=")[1:])}
                                for pair in query.split("&")] if query else [],
                "headersSize": -1,
                "bodySize": r.get("reqBytes") or 0,
            },
            "response": {
                "status": r.get("status") or 0,
                "statusText": "",
                "httpVersion": version,
                "cookies": [],
                "headers": [{"name": "content-type", "value": r["resContentType"]}] if r.get("resContentType") else [],
                "content": {"size": r.get("resBytes") or 0, "mimeType": r.get("resContentType") or ""},
                "redirectURL": "",
                "headersSize": -1,
                "bodySize": r.get("resBytes") or 0,
            },
            "cache": {},
            "timings": {"send": 0, "wait": r.get("dur") or 0, "receive": 0},
            "_blabbermouth": {k: r.get(k) for k in ("category", "client", "findings", "ids", "blocked", "note")},
        })
    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "blabbermouth", "version": summary.get("version") or ""},
            "comment": f"{summary.get('command')} — {summary.get('verdictWord')}: {summary.get('verdictDetail')}",
            "entries": entries,
        }
    }
