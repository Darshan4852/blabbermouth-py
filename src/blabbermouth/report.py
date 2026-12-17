"""Turns the list of recorded exchanges into a summary, and the summary into
the report printed when the command exits."""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .hosts import CATEGORY_LABEL, site

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
KIND_RANK = {"email": 0, "name": 1, "custom": 2, "secret": 3, "hostname": 4, "device": 5, "username": 6, "homedir": 7,
             "project": 8}
OTHER_HOSTS = "(other hosts)"


def host_key(record: Dict[str, Any]) -> str:
    default_port = 80 if record.get("protocol") in ("http", "ws") else 443
    port = record.get("port")
    return f"{record['host']}:{port}" if port and port != default_port else record["host"]


def place(finding: Dict[str, Any]) -> str:
    where = finding.get("where")
    detail = finding.get("detail")
    if where == "header":
        text = f"header {detail}"
    elif where == "url":
        text = "URL path" if detail == "path" else f"URL {detail}"
    elif where == "ws":
        text = f"WebSocket message{' ' + detail if detail else ''}"
    else:
        text = f"body {detail}" if detail else "body"
    encoding = finding.get("encoding")
    return f"{text} ({encoding})" if encoding and encoding != "plain" else text


def client_name(client: Any) -> Optional[str]:
    """"curl ← zsh ← claude". Requests made by the watched command itself are
    not attributed: saying "by claude" on every line of a claude run is noise."""
    if not client or client.get("root"):
        return None
    chain = client.get("chain") or [client.get("name")]
    return " ← ".join(str(c) for c in chain[:3])


class Aggregator:
    """Keeps the running totals for a session. Each finished exchange is added
    once and then no longer needed, so a session can run for days without the
    summary growing with the number of requests. The maps are capped as well:
    beyond the cap, further hosts are counted together."""

    def __init__(self, max_hosts: int = 5000, max_destinations: int = 200) -> None:
        self.max_hosts = max_hosts
        self.max_destinations = max_destinations
        self.hosts: Dict[str, Dict[str, Any]] = {}
        self.leaks: Dict[str, Dict[str, Any]] = {}
        self.prompts: Dict[str, Dict[str, Any]] = {}
        self.credentials: Dict[str, Dict[str, Any]] = {}
        self.notes: Dict[str, None] = {}
        self.rejections: Dict[str, Dict[str, Any]] = {}
        self.unreachable: Dict[str, Dict[str, Any]] = {}
        self.totals = {"requests": 0, "sent": 0, "received": 0, "opaque": 0, "blocked": 0, "redacted": 0, "errors": 0,
                       "unreachable": 0}

    @staticmethod
    def _slot(mapping: Dict[str, Any], key: str, limit: int) -> str:
        return key if key in mapping or len(mapping) < limit else OTHER_HOSTS

    def add(self, record: Dict[str, Any]) -> None:
        totals = self.totals
        name = host_key(record)
        key = self._slot(self.hosts, name, self.max_hosts)
        host = self.hosts.get(key)
        if host is None:
            host = {
                "host": key, "category": "other" if key == OTHER_HOSTS else record.get("category", "other"),
                "requests": 0, "sent": 0, "received": 0, "inspected": 0, "opaque": 0, "blocked": 0, "errors": 0,
                "clients": {}, "ids": {}, "reasons": {}, "firstSeen": record.get("t0"),
            }
            self.hosts[key] = host
        host["requests"] += 1
        host["sent"] += record.get("reqBytes") or 0
        host["received"] += record.get("resBytes") or 0
        if record.get("inspected"):
            host["inspected"] += 1
        else:
            host["opaque"] += 1
            why = record.get("error") or record.get("note")
            if why and len(host["reasons"]) < 5:
                host["reasons"][why] = None
        if record.get("blocked"):
            host["blocked"] += 1
        if record.get("error") and record.get("inspected") and not record.get("blocked"):
            host["errors"] += 1
        client = record.get("client")
        if record.get("rejected") and len(self.rejections) < 100:
            cname = client.get("name") if client else None
            self.rejections[f"{cname}|{name}"] = {"client": cname, "host": name}
        who = client_name(client)
        if len(host["clients"]) < 20:
            if who or (client and not record.get("inspected")):
                host["clients"][client["name"]] = None
        for wid in record.get("ids") or []:
            if len(host["ids"]) < 50:
                host["ids"][wid] = None

        totals["requests"] += 1
        totals["sent"] += record.get("reqBytes") or 0
        totals["received"] += record.get("resBytes") or 0
        if not record.get("inspected"):
            totals["opaque"] += 1
        if record.get("blocked"):
            totals["blocked"] += 1
        if record.get("error"):
            totals["errors"] += 1
        if record.get("unreachable"):
            totals["unreachable"] += 1
            entry = self.unreachable.get(name)
            if entry:
                entry["count"] += 1
            elif len(self.unreachable) < 100:
                self.unreachable[name] = {"host": name, "count": 1, "reason": str(record.get("error") or "no answer")}
        note = record.get("note")
        if note and len(self.notes) < 20 and re.search(r"scan limit|could not be decoded|scan failed|without redaction", note):
            self.notes[f"{name}: {note}"] = None

        for finding in record.get("findings") or []:
            stopped = bool(finding.get("redacted")) or bool(record.get("blocked"))
            if finding.get("redacted"):
                totals["redacted"] += 1

            if finding.get("class") == "prompt":
                entry = self.prompts.get(finding["label"])
                if entry is None:
                    entry = {"label": finding["label"], "kind": finding.get("kind"), "hosts": {}, "count": 0, "stopped": 0}
                    self.prompts[finding["label"]] = entry
                if len(entry["hosts"]) < self.max_destinations:
                    entry["hosts"][name] = None
                entry["count"] += 1
                if stopped:
                    entry["stopped"] += 1
                continue

            if finding.get("class") == "credential":
                entry = self.credentials.get(finding["wire"])
                if entry is None:
                    entry = {"wire": finding["wire"], "label": finding["label"], "detected": finding.get("detected"),
                             "hosts": {}}
                    self.credentials[finding["wire"]] = entry
                slot = self._slot(entry["hosts"], name, self.max_destinations)
                via = entry["hosts"].get(slot)
                if via is None:
                    via = {"places": {}, "verified": True}
                    entry["hosts"][slot] = via
                if len(via["places"]) < 8:
                    via["places"][place(finding)] = None
                if not finding.get("verified"):
                    via["verified"] = False
                continue

            entry = self.leaks.get(finding["wire"])
            if entry is None:
                entry = {"label": finding["label"], "kind": finding.get("kind"), "severity": finding.get("severity"),
                         "destinations": {}, "belongs": None}
                self.leaks[finding["wire"]] = entry
            if finding.get("belongs"):
                entry["belongs"] = finding["belongs"]
            slot = self._slot(entry["destinations"], name, self.max_destinations)
            destination = entry["destinations"].get(slot)
            if destination is None:
                destination = {"host": slot, "category": record.get("category"), "places": {}, "count": 0,
                               "stopped": 0, "redacted": 0, "blocked": 0, "clients": {}}
                entry["destinations"][slot] = destination
            where = place(finding)
            if where in destination["places"] or len(destination["places"]) < 12:
                destination["places"][where] = destination["places"].get(where, 0) + 1
            destination["count"] += 1
            if stopped:
                destination["stopped"] += 1
            if finding.get("redacted"):
                destination["redacted"] += 1
            elif record.get("blocked"):
                destination["blocked"] += 1
            if who and len(destination["clients"]) < 8:
                destination["clients"][who] = None

    def result(self, info: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        info = info or {}
        totals = self.totals

        leak_list = []
        for entry in self.leaks.values():
            destinations = []
            for d in entry["destinations"].values():
                destinations.append({**d, "places": list(d["places"].keys()), "clients": list(d["clients"].keys()),
                                     "active": d["stopped"] < d["count"]})
            leak_list.append({**entry, "destinations": destinations, "active": any(d["active"] for d in destinations)})
        leak_list.sort(key=lambda l: (SEVERITY_RANK.get(l["severity"], 3), KIND_RANK.get(l["kind"], 9),
                                      l["label"].casefold(), l["label"]))

        credential_list = []
        for wire, entry in self.credentials.items():
            hosts_used = [{"host": host, "via": list(via["places"].keys()), "verified": via["verified"]}
                          for host, via in entry["hosts"].items()]
            unverified = [h for h in hosts_used if not h["verified"]]
            sites = {site(re.sub(r":\d+$", "", h["host"])) for h in unverified}
            credential_list.append({
                "label": entry["label"], "detected": bool(entry.get("detected")), "hosts": hosts_used,
                "sites": len(sites), "unverified": len(unverified), "spread": len(sites) > 1, "leaked": wire in self.leaks,
            })

        host_list = [{**h, "clients": list(h["clients"]), "ids": sorted(h["ids"]), "reasons": list(h["reasons"])}
                     for h in self.hosts.values()]
        host_list.sort(key=lambda h: (-h["sent"], -h["requests"]))

        serious = [l for l in leak_list if l["active"] and l["severity"] == "high"]
        moderate = [l for l in leak_list if l["active"] and l["severity"] == "medium"]
        telemetry = [h for h in host_list if h["category"] == "telemetry"]
        verdict = "tight-lipped"
        if totals["requests"] == 0:
            verdict = "silent"
        elif serious:
            verdict = "blabbermouth"
        elif moderate or telemetry or any(c["spread"] for c in credential_list):
            verdict = "chatty"
        elif totals["opaque"] == totals["requests"]:
            verdict = "unseen"

        summary = {
            "tool": "blabbermouth",
            "version": info.get("version"),
            "command": info.get("command") or "",
            "exitCode": info.get("exitCode"),
            "signal": info.get("signal") or None,
            "startedAt": info.get("startedAt"),
            "durationMs": info.get("durationMs"),
            "tripwires": info.get("tripwires"),
            "intercepting": info.get("intercepting") is not False,
            "verdict": verdict,
            "totals": {**totals, "hosts": len(host_list)},
            # How many of the requests are also listed one by one (the rest
            # are in the totals only).
            "detail": {"kept": info.get("recordsKept", totals["requests"]), "dropped": info.get("recordsDropped") or 0},
            "internalErrors": info.get("internalErrors") or 0,
            "leaks": leak_list,
            "prompts": [{**p, "hosts": list(p["hosts"]), "redacted": p["stopped"] == p["count"]}
                        for p in self.prompts.values()],
            "credentials": credential_list,
            "telemetry": [{"host": h["host"], "requests": h["requests"], "sent": h["sent"], "ids": h["ids"]}
                          for h in telemetry],
            "hosts": host_list,
            "rejections": list(self.rejections.values()),
            "unreachable": list(self.unreachable.values()),
            "upstreamProxy": info.get("upstreamProxy") or None,
            "notes": list(self.notes),
        }
        return describe(summary)


def summarize(records: Iterable[Dict[str, Any]], info: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    aggregator = Aggregator()
    for record in records:
        aggregator.add(record)
    return aggregator.result(info)


# --- formatting ------------------------------------------------------------


def _fixed(x: float, digits: int) -> str:
    return f"{x:.{digits}f}"


def bytes_text(n: int) -> str:
    if n < 1000:
        return f"{n} B"
    if n < 1e6:
        return f"{_fixed(n / 1e3, 1 if n < 1e4 else 0)} kB"
    if n < 1e9:
        return f"{_fixed(n / 1e6, 1 if n < 1e7 else 0)} MB"
    return f"{_fixed(n / 1e9, 1)} GB"


def duration(ms: Optional[int]) -> str:
    if ms is None:
        return ""
    if ms < 1000:
        return f"{ms}ms"
    if ms < 60000:
        return f"{_fixed(ms / 1000, 1)}s"
    minutes = ms // 60000
    return f"{minutes}m {str(round((ms % 60000) / 1000)).zfill(2)}s"


def plural(n: int, word: str, plural_word: Optional[str] = None) -> str:
    return f"{n} {word if n == 1 else (plural_word or word + 's')}"


class _Palette:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def _wrap(self, code: str, text: Any) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if self.enabled else str(text)

    def bold(self, t: Any) -> str: return self._wrap("1", t)
    def dim(self, t: Any) -> str: return self._wrap("2", t)
    def red(self, t: Any) -> str: return self._wrap("31", t)
    def green(self, t: Any) -> str: return self._wrap("32", t)
    def yellow(self, t: Any) -> str: return self._wrap("33", t)
    def cyan(self, t: Any) -> str: return self._wrap("36", t)
    def red_bold(self, t: Any) -> str: return self._wrap("1;31", t)
    def yellow_bold(self, t: Any) -> str: return self._wrap("1;33", t)
    def green_bold(self, t: Any) -> str: return self._wrap("1;32", t)


def truncate(text: Any, maximum: int) -> str:
    text = str(text)
    return text if len(text) <= maximum else text[: max(1, maximum - 1)] + "…"


VERDICT_WORD = {"silent": "SILENT", "unseen": "UNSEEN", "tight-lipped": "TIGHT-LIPPED", "chatty": "CHATTY",
                "blabbermouth": "BLABBERMOUTH"}


def and_list(items: List[str]) -> str:
    return f"{', '.join(items[:-1])} and {items[-1]}" if len(items) > 1 else (items[0] if items else "")


def short_list(labels: List[str]) -> str:
    return and_list(labels[:3] + [f"{len(labels) - 3} more personal details"] if len(labels) > 4 else labels)


def open_prompts(summary: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Personal data that reached an LLM inside a prompt."""
    return [p for p in summary["prompts"] if not p.get("redacted")]


def stopped_count(summary: Dict[str, Any]) -> int:
    """Things that were found and did not get out anywhere."""
    return sum(1 for l in summary["leaks"] if not l["active"]) + sum(1 for p in summary["prompts"] if p.get("redacted"))


def verdict_line(summary: Dict[str, Any]) -> Tuple[str, str]:
    word = VERDICT_WORD[summary["verdict"]]
    t = summary["totals"]
    if summary["verdict"] == "silent":
        return word, "no network traffic went through the proxy"
    if summary["verdict"] == "unseen":
        return word, (f"connected to {plural(t['hosts'], 'host')}, but nothing could be decrypted"
                      if summary.get("intercepting") else f"connected to {plural(t['hosts'], 'host')} (decryption is off)")
    stopped = stopped_count(summary)
    stopped_text = [f"{plural(stopped, 'leak')} stopped"] if stopped else []
    if summary["verdict"] == "tight-lipped":
        # The verdict overlooks what is in prompts, small details and whatever
        # was stopped. The sentence must not: it never says "nothing" when
        # there was something.
        seen = plural(t["requests"] - t["opaque"], "request")
        in_prompts = [p["label"] for p in open_prompts(summary)]
        small = [l for l in summary["leaks"] if l["active"]]
        small_hosts = {d["host"] for l in small for d in l["destinations"] if d["active"]}
        said = []
        if in_prompts:
            said.append(f"{short_list(in_prompts)} {'was' if len(in_prompts) == 1 else 'were'} inside AI prompts")
        if small:
            said.append(f"{short_list([l['label'] for l in small])} went to {plural(len(small_hosts), 'host')}")
        if said:
            said.append(f"nothing else personal in {seen}")
        else:
            said.append(f"nothing personal got out in {seen}" if stopped else f"nothing personal in {seen}")
        unchecked = sum(1 for c in summary["credentials"] if c["unverified"])
        if unchecked:
            said.append(f"{plural(unchecked, 'secret')} sent where the owner is unknown")
        said.extend(stopped_text)
        if t["opaque"]:
            said.append(f"{plural(t['opaque'], 'connection')} could not be inspected")
        if t.get("unreachable"):
            said.append(f"{plural(t['unreachable'], 'request')} never reached "
                        f"{'its server' if t['unreachable'] == 1 else 'their servers'}")
        return word, "; ".join(said)
    active = [l for l in summary["leaks"] if l["active"] and l["severity"] != "low"]
    destinations = {d["host"] for l in active for d in l["destinations"] if d["active"]}
    parts = []
    if active:
        # "your git email, your name, 3 secrets and 2 device identifiers went to 4 hosts"
        named = [l["label"] for l in active if l["kind"] not in ("secret", "device")]
        secrets = sum(1 for l in active if l["kind"] == "secret")
        devices = sum(1 for l in active if l["kind"] == "device")
        things = named[:3]
        if len(named) > 3:
            things.append(f"{len(named) - 3} more personal details")
        if secrets:
            things.append(plural(secrets, "secret"))
        if devices:
            things.append(plural(devices, "device identifier"))
        parts.append(f"{and_list(things)} went to {plural(len(destinations), 'host')}")
    else:
        telemetry = [h for h in summary["hosts"] if h["category"] == "telemetry"]
        refused = sum(1 for h in telemetry if h["blocked"] >= h["requests"])
        if len(telemetry) > refused:
            parts.append(f"talked to {plural(len(telemetry) - refused, 'telemetry endpoint')}")
        if refused:
            parts.append(f"{plural(refused, 'telemetry endpoint')} blocked")
    spread = [c for c in summary["credentials"] if c["spread"]]
    if spread:
        parts.append(f"{plural(len(spread), 'credential')} sent to more than one site")
    if not active:
        parts.extend(stopped_text)
    return word, "; ".join(parts)


def nothing_got_out(summary: Dict[str, Any]) -> bool:
    """Everything was read, and nothing of the user's is known to have got out."""
    return summary["verdict"] == "silent" or (
        summary["verdict"] == "tight-lipped" and not summary["totals"]["opaque"] and not open_prompts(summary)
        and not any(l["active"] for l in summary["leaks"]) and not any(c["unverified"] for c in summary["credentials"])
    )


def describe(summary: Dict[str, Any]) -> Dict[str, Any]:
    """The verdict in words. Also applied to saved runs, so that an old one is
    described the way a new one would be."""
    summary["verdictWord"], summary["verdictDetail"] = verdict_line(summary)
    summary["quiet"] = nothing_got_out(summary)
    return summary


SERVER = "server"
MAX_ROWS = 10  # destinations listed per leak, hosts listed as not inspected
MAX_HOST_ROWS = 25

CERT_PROBLEM = re.compile(r"CERT|SELF_SIGNED|UNABLE_TO_VERIFY|UNABLE_TO_GET_ISSUER|ERR_TLS|HOSTNAME_MISMATCH|certificate", re.I)
NETWORK_PROBLEM = re.compile(r"^(ENOTFOUND|EAI_AGAIN|ECONNREFUSED|ETIMEDOUT|EHOSTUNREACH|ENETUNREACH|ECONNRESET)$")


def unreachable_hint(summary: Dict[str, Any]) -> Optional[str]:
    """What to try when servers could not be reached, if the reasons say."""
    reasons = [u["reason"] for u in summary.get("unreachable") or []]
    if any(CERT_PROBLEM.search(r) for r in reasons):
        return ("A server certificate was not trusted. If this network inspects TLS, set SSL_CERT_FILE "
                "(or REQUESTS_CA_BUNDLE, NODE_EXTRA_CA_CERTS) to its CA before starting blabbermouth.")
    if not summary.get("upstreamProxy") and any(NETWORK_PROBLEM.match(r) for r in reasons):
        return "If this network only lets traffic out through a proxy, set HTTPS_PROXY or use --upstream-proxy <url>."
    return None


def render_terminal(summary: Dict[str, Any], color: bool = False, width: int = 100) -> str:
    c = _Palette(color)
    out: List[str] = []
    line = out.append
    host_width = min(38, max([18] + [len(h["host"]) for h in summary["hosts"]])) + 2

    if summary.get("signal"):
        exit_text = f"killed by {summary['signal']}"
    elif summary.get("exitCode") is None:
        exit_text = ""
    else:
        exit_text = f"exit {summary['exitCode']}"
    header = c.dim("  ·  ").join(x for x in [truncate(summary.get("command", ""), max(20, width - 46)), exit_text,
                                            duration(summary.get("durationMs"))] if x)
    line("")
    line(f"  {c.bold('blabbermouth')}{c.dim('  ·  ')}{header}")
    line("")

    word, detail = verdict_line(summary)
    paint = {"silent": c.green_bold, "unseen": c.yellow_bold, "tight-lipped": c.green_bold, "chatty": c.yellow_bold,
             "blabbermouth": c.red_bold}[summary["verdict"]]
    line(f"  {paint(word)}{'  ' + detail if detail else ''}")
    t = summary["totals"]
    if t["requests"]:
        facts = [f"{plural(t['requests'], 'request')} to {plural(t['hosts'], 'host')}", f"↑ {bytes_text(t['sent'])} sent",
                 f"↓ {bytes_text(t['received'])} received"]
        if t["blocked"]:
            facts.append(c.yellow(f"{t['blocked']} blocked"))
        if t["redacted"]:
            facts.append(c.green(f"{t['redacted']} redacted"))
        line(f"  {c.dim('  ·  '.join(facts))}")

    # Be loud when we were the reason something failed. One warning per
    # program, however many hosts it refused.
    refused: Dict[str, List[str]] = {}
    for r in summary.get("rejections") or []:
        refused.setdefault(r.get("client") or "", []).append(r["host"])
    for client, hosts in refused.items():
        who = client or "A program"
        one = len(hosts) == 1
        names = f"{', '.join(hosts[:3])} and {len(hosts) - 3} more" if len(hosts) > 4 else ", ".join(hosts)
        line("")
        what = f"connection to {names}" if one else f"connections to {len(hosts)} hosts ({names})"
        line(f"  {c.yellow_bold('!')} {c.yellow(f'{who} refused the interception certificate, so its {what} failed.')}")
        if client:
            advice = (f"Run the command again: {who} will now be watched from the outside for "
                      f"{'that host' if one else 'those hosts'} (destination and size only).")
        else:
            bare = ",".join(re.sub(r":\d+$", "", h) for h in hosts)
            advice = f"Use --passthrough {bare} to leave {'that host' if one else 'those hosts'} alone."
        line(f"    {c.dim(advice)}")

    # And when the network did not let us through.
    unreachable = summary.get("unreachable") or []
    if unreachable:
        count = sum(u["count"] for u in unreachable)
        line("")
        what = "that request" if count == 1 else f"{count} requests"
        line(f"  {c.yellow_bold('!')} {c.yellow(f'blabbermouth could not reach {plural(len(unreachable), SERVER)}, so {what} failed:')}")
        for u in unreachable[:MAX_ROWS]:
            line(f"      {truncate(u['host'], host_width - 2).ljust(host_width)}{c.dim(truncate(u['reason'], max(30, width - host_width - 8)))}")
        if len(unreachable) > MAX_ROWS:
            line(c.dim(f"      … and {plural(len(unreachable) - MAX_ROWS, 'more host')}"))
        hint = unreachable_hint(summary)
        if hint:
            line(f"    {c.dim(hint)}")

    def leak_section(title: str, items: List[Dict[str, Any]], paint_label: Any) -> None:
        if not items:
            return
        line("")
        line(f"  {c.bold(title)}")
        for leak in items:
            belongs = c.dim(f"  belongs to {leak['belongs']}") if leak.get("belongs") else ""
            line(f"  {paint_label(leak['label'])}{belongs}")
            shown = leak["destinations"][:MAX_ROWS]
            for d in shown:
                if d["redacted"] == d["count"]:
                    status = c.green("redacted before sending")
                elif d["blocked"] == d["count"]:
                    status = c.green("blocked")
                elif d["stopped"]:
                    status = c.yellow(f"{d['stopped']} of {d['count']} stopped")
                else:
                    status = ""
                where = truncate(", ".join(d["places"]), max(24, width - host_width - 30))
                times = c.dim(f" ×{d['count']}") if d["count"] > 1 else ""
                by = c.dim(f"  by {truncate(d['clients'][0], 30)}") if d["clients"] else ""
                line(f"      → {d['host'].ljust(host_width)}{where}{times}{by}{'  ' + status if status else ''}")
            if len(leak["destinations"]) > len(shown):
                line(c.dim(f"      … and {plural(len(leak['destinations']) - len(shown), 'more host')}"))

    leak_section("BLABBED", [l for l in summary["leaks"] if l["severity"] == "high"], c.red)
    leak_section("ALSO REVEALED", [l for l in summary["leaks"] if l["severity"] == "medium"], c.yellow)
    leak_section("MINOR", [l for l in summary["leaks"] if l["severity"] == "low"], c.dim)

    if summary["prompts"]:
        line("")
        line(f"  {c.bold('IN PROMPTS')}  {c.dim('personal data inside what was sent to an LLM API')}")
        groups: Dict[str, List[Dict[str, Any]]] = {}
        for p in summary["prompts"]:
            key = f"{'r' if p['redacted'] else 'p' if p['stopped'] else 's'}|{', '.join(p['hosts'])}"
            groups.setdefault(key, []).append(p)
        for key, items in groups.items():
            status = f"  {c.green('redacted before sending')}" if key[0] == "r" else \
                f"  {c.yellow('partly redacted')}" if key[0] == "p" else ""
            line(f"      {', '.join(p['label'] for p in items)} {c.dim('→')} {key[2:]}{status}")

    if summary["credentials"]:
        line("")
        sub = ("secrets sent the way credentials are sent" if any(cr["unverified"] for cr in summary["credentials"])
               else "secrets used the way secrets are meant to be used")
        line(f"  {c.bold('CREDENTIALS')}  {c.dim(sub)}")
        label_width = min(44, max(len(cr["label"]) for cr in summary["credentials"])) + 2
        for cred in summary["credentials"][:15]:
            hosts_text = ", ".join(h["host"] for h in cred["hosts"])
            via = ", ".join(list(dict.fromkeys(v for h in cred["hosts"] for v in h["via"]))[:2])
            if cred["leaked"]:
                status = c.red("but also leaked, see above")
            elif cred["spread"]:
                status = c.yellow(f"sent to {cred['sites']} different sites")
            elif cred["unverified"]:
                status = c.yellow("owner unknown")
            else:
                status = c.green("only there")
            line(f"      {truncate(cred['label'], 44).ljust(label_width)}{c.dim('→')} {truncate(hosts_text, 50)}  "
                 f"{c.dim(via)}  {status}")
        if len(summary["credentials"]) > 15:
            line(c.dim(f"      … and {plural(len(summary['credentials']) - 15, 'more credential')}"))

    if summary["hosts"]:
        line("")
        line(f"  {c.bold('HOSTS')}")
        listed = summary["hosts"][:MAX_HOST_ROWS]
        for h in listed:
            label = "not inspected" if h["inspected"] == 0 else CATEGORY_LABEL.get(h["category"], "")
            count = plural(h["requests"], "conn") if h["inspected"] == 0 else plural(h["requests"], "req")
            extras = []
            if h["ids"]:
                extras.append(f"ids: {truncate(', '.join(h['ids']), 40)}")
            if h["blocked"]:
                extras.append(f"{h['blocked']} blocked")
            if h["errors"]:
                extras.append(f"{h['errors']} failed")
            if h["clients"]:
                extras.append(f"by {truncate(', '.join(h['clients']), 28)}")
            name = truncate(h["host"], host_width - 2).ljust(host_width)
            if h["category"] == "telemetry":
                name = c.yellow(name)
            tail = c.dim("   " + "  ·  ".join(extras)) if extras else ""
            line(f"      {name}{c.dim(label.ljust(17))}{count.rjust(8)}  ↑ {bytes_text(h['sent']).rjust(7)}  "
                 f"↓ {bytes_text(h['received']).rjust(7)}{tail}")
        if len(summary["hosts"]) > len(listed):
            rest = summary["hosts"][len(listed):]
            line(c.dim(f"      … and {plural(len(rest), 'more host')} (↑ {bytes_text(sum(h['sent'] for h in rest))} sent). "
                       "Use --html or --json for all of them."))

    opaque = [h for h in summary["hosts"] if h["opaque"] > 0]
    if opaque and summary.get("intercepting"):
        line("")
        line(f"  {c.bold('NOT INSPECTED')}  {c.dim('only the destination and size are known')}")
        for h in opaque[:MAX_ROWS]:
            line(f"      {h['host'].ljust(host_width)}{c.dim(truncate('; '.join(h['reasons']) or 'tunnelled', max(30, width - host_width - 8)))}")
        if len(opaque) > MAX_ROWS:
            line(c.dim(f"      … and {plural(len(opaque) - MAX_ROWS, 'more host')}"))

    notes = list(summary.get("notes") or [])[:5]
    detail_info = summary.get("detail") or {}
    if detail_info.get("dropped"):
        notes.append(f"this was a long session: the totals cover all {t['requests']} requests, the request-by-request "
                     f"list only the last {detail_info['kept']}")
    if summary.get("internalErrors"):
        notes.append(f"blabbermouth hit {plural(summary['internalErrors'], 'internal error')} and carried on; "
                     "some requests may be missing from this report")
    for note in notes:
        if out[-1] != "":
            line("")
        line(f"  {c.dim('note: ' + note)}")
    line("")
    return "\n".join(out)


def render_line(record: Dict[str, Any], color: bool = False) -> str:
    """One line per finished exchange, for --live."""
    c = _Palette(color)
    if record.get("blocked"):
        status = c.yellow("BLOCKED")
    elif record.get("unreachable"):
        status = f"{c.red('FAILED')} {c.dim(truncate(str(record.get('error')), 80))}"
    elif record.get("error"):
        status = c.red(str(record["error"])[:24])
    else:
        status = "" if record.get("status") is None else str(record["status"])
    size = f"↑{bytes_text(record.get('reqBytes') or 0)} ↓{bytes_text(record.get('resBytes') or 0)}"
    who = c.dim(f" [{record['client']['name']}]") if record.get("client") else ""
    if record.get("inspected"):
        target = f"{record['method']} {host_key(record)}{truncate(record.get('path') or '', 60)}"
    else:
        target = f"TUNNEL {host_key(record)} {c.dim('(not inspected)')}"
    flagged = [f for f in record.get("findings") or [] if f.get("class") == "leak"]
    flags = ""
    if flagged:
        texts = list(dict.fromkeys(f"{f['label']} in {place(f)}{' (redacted)' if f.get('redacted') else ''}" for f in flagged))
        flags = f"  {c.red('! ' + '; '.join(texts[:3]))}"
    return f"{c.dim('blabbermouth')} {target}  {status}  {c.dim(size)}{who}{flags}"
