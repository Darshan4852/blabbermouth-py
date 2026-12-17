"""Keeps the last few runs on disk so a report can be shown again or exported
later. What is stored is the summary plus one line per exchange: where it
went, how big it was, what was found. Never header values, never bodies, and
paths are masked before they get here."""

from __future__ import annotations

import json
import os
import re
import time
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional

from .report import describe

KEEP_RUNS = 20


def home_dir(env: Optional[Mapping[str, str]] = None) -> str:
    env = os.environ if env is None else env
    return env.get("BLABBERMOUTH_HOME") or os.path.join(os.path.expanduser("~"), ".blabbermouth")


def _drop_none(d: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in d.items() if v is not None}


def public_record(record: Dict[str, Any]) -> Dict[str, Any]:
    """The subset of a record that is safe and useful to keep."""
    client = record.get("client")
    out = {
        "id": record.get("id"), "t0": record.get("t0"), "dur": record.get("dur"), "protocol": record.get("protocol"),
        "httpVersion": record.get("httpVersion"), "method": record.get("method"), "host": record.get("host"),
        "port": record.get("port"), "path": record.get("path"), "status": record.get("status"),
        "reqBytes": record.get("reqBytes"), "resBytes": record.get("resBytes"),
        "reqContentType": record.get("reqContentType"), "resContentType": record.get("resContentType"),
        "category": record.get("category"),
        "client": _drop_none({"pid": client.get("pid"), "name": client.get("name"), "chain": client.get("chain"),
                              "root": client.get("root") or None}) if client else None,
        "inspected": record.get("inspected"),
        "blocked": record.get("blocked") or None,
        "rejected": record.get("rejected") or None,
        "incomplete": record.get("incomplete") or None,
        "error": record.get("error"),
        "note": record.get("note"),
        "ids": record.get("ids") or None,
        "findings": [_drop_none({
            "label": f.get("label"), "kind": f.get("kind"), "class": f.get("class"), "severity": f.get("severity"),
            "encoding": f.get("encoding"), "where": f.get("where"), "detail": f.get("detail"), "count": f.get("count"),
            "redacted": f.get("redacted") or None, "verified": f.get("verified") or None, "belongs": f.get("belongs"),
        }) for f in record.get("findings") or []],
    }
    keep_none = {"client", "error", "note", "status", "dur"}
    return {k: v for k, v in out.items() if v is not None or k in keep_none}


def _iso(ms: Optional[int]) -> str:
    when = datetime.fromtimestamp((ms if ms is not None else time.time() * 1000) / 1000, timezone.utc)
    return when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond // 1000:03d}Z"


def _private_write(path: str, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)


def save_run(summary: Dict[str, Any], records: Iterable[Dict[str, Any]],
             env: Optional[Mapping[str, str]] = None) -> str:
    directory = os.path.join(home_dir(env), "runs")
    os.makedirs(directory, mode=0o700, exist_ok=True)
    started = summary.get("startedAt") or _iso(None)
    stamp = re.sub(r"[:.]", "-", started)
    file = os.path.join(directory, f"{stamp}.json")
    _private_write(file, json.dumps({"summary": summary, "records": [public_record(r) for r in records]},
                                    separators=(",", ":"), ensure_ascii=False))
    runs = sorted(f for f in os.listdir(directory) if f.endswith(".json"))
    for old in runs[: max(0, len(runs) - KEEP_RUNS)]:
        try:
            os.remove(os.path.join(directory, old))
        except OSError:
            pass
    return file


def run_ids(env: Optional[Mapping[str, str]] = None) -> List[str]:
    """The ids of the saved runs, newest first. An id is the file's name
    without its extension, and the only ids ever acted on are ones found here,
    so no id from outside can point anywhere else."""
    directory = os.path.join(home_dir(env), "runs")
    try:
        names = [e.name for e in os.scandir(directory) if e.is_file(follow_symlinks=False) and e.name.endswith(".json")]
    except OSError:
        return []
    return sorted((n[: -len(".json")] for n in names), reverse=True)


def _run_file(run_id: str, env: Optional[Mapping[str, str]]) -> str:
    return os.path.join(home_dir(env), "runs", f"{run_id}.json")


def load_run(run_id: str, env: Optional[Mapping[str, str]] = None) -> Optional[Dict[str, Any]]:
    """The saved run with this id, or None. Raises if the file cannot be read."""
    if run_id not in run_ids(env):
        return None
    with open(_run_file(run_id, env), encoding="utf-8") as f:
        run = json.load(f)
    if not isinstance(run, dict) or not isinstance(run.get("summary"), dict) or not run["summary"].get("totals"):
        raise ValueError("not a saved run")
    return {"id": run_id, "file": _run_file(run_id, env), "summary": describe(run["summary"]),
            "records": run.get("records") or []}


def list_runs(env: Optional[Mapping[str, str]] = None) -> List[Dict[str, Any]]:
    """One line per saved run. A damaged file is listed too, so it can be deleted."""
    out = []
    for run_id in run_ids(env):
        try:
            run = load_run(run_id, env)
            assert run is not None
            s = run["summary"]
            out.append({"id": run_id, "command": s.get("command") or "", "startedAt": s.get("startedAt"),
                        "verdict": s.get("verdict"), "verdictWord": s.get("verdictWord"), "quiet": s.get("quiet"),
                        "requests": s["totals"]["requests"]})
        except Exception:
            out.append({"id": run_id, "command": "", "startedAt": None, "verdict": None, "verdictWord": None,
                        "quiet": False, "requests": None})
    return out


def delete_runs(which: str, env: Optional[Mapping[str, str]] = None) -> int:
    """Deletes one saved run, or with 'all' every one. Returns how many went."""
    ids = run_ids(env)
    gone = ids if which == "all" else [i for i in ids if i == which]
    for run_id in gone:
        os.remove(_run_file(run_id, env))
    return len(gone)


def load_last_run(env: Optional[Mapping[str, str]] = None) -> Optional[Dict[str, Any]]:
    ids = run_ids(env)
    return load_run(ids[0], env) if ids else None


# Programs that would not accept the interception certificate for a host.
# Remembering them means a command fails because of us at most once.


def _untrusting_file(env: Optional[Mapping[str, str]]) -> str:
    return os.path.join(home_dir(env), "untrusting.json")


def load_untrusting(env: Optional[Mapping[str, str]] = None) -> Dict[str, List[str]]:
    try:
        with open(_untrusting_file(env), encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def remember_untrusting(exe: str, host: str, env: Optional[Mapping[str, str]] = None) -> None:
    try:
        data = load_untrusting(env)
        hosts = set(data.get(exe) or [])
        hosts.add(host)
        data[exe] = sorted(hosts)
        os.makedirs(home_dir(env), mode=0o700, exist_ok=True)
        _private_write(_untrusting_file(env), json.dumps(data, indent=2))
    except Exception:
        pass  # remembering is a convenience, never a requirement


def forget_untrusting(env: Optional[Mapping[str, str]] = None) -> None:
    try:
        os.remove(_untrusting_file(env))
    except FileNotFoundError:
        pass
