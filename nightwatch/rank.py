"""Stage 4 – rank findings and compare with the previous run.

Priority order (handoff): exploited in the wild, then exposed remote access /
databases, then EPSS, then CVSS / severity. A finding present in the previous
run but missing now is reported as closed.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from .model import CONFIRMED, Finding

SEV = {"high": 3, "medium": 2, "low": 1, "info": 0}
# check ids replaced by a newer check: an old finding is not "closed" while its
# successor still reports the same path on the same host (Tier 2 renamed the .git/.env
# probe). Matched on host, not host:port: the old check ran on every web port, the new
# probe runs on one port per host (HTTPS first).
SUPERSEDED = {"web.sensitive_file": "web.exposed_path"}
_URL_IN_EVIDENCE = re.compile(r"\b(?:GET|HEAD) (https?://\S+) ->")


def host_path(evidence: str) -> tuple[str, str] | None:
    """(host, path) of the URL a path finding's evidence starts with, e.g. `GET https://h/.env -> …`."""
    m = _URL_IN_EVIDENCE.search(evidence or "")
    if not m:
        return None
    u = urlsplit(m.group(1))
    return (u.hostname or "").lower(), u.path


def sort_key(f: Finding):
    return (
        not f.exploited_in_wild,
        not f.remote_access,
        -(f.epss or 0.0),
        -(f.cvss or 0.0),
        -SEV.get(f.severity, 0),
        f.confidence != CONFIRMED,
        f.asset,
    )


def traffic_light(findings: list[Finding]) -> str:
    if any(f.exploited_in_wild or (f.severity == "high" and f.confidence == CONFIRMED) for f in findings):
        return "red"
    if any(f.severity in ("high", "medium") for f in findings):
        return "yellow"
    return "green"


def rank(run: dict, previous: dict | None = None, top_n: int = 5) -> dict:
    findings = [Finding(**f) if isinstance(f, dict) else f for f in run["findings"]]
    findings.sort(key=sort_key)
    run["findings"] = findings
    # "this week": high/medium items, at most top_n, at least 3 if available
    actionable = [f.id for f in findings if f.severity in ("high", "medium")]
    if len(actionable) < 3:
        actionable += [f.id for f in findings if f.id not in actionable][: 3 - len(actionable)]
    run["top"] = actionable[:top_n]
    run["traffic_light"] = traffic_light(findings)

    closed = []
    if previous:
        now = {f.id for f in findings}
        now_paths = {(f.check, host_path(f.evidence)) for f in findings if f.check in SUPERSEDED.values()}
        for pf in previous.get("findings", []):
            succ = SUPERSEDED.get(pf.get("check", ""))
            hp = host_path(pf.get("evidence", "")) if succ else None
            if hp and (succ, hp) in now_paths:
                continue
            if pf["id"] not in now:
                closed.append({"id": pf["id"], "title": pf["title"], "asset": pf["asset"],
                               "since": previous.get("scan_date"),
                               "i18n": {lg: {"title": v["title"]} for lg, v in (pf.get("i18n") or {}).items()
                                        if v.get("title")}})
    run["closed"] = closed
    return run
