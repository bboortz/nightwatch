"""Stage 4 – rank findings and compare with the previous run.

Priority order (handoff): exploited in the wild, then exposed remote access /
databases, then EPSS, then CVSS / severity. A finding present in the previous
run but missing now is reported as closed.
"""
from __future__ import annotations

from .model import CONFIRMED, Finding

SEV = {"high": 3, "medium": 2, "low": 1, "info": 0}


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
        for pf in previous.get("findings", []):
            if pf["id"] not in now:
                closed.append({"id": pf["id"], "title": pf["title"], "asset": pf["asset"],
                               "since": previous.get("scan_date"),
                               "i18n": {lg: {"title": v["title"]} for lg, v in (pf.get("i18n") or {}).items()
                                        if v.get("title")}})
    run["closed"] = closed
    return run
