"""Stage 4 – rank findings and compare with the previous run.

Priority order (handoff): exploited in the wild, then exposed remote access /
databases, then EPSS, then CVSS / severity. A finding present in the previous
run but missing now is reported as closed.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from .model import CONFIRMED, Finding

NEW, FIXED, UNCHANGED, CHANGED = "NEW", "FIXED", "UNCHANGED", "CHANGED"
# timestamps inside evidence ("2026-12-18 15:34 UTC: TCP connection …") change on every run
_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2})?(?:\s?UTC|Z)?)?")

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


def _fingerprint(f: dict) -> tuple:
    """What counts as a change of an otherwise identical finding: severity, confidence, KEV, CVE set, evidence
    (with run timestamps removed)."""
    return (f.get("severity"), f.get("confidence"), bool(f.get("exploited_in_wild")), tuple(sorted(f.get("cves") or [])),
            _TIMESTAMP.sub("<ts>", f.get("evidence") or ""))


def diff_status(findings: list[Finding], previous: dict) -> tuple[dict[str, str], set[str]]:
    """-> (current finding id -> NEW / UNCHANGED / CHANGED, ids of previous findings that were matched).

    Same id (check + asset + title) -> UNCHANGED, or CHANGED if severity/evidence/CVEs differ.
    No id match, but exactly one previous finding with the same check + asset that is itself unmatched
    (e.g. the title carries a number: "expires in 12 days") -> CHANGED. Otherwise NEW.
    """
    prev = {pf["id"]: pf for pf in previous.get("findings", []) if isinstance(pf, dict) and pf.get("id")}
    out: dict[str, str] = {}
    matched: set[str] = set()
    for f in findings:
        pf = prev.get(f.id)
        if pf is not None:
            matched.add(f.id)
            out[f.id] = UNCHANGED if _fingerprint(pf) == _fingerprint(f.__dict__) else CHANGED
    by_key: dict[tuple, list[str]] = {}
    for pid, pf in prev.items():
        if pid not in matched:
            by_key.setdefault((pf.get("check"), pf.get("asset")), []).append(pid)
    for f in findings:
        if f.id in out:
            continue
        cands = by_key.get((f.check, f.asset), [])
        if len(cands) == 1:
            matched.add(cands.pop())
            out[f.id] = CHANGED
        else:
            out[f.id] = NEW
    return out, matched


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
    for f in findings:
        f.diff = ""
    if previous:
        status, matched = diff_status(findings, previous)
        for f in findings:
            f.diff = status[f.id]
        now = {f.id for f in findings}
        now_paths = {(f.check, host_path(f.evidence)) for f in findings if f.check in SUPERSEDED.values()}
        for pf in previous.get("findings", []):
            succ = SUPERSEDED.get(pf.get("check", ""))
            hp = host_path(pf.get("evidence", "")) if succ else None
            if hp and (succ, hp) in now_paths:
                continue
            if pf["id"] not in now and pf["id"] not in matched:
                closed.append({"id": pf["id"], "title": pf["title"], "asset": pf["asset"], "diff": FIXED,
                               "check": pf.get("check", ""), "severity": pf.get("severity", ""),
                               "since": previous.get("scan_date"),
                               "i18n": {lg: {"title": v["title"]} for lg, v in (pf.get("i18n") or {}).items()
                                        if v.get("title")}})
    run["closed"] = closed
    if previous:
        counts = {k: sum(f.diff == k for f in findings) for k in (NEW, CHANGED, UNCHANGED)}
        counts[FIXED] = len(closed)
        run["diff"] = {"previous_scan_date": previous.get("scan_date"), "counts": counts}
    else:
        run.pop("diff", None)
    return run
