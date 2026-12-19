"""Convert a nightwatch run (the JSON written by `run`) into SARIF 2.1.0.

Mapping (one SARIF `result` per finding):

* `ruleId`            = "nw." + finding.check   (e.g. `nw.web.exposed_path`)
* `level`             = high -> error, medium -> warning, low/info -> note
* `message.text`      = English title + asset + English fix summary
* `security-severity` = CVSS score if the finding has one, else a stable mapping
                        high 9.0 / medium 6.0 / low 3.0 / info 1.0 (as a string: GitHub requires that)
* `tags`              = ["security"]
* location            = an *anchor file*. nightwatch findings live on hosts, not in source files,
                        but GitHub code scanning only renders alerts that point at a real file in the
                        repository. The default anchor is the config file of the run (relative to the
                        current directory where possible). Override with `--sarif-anchor <path>`
                        (e.g. `scope.yml`). The affected asset is carried in `logicalLocations` and
                        in the message.
* `partialFingerprints["nightwatch/v1"]` = the stable finding id, so alerts survive reruns.

Coverage gaps are never silently dropped: every coverage row with an `error`, and every partial
row (`unanswered` > 0), becomes a `toolExecutionNotification`, and `executionSuccessful` is false
if any check failed. A failed check must not look like a clean result in code scanning either.

`automationDetails.id = "nightwatch/v1"` so the upload coexists with CodeQL.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from . import __version__
from .model import Finding, localized

SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
SARIF_VERSION = "2.1.0"
AUTOMATION_ID = "nightwatch/v1"
INFO_URI = "https://github.com/bboortz/nightwatch"

LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "note"}
FALLBACK_SEVERITY = {"high": 9.0, "medium": 6.0, "low": 3.0, "info": 1.0}


def rule_id(f: Finding) -> str:
    return f"nw.{f.check}"


def security_severity(f: Finding) -> str:
    score = f.cvss if f.cvss is not None else FALLBACK_SEVERITY.get(f.severity, 1.0)
    return f"{float(score):.1f}"


def default_anchor(config_path: str | os.PathLike | None) -> str:
    """Repository-relative-looking path for the SARIF location. POSIX separators, never absolute."""
    if not config_path:
        return "config/nightwatch.toml"
    p = Path(config_path).resolve()
    try:
        return p.relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return p.name


def _message(en: Finding) -> str:
    text = f"{en.title} ({en.asset})"
    if en.fix_summary:
        text += f". Fix: {en.fix_summary}"
    if en.confidence == "likely":
        text += " [likely: based on a version banner]"
    return text


def _rule(en: Finding, severity: str) -> dict:
    return {
        "id": rule_id(en),
        "name": en.check.replace(".", "_"),
        "shortDescription": {"text": en.title},
        "fullDescription": {"text": en.why or en.title},
        "helpUri": INFO_URI,
        "help": {"text": en.fix_summary or en.title},
        "defaultConfiguration": {"level": LEVEL.get(en.severity, "note")},
        "properties": {"tags": ["security"], "security-severity": severity},
    }


def _notifications(coverage: dict) -> list[dict]:
    out = []
    for tool, rows in sorted((coverage or {}).items()):
        for r in rows or []:
            target = r.get("target", "")
            if "error" in r:
                out.append({"level": "error",
                            "message": {"text": f"{tool}: {target or 'run'}: not checked ({r['error']})"},
                            "descriptor": {"id": f"nw.coverage.{tool}"}})
            elif r.get("unanswered"):
                out.append({"level": "warning",
                            "message": {"text": f"{tool}: {target}: partially checked "
                                                f"({r['unanswered']} of {r['unanswered'] + r.get('paths', 0)} "
                                                "requests unanswered)"},
                            "descriptor": {"id": f"nw.coverage.{tool}"}})
    return out


def to_sarif(run: dict, anchor: str = "config/nightwatch.toml") -> dict:
    """SARIF 2.1.0 log for one run. Pure function: no I/O."""
    rules: dict[str, dict] = {}
    results = []
    for raw in run.get("findings", []):
        f = Finding(**raw) if isinstance(raw, dict) else raw
        en = localized(f, "en")
        sev = security_severity(f)
        rid = rule_id(f)
        rule = rules.get(rid)
        if rule is None:
            rules[rid] = _rule(en, sev)
        elif float(sev) > float(rule["properties"]["security-severity"]):
            # GitHub reads severity from the rule: keep the worst result of that rule
            rule["properties"]["security-severity"] = sev
        props = {"tags": ["security"], "security-severity": sev, "confidence": f.confidence,
                 "severity": f.severity, "asset": f.asset}
        if f.cves:
            props["cves"] = list(f.cves)
        if f.epss is not None:
            props["epss"] = f.epss
        if f.exploited_in_wild:
            props["kev"] = True
        results.append({
            "ruleId": rid,
            "ruleIndex": list(rules).index(rid),
            "level": LEVEL.get(f.severity, "note"),
            "message": {"text": _message(en)},
            "locations": [{
                "physicalLocation": {"artifactLocation": {"uri": anchor},
                                     "region": {"startLine": 1}},
                "logicalLocations": [{"name": f.asset, "kind": "resource"}],
            }],
            "partialFingerprints": {AUTOMATION_ID: f.id},
            "properties": props,
        })
    notes = _notifications(run.get("coverage") or {})
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {"driver": {
                "name": "nightwatch",
                "semanticVersion": str(run.get("version") or __version__),
                "informationUri": INFO_URI,
                "rules": list(rules.values()),
            }},
            "automationDetails": {"id": AUTOMATION_ID},
            "invocations": [{
                "executionSuccessful": not any(n["level"] == "error" for n in notes),
                "toolExecutionNotifications": notes,
            }],
            "results": results,
            "properties": {"domain": run.get("domain"), "scanDate": run.get("scan_date"),
                           "trafficLight": run.get("traffic_light")},
        }],
    }


def write_sarif(run: dict, path: str | os.PathLike, anchor: str) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(to_sarif(run, anchor), ensure_ascii=False, indent=2), encoding="utf-8")
    return p
