"""CSV export: one row per finding (`--csv out.csv`), for spreadsheets and ticket imports."""
from __future__ import annotations

import csv
import io
from pathlib import Path

from .model import Finding
from .standards import refs

COLUMNS = ("id", "run_date", "domain", "asset", "severity", "confidence", "title_en", "title_de",
           "cve", "epss", "cvss", "kev", "standards")


def rows(run: dict) -> list[dict[str, str]]:
    out = []
    for f in run.get("findings", []):
        f = Finding(**f) if isinstance(f, dict) else f
        en = (f.i18n or {}).get("en", {})
        out.append({
            "id": f.id, "run_date": run.get("scan_date", ""), "domain": run.get("domain", ""), "asset": f.asset,
            "severity": f.severity, "confidence": f.confidence,
            "title_en": en.get("title") or f.title, "title_de": f.title,
            "cve": "|".join(f.cves), "epss": "" if f.epss is None else f"{f.epss:.5f}",
            "cvss": "" if f.cvss is None else f"{f.cvss:.1f}", "kev": "true" if f.exploited_in_wild else "false",
            "standards": "|".join(refs(f.check)),
        })
    return out


def to_csv(run: dict) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=COLUMNS, lineterminator="\n")
    w.writeheader()
    w.writerows(rows(run))
    return buf.getvalue()


def write_csv(run: dict, path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(to_csv(run), encoding="utf-8")
    return p
