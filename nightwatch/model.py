"""Findings model and the JSON run file passed between pipeline stages."""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path

CONFIRMED = "confirmed"
LIKELY = "likely"

AREAS = ("services", "web", "mail", "dns", "certificates", "vulnerabilities", "discovery")


@dataclass
class Finding:
    check: str                 # e.g. "ports.remote_access", "web.headers"
    area: str                  # one of AREAS
    title: str                 # plain-language title (base text is German; see i18n)
    asset: str                 # host or host:port
    evidence: str              # raw proof from the scan
    confidence: str            # CONFIRMED or LIKELY (banner-based => LIKELY)
    severity: str              # "high" | "medium" | "low" | "info"
    why: str                   # one sentence: why it matters
    fix_summary: str
    fix_steps: list[str]
    owner_hint: str            # who usually fixes it
    verify: str                # how the technician confirms the fix
    exploited_in_wild: bool = False
    epss: float | None = None
    cvss: float | None = None
    cves: list[str] = field(default_factory=list)
    remote_access: bool = False
    product: str | None = None   # banner product/version for enrichment, e.g. "OpenSSH 8.2p1"
    i18n: dict = field(default_factory=dict)  # {"en": {"title": ..., "why": ..., ...}} overrides per language
    id: str = ""
    diff: str = ""               # NEW | UNCHANGED | CHANGED vs. the previous run ("" = no previous run)

    def __post_init__(self):
        if self.confidence not in (CONFIRMED, LIKELY):
            raise ValueError(f"bad confidence {self.confidence!r}")
        if not self.id:
            self.id = finding_id(self.check, self.asset, self.title)


TEXT_FIELDS = ("title", "evidence", "why", "fix_summary", "fix_steps", "owner_hint", "verify")


def localized(f: Finding, lang: str) -> Finding:
    """Copy of `f` with the text fields of `lang` applied. Base text (German) is the fallback.

    Only wording changes; facts (asset, severity, CVEs, scores, id) are shared by all languages.
    """
    over = {k: v for k, v in (f.i18n or {}).get(lang, {}).items() if k in TEXT_FIELDS and v}
    return replace(f, **over) if over else f


def finding_id(check: str, asset: str, discriminator: str = "") -> str:
    """Stable id so a rerun can tell which findings were closed."""
    return hashlib.sha1(f"{check}|{asset}|{discriminator}".encode()).hexdigest()[:12]


def load_run(path: str | Path) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def save_run(run: dict, path: str | Path) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix + ".tmp")
    tmp.write_text(json.dumps(run, ensure_ascii=False, indent=2, default=_default), encoding="utf-8")
    tmp.replace(p)


def _default(o):
    if isinstance(o, Finding):
        return asdict(o)
    raise TypeError(type(o))


def findings_of(run: dict) -> list[Finding]:
    return [Finding(**f) for f in run.get("findings", [])]
