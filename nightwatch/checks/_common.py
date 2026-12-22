"""Shared helpers for the depth checks (nw.* finding classes).

Facts (check id, area, severity, asset, confidence) are passed once; the wording
comes as one dict per language with the model.TEXT_FIELDS keys. German is the
base text (model convention), English goes into i18n["en"].
"""
from __future__ import annotations

from ..model import CONFIRMED, TEXT_FIELDS, Finding

WEB_OWNER = ("Webhoster / Webagentur", "Web host / web agency")
DNS_OWNER = ("DNS-Verwalter", "DNS manager")
MAIL_OWNER = ("Mail-Admin / DNS-Verwalter", "Mail admin / DNS manager")


def finding(check: str, area: str, severity: str, asset: str, de: dict, en: dict,
            owner: tuple[str, str] = WEB_OWNER, confidence: str = CONFIRMED) -> Finding:
    for lang, d in (("de", de), ("en", en)):
        missing = set(TEXT_FIELDS) - {"owner_hint"} - set(d)
        if missing:
            raise ValueError(f"{check}: {lang} text lacks {sorted(missing)}")
    if len(de["fix_steps"]) != len(en["fix_steps"]):
        raise ValueError(f"{check}: fix_steps differ in length between de and en")
    return Finding(check=check, area=area, severity=severity, confidence=confidence, asset=asset,
                   owner_hint=owner[0], **de, i18n={"en": dict(owner_hint=owner[1], **en)})


def status(tool: str, target: str, findings: int | None = None, error: str | None = None, **extra) -> dict:
    """Coverage row. A check that did not run carries `error` – it never reads as a clean pass."""
    row = {"target": target, "tool": tool, **extra}
    if error:
        row["error"] = error
    else:
        row["findings"] = findings or 0
    return row
