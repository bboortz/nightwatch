"""BSI IT-Grundschutz / ISO 27001:2022 Annex A / NIST CSF 2.0 references per finding class.

Data lives in standards.json (keyed by Finding.check); loaded via importlib.resources so it
also works from the zipapp. See docs/standards-mapping.md for sources.
"""
from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources

FRAMEWORKS = ("bsi_grundschutz", "iso_27001_annex_a", "nist_csf_2")
SHORT = {"bsi_grundschutz": "BSI", "iso_27001_annex_a": "ISO", "nist_csf_2": "NIST"}


@lru_cache(maxsize=1)
def load() -> dict:
    return json.loads(resources.files("nightwatch").joinpath("standards.json").read_text(encoding="utf-8"))


def mapping(check: str) -> dict[str, list[str]]:
    return {k: v for k, v in (load().get(check) or {}).items() if k in FRAMEWORKS}


def known_checks() -> set[str]:
    return {k for k in load() if not k.startswith("_")}


def refs(check: str) -> list[str]:
    """Short refs in framework order, e.g. ["BSI APP.3.2", "ISO A.8.24", "NIST PR.DS-02"]."""
    m = mapping(check)
    return [f"{SHORT[fw]} {r}" for fw in FRAMEWORKS for r in m.get(fw, [])]


def title(framework: str, ref: str) -> str:
    return (load().get("_catalog", {}).get(framework) or {}).get(ref, "")


def tooltip(check: str) -> str:
    """Full names for the report tooltip, one per line."""
    m = mapping(check)
    return "\n".join(f"{SHORT[fw]} {r}: {title(fw, r)}" for fw in FRAMEWORKS for r in m.get(fw, []))
