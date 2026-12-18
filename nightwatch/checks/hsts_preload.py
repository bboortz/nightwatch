"""HSTS preload status – is the domain in the browsers' built-in HTTPS-only list?

Source: Chromium's `transport_security_state_static.json` (the list Chrome, Edge, Firefox
and Safari derive their preload lists from). The task named the source.chromium.org
viewer URL; that page is HTML, so the raw file is fetched from googlesource
(`?format=TEXT` = base64). Third-party download, nothing is sent to the target; cached
under `<cache_dir>/hsts_preload.json` for 30 days (~98k names, ~14 MB download).

Evaluation uses the `Strict-Transport-Security` header the header probe already saw on
the registrable domain (no extra request):
  * header served, domain not preloaded -> finding nw.hsts_not_preloaded (low)
  * domain preloaded -> coverage line "on the preload list" (good state, no finding)
"""
from __future__ import annotations

import base64
import json
import re
import time
from pathlib import Path

from ._common import finding, status

TOOL = "hsts-preload"
SOURCE = ("https://chromium.googlesource.com/chromium/src/+/main/net/http/"
          "transport_security_state_static.json?format=TEXT")
TTL_S = 30 * 86400
CACHE_NAME = "hsts_preload.json"
_COMMENT = re.compile(r"^\s*//.*$", re.M)


def parse_chromium_list(text: str) -> dict[str, bool]:
    """Chromium JSON (with // comment lines) -> {name: include_subdomains} for force-https entries."""
    data = json.loads(_COMMENT.sub("", text))
    out = {}
    for e in data.get("entries", []):
        if isinstance(e, dict) and e.get("mode") == "force-https" and e.get("name"):
            out[e["name"].lower()] = bool(e.get("include_subdomains"))
    return out


def preloaded(entries: dict[str, bool], domain: str) -> str | None:
    """-> the list entry that covers `domain` (itself, or a parent with include_subdomains), else None."""
    d = domain.lower().rstrip(".")
    if d in entries:
        return d
    labels = d.split(".")
    for i in range(1, len(labels)):
        parent = ".".join(labels[i:])
        if entries.get(parent):
            return parent
    return None


def load_list(cache_dir: str | Path, ua: str, fetch=None, now: float | None = None) -> tuple[dict | None, str | None]:
    """-> (entries, error). Uses the cache while it is younger than 30 days; a stale cache is still
    used (with its date) if the download fails."""
    from ..net import fetch_public
    fetch = fetch or fetch_public
    now = now or time.time()
    p = Path(cache_dir) / CACHE_NAME
    cached = None
    if p.exists():
        try:
            cached = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            cached = None
    if cached and now - cached.get("fetched_ts", 0) < TTL_S:
        return cached["entries"], None
    try:
        raw = fetch(SOURCE, ua, timeout=90)
        entries = parse_chromium_list(base64.b64decode(raw).decode("utf-8"))
    except Exception:  # network, base64 or JSON trouble: fall back to the stale copy, never crash
        return (cached["entries"], None) if cached else (None, "unreachable")
    if not entries:
        return (cached["entries"], None) if cached else (None, "invalid_output")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"fetched_ts": now, "source": SOURCE, "entries": entries}), encoding="utf-8")
    return entries, None


def hsts_preload_findings(domain: str, hsts_header: str | None, entry: str | None) -> list:
    if entry or not hsts_header:
        return []
    url = f"https://{domain}/"
    return [finding(
        "nw.hsts_not_preloaded", "web", "low", domain,
        de=dict(title="Domain steht nicht auf der HSTS-Preload-Liste der Browser",
                evidence=f"GET {url} -> Strict-Transport-Security: {hsts_header}; {domain} nicht in der "
                         "Chromium-Preload-Liste",
                why="Beim allerersten Besuch (oder nach Ablauf von max-age) kann ein Angreifer die Verbindung noch "
                    "auf HTTP umlenken; die Preload-Liste schließt diese Lücke im Browser selbst.",
                fix_summary="HSTS-Header auf Preload-Niveau bringen und die Domain auf hstspreload.org eintragen.",
                fix_steps=["Sicherstellen, dass alle Subdomains HTTPS können.",
                           "Header `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload` setzen.",
                           f"`{domain}` auf https://hstspreload.org/ einreichen."],
                verify=f"https://hstspreload.org/?domain={domain} zeigt „preloaded“ bzw. „pending“."),
        en=dict(title="Domain is not on the browsers' HSTS preload list",
                evidence=f"GET {url} -> Strict-Transport-Security: {hsts_header}; {domain} not on the "
                         "Chromium preload list",
                why="On the very first visit (or after max-age runs out) an attacker can still redirect the "
                    "connection to HTTP; the preload list closes that gap inside the browser itself.",
                fix_summary="Bring the HSTS header to preload level and submit the domain at hstspreload.org.",
                fix_steps=["Make sure every subdomain supports HTTPS.",
                           "Set `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`.",
                           f"Submit `{domain}` at https://hstspreload.org/."],
                verify=f"https://hstspreload.org/?domain={domain} shows \"preloaded\" or \"pending\"."))]


def run_hsts_preload(cache_dir, ua: str, domain: str, hsts_header: str | None, fetch=None) -> tuple[list, dict]:
    entries, err = load_list(cache_dir, ua, fetch)
    if err:
        return [], status(TOOL, domain, error=err)
    entry = preloaded(entries, domain)
    out = hsts_preload_findings(domain, hsts_header, entry)
    return out, status(TOOL, domain, len(out), preloaded=bool(entry), hsts_header=bool(hsts_header))
