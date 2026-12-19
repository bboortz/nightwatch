"""Security headers probe (Tier 1) – evaluated on each HTTPS endpoint's `/` response.

The equivalent of `curl -sI https://host/`. It reuses the response of the
`GET /` that scan.scan_web already sends through net.Prober (scope gate, rate
limit, scanner user agent) – the same headers, one request fewer, and no
HEAD-vs-GET differences (some servers answer HEAD with 405). No external dependency.

Checked: Strict-Transport-Security, Content-Security-Policy, X-Frame-Options,
X-Content-Type-Options, Referrer-Policy – presence and obvious misconfiguration.
Only 2xx responses are judged: redirects and error pages are not the page.
"""
from __future__ import annotations

import re

from ..model import CONFIRMED, Finding

HSTS_MIN = 15552000  # 180 days, the common baseline (testssl.sh, Mozilla Observatory)
HEADERS = ("strict-transport-security", "content-security-policy", "x-frame-options",
           "x-content-type-options", "referrer-policy")
WHAT = {
    "strict-transport-security": ("erzwingt HTTPS im Browser (HSTS)", "forces HTTPS in the browser (HSTS)"),
    "content-security-policy": ("begrenzt, welche Skripte die Seite laden darf", "limits which scripts the page may load"),
    "x-frame-options": ("verhindert Einbettung der Seite in fremde Seiten (Clickjacking)",
                        "stops other sites from embedding the page (clickjacking)"),
    "x-content-type-options": ("verhindert falsche Interpretation von Dateitypen", "stops browsers from misreading file types"),
    "referrer-policy": ("verhindert, dass vollständige URLs an fremde Seiten weitergegeben werden",
                        "stops full URLs from leaking to other sites"),
}
RECOMMENDED = {
    "strict-transport-security": "max-age=31536000",
    "content-security-policy": "default-src 'self'; frame-ancestors 'self'",
    "x-frame-options": "SAMEORIGIN",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
}


def _csp_directive(csp: str, name: str) -> str | None:
    for part in csp.split(";"):
        bits = part.strip().split(None, 1)
        if bits and bits[0].lower() == name:
            return bits[1] if len(bits) > 1 else ""
    return None


def evaluate_headers(hdr: dict[str, str]) -> tuple[list[str], list[tuple[str, str, str]]]:
    """Lower-cased response headers -> (missing, [(header, problem_de, problem_en)])."""
    h = {k.lower(): v for k, v in hdr.items()}
    missing, weak = [], []
    csp = h.get("content-security-policy", "")

    hsts = h.get("strict-transport-security")
    if hsts is None:
        missing.append("strict-transport-security")
    else:
        m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
        age = int(m.group(1)) if m else None
        if age is None or age < HSTS_MIN:
            weak.append(("strict-transport-security",
                         f"max-age={age if age is not None else '?'} ist kürzer als 180 Tage",
                         f"max-age={age if age is not None else '?'} is shorter than 180 days"))

    if not csp:
        missing.append("content-security-policy")
    else:
        script = _csp_directive(csp, "script-src")
        src = script if script is not None else _csp_directive(csp, "default-src")
        if src is None:
            weak.append(("content-security-policy", "weder script-src noch default-src gesetzt – Skripte sind nicht begrenzt",
                         "neither script-src nor default-src is set – scripts are not restricted"))
        else:
            toks = src.lower().split()
            nonce_or_hash = any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for t in toks)
            probs = []
            if "'unsafe-inline'" in toks and not nonce_or_hash:
                probs.append("'unsafe-inline'")
            if "'unsafe-eval'" in toks:
                probs.append("'unsafe-eval'")
            if any(t in ("*", "http:", "https:", "data:") for t in toks):
                probs.append("Platzhalter-Quelle (*, http:, https:, data:)")
            if probs:
                en = [p.replace("Platzhalter-Quelle", "wildcard source") for p in probs]
                weak.append(("content-security-policy", f"Skript-Quellen erlauben {', '.join(probs)}",
                             f"script sources allow {', '.join(en)}"))

    xfo = h.get("x-frame-options")
    frame_ancestors = _csp_directive(csp, "frame-ancestors") is not None if csp else False
    if xfo is None:
        if not frame_ancestors:  # CSP frame-ancestors supersedes X-Frame-Options
            missing.append("x-frame-options")
    elif xfo.strip().upper() not in ("DENY", "SAMEORIGIN") and not frame_ancestors:
        weak.append(("x-frame-options", f"Wert {xfo.strip()!r} wird von Browsern nicht unterstützt",
                     f"value {xfo.strip()!r} is not supported by browsers"))

    xcto = h.get("x-content-type-options")
    if xcto is None:
        missing.append("x-content-type-options")
    elif xcto.strip().lower() != "nosniff":
        weak.append(("x-content-type-options", f"Wert {xcto.strip()!r} statt `nosniff`", f"value {xcto.strip()!r} instead of `nosniff`"))

    rp = h.get("referrer-policy")
    if rp is None:
        missing.append("referrer-policy")
    else:
        last = rp.split(",")[-1].strip().lower()  # browsers use the last value they understand
        if last in ("unsafe-url", "no-referrer-when-downgrade"):
            weak.append(("referrer-policy", f"`{last}` gibt vollständige URLs an fremde Seiten weiter",
                         f"`{last}` passes full URLs to other sites"))
    return missing, weak


def header_findings(host: str, port: int, url: str, status: int, hdr: dict[str, str]) -> list[Finding]:
    if not 200 <= status < 300:
        return []
    missing, weak = evaluate_headers(hdr)
    asset = f"{host}:{port}"
    out: list[Finding] = []
    if missing:
        out.append(Finding(
            check="web.headers", area="web", severity="low", confidence=CONFIRMED,
            title="Sicherheits-Header der Webseite fehlen", asset=asset,
            evidence=f"GET {url} -> HTTP {status}; fehlend: {', '.join(missing)}",
            why="Diese Header sind ein günstiger Zusatzschutz gegen häufige Browser-Angriffe.",
            fix_summary="Fehlende Sicherheits-Header im Webserver ergänzen.",
            fix_steps=[f"Header `{h}` setzen – {WHAT[h][0]} (Startwert: `{RECOMMENDED[h]}`)." for h in missing]
                      + ["Seite danach einmal komplett durchklicken, da eine zu strenge Content-Security-Policy Funktionen blockieren kann."],
            owner_hint="Webhoster / Webagentur",
            verify=f"`curl -sI {url}` listet die Header {', '.join(missing)}.",
            i18n={"en": dict(
                title="Website security headers are missing",
                evidence=f"GET {url} -> HTTP {status}; missing: {', '.join(missing)}",
                why="These headers are a cheap extra layer of protection against common browser attacks.",
                fix_summary="Add the missing security headers in the web server.",
                fix_steps=[f"Set header `{h}` – {WHAT[h][1]} (starting value: `{RECOMMENDED[h]}`)." for h in missing]
                          + ["Click through the whole site afterwards; a too-strict Content-Security-Policy can block features."],
                owner_hint="Web host / web agency",
                verify=f"`curl -sI {url}` lists the headers {', '.join(missing)}.")}))
    if weak:
        names = ", ".join(h for h, _, _ in weak)
        out.append(Finding(
            check="web.headers_weak", area="web", severity="low", confidence=CONFIRMED,
            title="Sicherheits-Header der Webseite sind zu schwach eingestellt", asset=asset,
            evidence=f"GET {url} -> HTTP {status}; " + "; ".join(f"{h}: {de}" for h, de, _ in weak),
            why="Ein falsch gesetzter Header wirkt wie ein fehlender – der Schutz ist nur scheinbar vorhanden.",
            fix_summary=f"Werte von {names} korrigieren.",
            fix_steps=[f"`{h}` korrigieren: {de} (Startwert: `{RECOMMENDED[h]}`)." for h, de, _ in weak]
                      + ["Seite danach einmal komplett durchklicken."],
            owner_hint="Webhoster / Webagentur",
            verify=f"`curl -sI {url}` zeigt für {names} die korrigierten Werte.",
            i18n={"en": dict(
                title="Website security headers are set too weakly",
                evidence=f"GET {url} -> HTTP {status}; " + "; ".join(f"{h}: {en}" for h, _, en in weak),
                why="A misconfigured header works like a missing one – the protection only looks present.",
                fix_summary=f"Correct the values of {names}.",
                fix_steps=[f"Fix `{h}`: {en} (starting value: `{RECOMMENDED[h]}`)." for h, _, en in weak]
                          + ["Click through the whole site afterwards."],
                owner_hint="Web host / web agency",
                verify=f"`curl -sI {url}` shows the corrected values for {names}.")}))
    return out
