"""Stage 5 – render the German HTML report (prints to 2-3 PDF pages).

Template-only by design: every sentence is either fixed template text or a
field of a finding. The optional language-model rewording hook (`[llm]`) may
only rephrase `title`/`why`; if it is disabled or fails, templates are used.
"""
from __future__ import annotations

import base64
import mimetypes
from html import escape
from pathlib import Path

from .config import Config
from .model import CONFIRMED, Finding

L = {
    "de": {
        "title": "Exposure Check – Bericht", "domain": "Domain", "date": "Scan-Datum",
        "light": {"red": "Rot – Handlungsbedarf diese Woche", "yellow": "Gelb – Verbesserungen empfohlen",
                  "green": "Grün – keine dringenden Punkte gefunden"},
        "summary_n": "{n} Punkt(e) sollten diese Woche behoben werden.",
        "summary_0": "Diese Woche ist kein Punkt dringend zu beheben.",
        "top": "Diese Woche: die wichtigsten Maßnahmen", "who": "Wer behebt das üblicherweise",
        "detail": "Ticket-fertige Details", "asset": "Betroffenes System", "evidence": "Nachweis",
        "steps": "Schritte", "verify": "Prüfung nach dem Fix", "confidence": "Sicherheit der Aussage",
        "conf": {"confirmed": "bestätigt", "likely": "wahrscheinlich (nur aus Versionsangabe abgeleitet)"},
        "kev": "Wird laut CISA aktiv ausgenutzt", "epss": "EPSS (Ausnutzungswahrscheinlichkeit 30 Tage)",
        "rest": "Alle weiteren Funde", "none_rest": "Keine weiteren Funde.",
        "area": {"services": "Dienste", "web": "Web", "mail": "Mail", "certificates": "Zertifikate",
                 "vulnerabilities": "Bekannte Schwachstellen", "discovery": "Inventar"},
        "closed": "Seit dem letzten Scan geschlossen", "checked": "Was geprüft wurde – und was nicht",
        "not_checked": ("Nicht geprüft: interne Netze, Logins/Passwörter, Ausnutzbarkeit (keine Angriffe), "
                        "Anwendungslogik, geleakte Zugangsdaten, Server ohne öffentlichen DNS-Namen. "
                        "„Keine Funde“ heißt nicht „sicher“."),
        "aged": "Ergebnisse gelten für den Scan-Zeitpunkt und veralten innerhalb weniger Tage.",
        "sev": {"high": "hoch", "medium": "mittel", "low": "niedrig", "info": "Info"},
        "col": ("Bereich", "Fund", "System", "Schwere", "Sicherheit"),
    },
    "en": {
        "title": "Exposure Check – Report", "domain": "Domain", "date": "Scan date",
        "light": {"red": "Red – action needed this week", "yellow": "Yellow – improvements recommended",
                  "green": "Green – nothing urgent found"},
        "summary_n": "{n} item(s) should be fixed this week.", "summary_0": "Nothing is urgent this week.",
        "top": "This week: top fixes", "who": "Usually fixed by", "detail": "Ticket-ready detail",
        "asset": "Affected system", "evidence": "Evidence", "steps": "Steps", "verify": "Verify after fix",
        "confidence": "Confidence", "conf": {"confirmed": "confirmed", "likely": "likely (version banner only)"},
        "kev": "Known exploited (CISA KEV)", "epss": "EPSS (30-day exploit probability)",
        "rest": "All other findings", "none_rest": "No other findings.",
        "area": {"services": "Services", "web": "Web", "mail": "Mail", "certificates": "Certificates",
                 "vulnerabilities": "Known vulnerabilities", "discovery": "Inventory"},
        "closed": "Closed since last scan", "checked": "What was checked – and what was not",
        "not_checked": ("Not checked: internal networks, logins/passwords, exploitability, application logic, "
                        "leaked credentials, servers without public DNS. \"No findings\" does not mean \"secure\"."),
        "aged": "Results reflect the scan date and age within days.",
        "sev": {"high": "high", "medium": "medium", "low": "low", "info": "info"},
        "col": ("Area", "Finding", "System", "Severity", "Confidence"),
    },
}

CHECKS_DE = [
    "Inventar: Zertifikatstransparenz (crt.sh), passive Subdomain-Suche (subfinder), DNS-Abfragen",
    "Offene Ports: TCP-Verbindungsaufbau zu ausgewählten Fernzugriffs-, Datenbank- und Webports, nur freiwillig gesendete Banner gelesen",
    "Web: wenige harmlose GET-Anfragen je Host (Sicherheits-Header, Admin-Seiten, .git/.env)",
    "TLS/Zertifikate: Handshake, Ablaufdatum, Gültigkeit, Protokollversionen (testssl.sh)",
    "Mail: SPF, DMARC (DNS); DKIM nur, wenn ein Selektor bekannt ist",
    "Bekannte Schwachstellen: NVD, CISA-KEV-Liste, EPSS-Werte (lokal zwischengespeichert)",
]

CSS = """
@page{size:A4;margin:14mm 14mm 16mm}
body{font:10pt/1.4 system-ui,-apple-system,'Segoe UI',Arial,sans-serif;color:#1d2430;max-width:190mm;margin:auto}
h1{font-size:17pt;margin:0}h2{font-size:12.5pt;border-bottom:1.5px solid #1d2430;padding-bottom:2px;margin:14px 0 6px}
h3{font-size:10.5pt;margin:8px 0 3px}
header{display:flex;justify-content:space-between;align-items:flex-start;gap:12px}
header img{max-height:40px}.wl{font-size:8.5pt;text-align:right;color:#4a5568;white-space:pre-line}
.light{display:flex;align-items:center;gap:10px;padding:8px 10px;border-radius:6px;margin:10px 0;background:#f4f6f8}
.dot{width:22px;height:22px;border-radius:50%;flex:none}.red{background:#c53030}.yellow{background:#d69e2e}.green{background:#2f855a}
.meta{font-size:9pt;color:#4a5568}
ol.top>li{margin-bottom:6px}.why{color:#2d3748}.tag{display:inline-block;font-size:8pt;padding:0 5px;border-radius:3px;background:#edf2f7;margin-left:4px}
.tag.kev{background:#fed7d7;color:#822727}.tag.likely{background:#fefcbf;color:#744210}
.ticket{border:1px solid #cbd5e0;border-radius:5px;padding:6px 9px;margin:6px 0;break-inside:avoid}
.ticket dl{display:grid;grid-template-columns:34mm 1fr;gap:2px 8px;margin:4px 0}.ticket dt{font-weight:600;color:#4a5568}.ticket dd{margin:0}
pre,code{font:8.5pt/1.3 ui-monospace,Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-word}
pre{background:#f7fafc;padding:3px 5px;margin:0;border-radius:3px}
table{border-collapse:collapse;width:100%;font-size:8.8pt}th,td{border-bottom:1px solid #e2e8f0;padding:3px 4px;text-align:left;vertical-align:top}
th{background:#f4f6f8}ul.checks{font-size:9pt;margin:4px 0;padding-left:18px}
footer{font-size:8pt;color:#718096;margin-top:12px;border-top:1px solid #e2e8f0;padding-top:4px}
@media print{h2{break-after:avoid}.ticket{page-break-inside:avoid}}
"""


def _md(s: str) -> str:
    """Escape, then render `code` spans (the only markup used in finding text)."""
    parts = escape(s or "").split("`")
    return "".join(f"<code>{p}</code>" if i % 2 else p for i, p in enumerate(parts))


def _logo(cfg: Config) -> str:
    lp = (cfg.whitelabel or {}).get("logo_path") or ""
    if not lp:
        return ""
    p = Path(lp)
    if not p.is_absolute():
        p = cfg.path.resolve().parent.parent / p
    if not p.exists():
        return ""
    mime = mimetypes.guess_type(p.name)[0] or "image/png"
    return f'<img alt="" src="data:{mime};base64,{base64.b64encode(p.read_bytes()).decode()}">'


def _tags(f: Finding, t: dict) -> str:
    out = ""
    if f.exploited_in_wild:
        out += f'<span class="tag kev">{escape(t["kev"])}</span>'
    if f.confidence != CONFIRMED:
        out += f'<span class="tag likely">{escape(t["conf"]["likely"].split(" (")[0])}</span>'
    return out


def _ticket(f: Finding, t: dict, n: int) -> str:
    steps = "".join(f"<li>{_md(s)}</li>" for s in f.fix_steps)
    extra = ""
    if f.epss is not None:
        extra += f"<dt>{escape(t['epss'])}</dt><dd>{f.epss:.2f}</dd>"
    if f.cves:
        extra += f"<dt>CVE</dt><dd>{escape(', '.join(f.cves[:8]))}{' …' if len(f.cves) > 8 else ''}</dd>"
    return (f'<div class="ticket"><h3>#{n} {_md(f.title)}{_tags(f, t)}</h3><dl>'
            f"<dt>{escape(t['asset'])}</dt><dd><code>{escape(f.asset)}</code></dd>"
            f"<dt>{escape(t['confidence'])}</dt><dd>{escape(t['conf'][f.confidence])}</dd>"
            f"<dt>{escape(t['evidence'])}</dt><dd><pre>{escape(f.evidence)}</pre></dd>{extra}"
            f"<dt>{escape(t['who'])}</dt><dd>{escape(f.owner_hint)}</dd>"
            f"<dt>{escape(t['steps'])}</dt><dd><ol>{steps}</ol></dd>"
            f"<dt>{escape(t['verify'])}</dt><dd>{_md(f.verify)}</dd></dl></div>")


def _llm_wording(cfg: Config, findings: list[Finding]) -> None:
    """Optional hook: rephrase title/why from a fixed template. No new facts.

    The prototype ships with this disabled; any failure keeps template text.
    """
    if not cfg.llm.get("enabled"):
        return
    try:  # pragma: no cover - not used in the prototype
        from . import llm  # type: ignore
        llm.reword(cfg, findings)
    except Exception:
        return


def render(cfg: Config, run: dict) -> str:
    lang = cfg.report.get("language", "de")
    t = L.get(lang, L["de"])
    findings = [Finding(**f) if isinstance(f, dict) else f for f in run["findings"]]
    _llm_wording(cfg, findings)
    by_id = {f.id: f for f in findings}
    top = [by_id[i] for i in run.get("top", []) if i in by_id]
    rest = [f for f in findings if f.id not in {x.id for x in top}]
    urgent = sum(1 for f in top if f.severity in ("high", "medium"))
    light = run.get("traffic_light", "green")
    wl = cfg.whitelabel or {}
    product = cfg.report.get("product_name") or ""
    title = f"{product} – {t['title']}" if product else t["title"]

    h = [f'<!doctype html><html lang="{lang}"><head><meta charset="utf-8">'
         f"<title>{escape(title)} – {escape(run['domain'])}</title><style>{CSS}</style></head><body>"]
    h.append(f'<header><div><h1>{escape(title)}</h1><div class="meta">{escape(t["domain"])}: <b>{escape(run["domain"])}</b>'
             f' · {escape(t["date"])}: <b>{escape(run.get("scan_date", "")[:10])}</b></div></div>'
             f'<div class="wl">{_logo(cfg)}<div><b>{escape(wl.get("company", ""))}</b></div>'
             f'{escape(wl.get("contact_block", ""))}</div></header>')
    h.append(f'<div class="light"><span class="dot {light}"></span><div><b>{escape(t["light"][light])}</b><br>'
             f'{escape(t["summary_n"].format(n=urgent) if urgent else t["summary_0"])}</div></div>')

    h.append(f"<h2>{escape(t['top'])}</h2><ol class='top'>")
    for f in top:
        h.append(f"<li><b>{_md(f.title)}</b>{_tags(f, t)} – <code>{escape(f.asset)}</code><br>"
                 f"<span class='why'>{_md(f.why)}</span><br><i>{escape(t['who'])}:</i> {escape(f.owner_hint)} · "
                 f"{_md(f.fix_summary)}</li>")
    h.append("</ol>")

    h.append(f"<h2>{escape(t['detail'])}</h2>")
    h += [_ticket(f, t, i) for i, f in enumerate(top, 1)]

    h.append(f"<h2>{escape(t['rest'])}</h2>")
    if rest:
        c = t["col"]
        h.append(f"<table><tr>{''.join(f'<th>{escape(x)}</th>' for x in c)}</tr>")
        for area in t["area"]:
            for f in (x for x in rest if x.area == area):
                h.append(f"<tr><td>{escape(t['area'][area])}</td><td>{_md(f.title)}<br><small>{_md(f.fix_summary)}"
                         f" <i>{escape(t['verify'])}:</i> {_md(f.verify)}</small></td><td><code>{escape(f.asset)}</code></td>"
                         f"<td>{escape(t['sev'].get(f.severity, f.severity))}</td><td>{escape(t['conf'][f.confidence].split(' (')[0])}</td></tr>")
        h.append("</table>")
    else:
        h.append(f"<p>{escape(t['none_rest'])}</p>")

    if run.get("closed"):
        h.append(f"<h2>{escape(t['closed'])}</h2><ul>")
        h += [f"<li>✔ {_md(c['title'])} – <code>{escape(c['asset'])}</code></li>" for c in run["closed"]]
        h.append("</ul>")

    tools = run.get("tools", {}) or {}
    ds = run.get("data_sources", {}) or {}
    inv = run.get("inventory", {})
    h.append(f"<h2>{escape(t['checked'])}</h2><ul class='checks'>")
    h += [f"<li>{escape(c)}</li>" for c in CHECKS_DE]
    skipped = run.get("skipped_private") or []
    n_hosts = inv.get("hosts")
    scanned = n_hosts - len(skipped) if isinstance(n_hosts, int) else "–"
    h.append(f"<li>Gefundene Hosts: {n_hosts if n_hosts is not None else '–'} · davon von außen geprüft: {scanned}"
             f" · offene Dienste: {inv.get('services', '–')}"
             f" · Anfragen gesamt: {run.get('probes', '–')} (gedrosselt, Scanner-Kennung mit Kontaktadresse)</li>")
    if skipped:
        names = ", ".join(s["host"] for s in skipped)
        h.append(f"<li>Nicht geprüft, weil sie auf private/interne Adressen zeigen: {escape(names)}. "
                 "Die Namen sind trotzdem öffentlich sichtbar (DNS/Zertifikatslogs) und verraten interne Strukturen.</li>")
    ver = ", ".join(f"{k} {v}" for k, v in {**tools, "nightwatch": run.get("version")}.items() if v)
    if ver:
        h.append(f"<li>Werkzeugversionen: {escape(ver)}</li>")
    dsl = ", ".join(f"{k.upper()} Stand {v.get('date') or '–'}" for k, v in ds.items())
    if dsl:
        h.append(f"<li>Datenquellen: {escape(dsl)}</li>")
    h.append(f"</ul><p class='meta'>{escape(t['not_checked'])}</p>")
    h.append(f"<footer>{escape(t['aged'])} Scan-Zeitpunkt: {escape(run.get('scan_date', ''))}. "
             f"Ergebnisse wurden ausschließlich mit nicht-invasiven Prüfungen und mit Einwilligung "
             f"({escape(run.get('consent_reference', ''))}) erhoben. Vertraulich.</footer></body></html>")
    return "\n".join(h)


def write_report(cfg: Config, run: dict, out: str | Path) -> Path:
    p = Path(out)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(render(cfg, run), encoding="utf-8")
    return p
