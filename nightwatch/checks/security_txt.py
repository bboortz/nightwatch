"""security.txt (RFC 9116) – does the site tell researchers where to report a vulnerability?

Requests: per web host, on the endpoint the exposed-path probe also uses (HTTPS first),
`GET /.well-known/security.txt`; only if that has no valid file, `GET /security.txt`
(legacy location). At most two requests per host, 8 KiB each, through net.Prober.

A file only counts if it answers 200 with `text/plain` – a soft-404 HTML page with
status 200 is "missing", not "present". The other answers:
  * 3xx         -> "redirected": RFC 9116 §3 allows serving the file via redirect; the target is
                   not followed (non-intrusive) and no finding is raised.
  * 5xx / 429 / no answer -> "can't tell": a broken upstream is no evidence of absence. If no path
                   gives a usable answer the coverage row carries an error, never a finding.
  * anything else (404, 403, HTML 200, …) on both paths -> missing.
"""
from __future__ import annotations

from datetime import UTC, datetime

from ._common import finding, status

PATHS = ("/.well-known/security.txt", "/security.txt")
MAX_BYTES = 8192
TOOL = "security.txt"


def parse_security_txt(text: str) -> dict[str, list[str]]:
    """Field name (lower case) -> values. Comments, PGP armour and blank lines are ignored."""
    out: dict[str, list[str]] = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if line.startswith("- "):  # dash-escaped line inside a signed message
            line = line[2:]
        if not line or line.startswith("#") or line.startswith("-----") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        k = k.strip().lower()
        if k and " " not in k:
            out.setdefault(k, []).append(v.strip())
    return out


def parse_expires(v: str) -> datetime | None:
    """RFC 3339 timestamp (`2027-01-01T00:00:00Z`, offsets allowed) -> aware datetime."""
    try:
        d = datetime.fromisoformat(v.strip().replace("Z", "+00:00").replace("z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def valid_file(r: dict | None) -> bool:
    if not r or r.get("status") != 200:
        return False
    ctype = (r.get("headers") or {}).get("content-type", "").lower()
    return ctype.startswith("text/plain")


REDIRECTED = {"_redirected": []}  # marker: the file is delegated via redirect, contents not checked


def unusable(r: dict | None) -> bool:
    return r is None or r["status"] == 429 or r["status"] >= 500


def fetch(prober, base: str) -> tuple[dict | None, str | None, dict | None]:
    """-> (parsed fields | REDIRECTED | None (= missing), URL, error row extras or None)."""
    bad: list[dict | None] = []
    for path in PATHS:
        r = prober.http_get(base + path, max_bytes=MAX_BYTES)
        if valid_file(r):
            return parse_security_txt(r["body"].decode("utf-8", "replace")), base + path, None
        if r is not None and 300 <= r["status"] < 400:
            return REDIRECTED, (r["headers"] or {}).get("location", ""), None
        if unusable(r):
            bad.append(r)
    if len(bad) == len(PATHS):  # no path gave an answer that proves absence
        last = next((x for x in reversed(bad) if x is not None), None)
        if last is None:
            return None, None, {"error": "unreachable"}
        return None, None, {"error": "http_5xx" if last["status"] >= 500 else "http_4xx", "http_status": last["status"]}
    return None, None, None


def evaluate(domain: str, results: dict[str, dict | None], urls: dict[str, str],
             now: datetime | None = None) -> list:
    """`results`: host -> parsed fields (None = no file). One host = one web endpoint checked."""
    now = now or datetime.now(UTC)
    out = []
    missing = sorted(h for h, v in results.items() if v is None)
    present = {h: v for h, v in results.items() if v is not None}
    for host in missing:  # one ticket per host: the asset must be the host that lacks the file
        out.append(finding(
            "nw.security_txt_missing", "web", "medium", host,
            de=dict(title="Keine security.txt – Sicherheitsforscher finden keinen Meldeweg",
                    evidence=f"GET {PATHS[0]} und {PATHS[1]} ohne gültige Datei (200, text/plain) auf {host}",
                    why="Wer eine Schwachstelle findet, weiß nicht, wem er sie melden soll – Hinweise gehen verloren "
                        "oder landen öffentlich.",
                    fix_summary="Datei /.well-known/security.txt mit Kontakt und Ablaufdatum veröffentlichen (RFC 9116).",
                    fix_steps=["Datei `/.well-known/security.txt` anlegen mit mindestens `Contact: mailto:security@…` "
                               "und `Expires: <Datum in max. 1 Jahr>`.",
                               "Optional `Preferred-Languages: de, en` und `Canonical: https://…/.well-known/security.txt` ergänzen.",
                               "Als `text/plain` ausliefern und das Ablaufdatum im Kalender vormerken."],
                    verify=f"`curl -s https://{host}/.well-known/security.txt` zeigt eine `Contact:`-Zeile."),
            en=dict(title="No security.txt – security researchers find no way to report",
                    evidence=f"GET {PATHS[0]} and {PATHS[1]} without a valid file (200, text/plain) on {host}",
                    why="Someone who finds a vulnerability does not know whom to tell – reports get lost or go public.",
                    fix_summary="Publish /.well-known/security.txt with a contact and an expiry date (RFC 9116).",
                    fix_steps=["Create `/.well-known/security.txt` with at least `Contact: mailto:security@…` "
                               "and `Expires: <date at most 1 year ahead>`.",
                               "Optionally add `Preferred-Languages: de, en` and `Canonical: https://…/.well-known/security.txt`.",
                               "Serve it as `text/plain` and put the expiry date in the calendar."],
                    verify=f"`curl -s https://{host}/.well-known/security.txt` shows a `Contact:` line.")))
    for host, fields in sorted(present.items()):
        url = urls.get(host, host)
        exp = [parse_expires(v) for v in fields.get("expires", [])]
        if exp and exp[0] is not None and exp[0] < now:
            out.append(finding(
                "nw.security_txt_expired", "web", "medium", host,
                de=dict(title="security.txt ist abgelaufen",
                        evidence=f"GET {url} -> Expires: {fields['expires'][0]}",
                        why="Eine abgelaufene Datei gilt als veraltet; Melder können den Kontaktdaten nicht trauen.",
                        fix_summary="Inhalt prüfen und `Expires` auf ein Datum innerhalb des nächsten Jahres setzen.",
                        fix_steps=["Kontaktadressen in der Datei prüfen.", "`Expires:` auf ein Datum in max. 12 Monaten setzen.",
                                   "Erinnerung vor dem nächsten Ablauf einrichten."],
                        verify=f"`curl -s {url}` zeigt ein `Expires:` in der Zukunft."),
                en=dict(title="security.txt has expired",
                        evidence=f"GET {url} -> Expires: {fields['expires'][0]}",
                        why="An expired file counts as stale; reporters cannot trust the contact details.",
                        fix_summary="Review the content and set `Expires` to a date within the next year.",
                        fix_steps=["Check the contact addresses in the file.", "Set `Expires:` to a date at most 12 months ahead.",
                                   "Add a reminder before the next expiry."],
                        verify=f"`curl -s {url}` shows an `Expires:` date in the future.")))
        if not fields.get("contact"):
            out.append(finding(
                "nw.security_txt_no_contact", "web", "medium", host,
                de=dict(title="security.txt enthält keinen Kontakt",
                        evidence=f"GET {url} -> Datei ohne `Contact:`-Feld (Felder: {', '.join(sorted(fields)) or 'keine'})",
                        why="Ohne `Contact` erfüllt die Datei ihren einzigen Zweck nicht.",
                        fix_summary="Mindestens eine `Contact:`-Zeile (mailto: oder https:) eintragen.",
                        fix_steps=["`Contact: mailto:security@<domain>` ergänzen.", "Postfach regelmäßig lesen lassen."],
                        verify=f"`curl -s {url} | grep -i '^Contact:'` liefert eine Zeile."),
                en=dict(title="security.txt has no contact",
                        evidence=f"GET {url} -> file without a `Contact:` field (fields: {', '.join(sorted(fields)) or 'none'})",
                        why="Without `Contact` the file does not serve its only purpose.",
                        fix_summary="Add at least one `Contact:` line (mailto: or https:).",
                        fix_steps=["Add `Contact: mailto:security@<domain>`.", "Make sure the mailbox is read regularly."],
                        verify=f"`curl -s {url} | grep -i '^Contact:'` prints a line.")))
        if len(present) > 1 and not fields.get("canonical"):
            out.append(finding(
                "nw.security_txt_no_canonical", "web", "low", host,
                de=dict(title="security.txt ohne `Canonical` auf mehreren Hosts",
                        evidence=f"GET {url} -> kein `Canonical:`; security.txt liegt auf {len(present)} Hosts "
                                 f"({', '.join(sorted(present))})",
                        why="Ohne `Canonical` lässt sich nicht prüfen, ob eine Kopie auf einem anderen Host echt und aktuell ist.",
                        fix_summary="`Canonical:` mit der/den offiziellen URL(s) der Datei ergänzen.",
                        fix_steps=["`Canonical: https://<host>/.well-known/security.txt` für jeden Ort eintragen, "
                                   "an dem die Datei liegt."],
                        verify=f"`curl -s {url} | grep -i '^Canonical:'` liefert eine Zeile."),
                en=dict(title="security.txt without `Canonical` on several hosts",
                        evidence=f"GET {url} -> no `Canonical:`; security.txt is served on {len(present)} hosts "
                                 f"({', '.join(sorted(present))})",
                        why="Without `Canonical` nobody can tell whether a copy on another host is genuine and current.",
                        fix_summary="Add `Canonical:` with the official URL(s) of the file.",
                        fix_steps=["Add `Canonical: https://<host>/.well-known/security.txt` for every place the file is served."],
                        verify=f"`curl -s {url} | grep -i '^Canonical:'` prints a line.")))
    return out


def run_security_txt(prober, domain: str, endpoints: dict[str, str]) -> tuple[list, list[dict]]:
    """`endpoints`: host -> base URL (`https://host`) of its first answering web endpoint."""
    results: dict[str, dict | None] = {}
    urls: dict[str, str] = {}
    rows = []
    for host, base in endpoints.items():
        fields, url, err = fetch(prober, base)
        if err:
            rows.append(status(TOOL, host, **err))
            continue
        if fields is REDIRECTED:
            rows.append(status(TOOL, host, 0, present="redirect", redirect=url))
            continue
        results[host] = fields
        if url:
            urls[host] = url
        rows.append(status(TOOL, host, 0, present=fields is not None))
    out = evaluate(domain, results, urls) if results else []
    for r in rows:
        if "findings" in r:
            r["findings"] = sum(1 for f in out if f.asset == r["target"])
    return out, rows
