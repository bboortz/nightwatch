"""Stage 5 – render the HTML report in every configured language (prints to 2-3 PDF pages).

Default: English and German (`[report].languages = ["en", "de"]`), one file each.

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
from .model import CONFIRMED, Finding, localized
from .standards import FRAMEWORKS, refs, tooltip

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
        "area": {"services": "Dienste", "web": "Web", "mail": "Mail", "dns": "DNS", "certificates": "Zertifikate",
                 "vulnerabilities": "Bekannte Schwachstellen", "discovery": "Inventar"},
        "closed": "Seit dem letzten Scan geschlossen", "checked": "Was geprüft wurde – und was nicht",
        "not_checked": ("Nicht geprüft: interne Netze, Logins/Passwörter, Ausnutzbarkeit (keine Angriffe), "
                        "Anwendungslogik, geleakte Zugangsdaten, Server ohne öffentlichen DNS-Namen. "
                        "„Keine Funde“ heißt nicht „sicher“."),
        "aged": "Ergebnisse gelten für den Scan-Zeitpunkt und veralten innerhalb weniger Tage.",
        "sev": {"high": "hoch", "medium": "mittel", "low": "niedrig", "info": "Info"},
        "col": ("Bereich", "Fund", "System", "Schwere", "Sicherheit", "Standard"),
        "std": "Standard-Bezug", "diff": {"NEW": "NEU", "FIXED": "BEHOBEN", "UNCHANGED": "UNVERÄNDERT", "CHANGED": "GEÄNDERT"},
        "diff_line": "Vergleich mit dem Scan vom {d}: {NEW} neu, {CHANGED} geändert, {UNCHANGED} unverändert, {FIXED} behoben.",
        "std_h": "Anhang: Bezug zu Standards",
        "std_intro": ("Jeder Fund ist den passenden Bausteinen bzw. Maßnahmen dreier verbreiteter Standards zugeordnet "
                      "(Spalte „Standard“, Details beim Überfahren mit der Maus). Die Zuordnung zeigt, welche Anforderung "
                      "betroffen ist – sie ersetzt kein Audit."),
        "std_text": {
            "bsi_grundschutz": ("BSI IT-Grundschutz (Kompendium Edition 2023)",
                                "Das IT-Grundschutz-Kompendium des Bundesamts für Sicherheit in der Informationstechnik "
                                "beschreibt in Bausteinen (z. B. APP.3.2 Webserver, CON.1 Kryptokonzept), welche "
                                "Sicherheitsanforderungen für typische IT-Systeme gelten. Es ist die Grundlage für "
                                "ISO 27001 auf Basis von IT-Grundschutz und für viele Vorgaben deutscher Behörden und Versicherer."),
            "iso_27001_annex_a": ("ISO/IEC 27001:2022, Anhang A",
                                  "Internationale Norm für Informationssicherheits-Managementsysteme. Anhang A listet 93 "
                                  "Maßnahmen (Controls), z. B. A.8.24 „Einsatz von Kryptographie“; zertifizierte Unternehmen "
                                  "müssen begründen, wie sie jede anwendbare Maßnahme umsetzen."),
            "nist_csf_2": ("NIST Cybersecurity Framework 2.0",
                           "Rahmenwerk des US-amerikanischen National Institute of Standards and Technology (2024). Es "
                           "gliedert Sicherheit in die Funktionen Govern, Identify, Protect, Detect, Respond und Recover "
                           "mit nummerierten Ergebnissen, z. B. PR.DS-02 „Daten bei der Übertragung sind geschützt“."),
        },
        "sent_h": "Was wurde gesendet?",
        "sent_intro": ("Jede Anfrage an die Systeme des Kunden, wie sie gesendet wurde (Geheimnisse geschwärzt, "
                       "Cookie-Werte nur als Prüfsumme). Abfragen bei Dritten (crt.sh, DNS-over-HTTPS, KEV/EPSS/NVD, "
                       "HSTS-Preload-Liste) erreichen den Kunden nicht und sind unter „Datenquellen“ genannt."),
        "sent_cols": ("Art", "Ziel", "Ergebnis", "Bytes", "ms"), "sent_more": "… {n} weitere Einträge in der JSON-Datei",
        "checks": [
            "Inventar: Zertifikatstransparenz (crt.sh), passive Subdomain-Suche (subfinder), DNS-Abfragen",
            "Offene Ports: TCP-Verbindungsaufbau zu ausgewählten Fernzugriffs-, Datenbank- und Webports, nur freiwillig gesendete Banner gelesen",
            "Web: wenige harmlose GET-Anfragen je Host (Admin-Seiten); Sicherheits-Header HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy",
            "Offenliegende Dateien: feste Liste von 16 Pfaden (.git, .env, Datenbank-Sicherungen, Konfigurationskopien, .svn/.hg, server-status, phpinfo, .DS_Store) – je Pfad höchstens ein HEAD und ein GET, max. 34 Anfragen je Host, kein Fuzzing; Inhalte werden nicht gespeichert",
            "TLS/Zertifikate: Handshake, Ablaufdatum, Gültigkeit; testssl.sh (nur -p -s -S): Protokollversionen, schwache Cipher-Gruppen, Schlüssel/Signatur des Zertifikats",
            "SSH: ssh-audit (wenige Verbindungen mit Schlüsseltausch, keine Anmeldung, kein Verbindungsraten-Test): Schlüsseltausch-, Host-Schlüssel-, MAC- und Cipher-Auswahl, OpenSSH-Alter",
            "Mail/DNS: SPF (Vorhandensein, Strenge, Anzahl DNS-Abfragen), DMARC (Richtlinie), DKIM (gängige Selektoren, ohne Gewähr), verwaiste CNAME-Einträge",
            "Bekannte Schwachstellen: NVD, CISA-KEV-Liste, EPSS-Werte (lokal zwischengespeichert)",
            "security.txt: je Web-Host höchstens zwei GET-Anfragen (/.well-known/security.txt, /security.txt) – Kontakt, Ablaufdatum, Canonical",
            "HSTS-Preload: Abgleich mit der Chromium-Preload-Liste (lokal zwischengespeichert, keine Anfrage an den Kunden)",
            "CAA: eine DNS-Abfrage, welche Zertifizierungsstellen Zertifikate ausstellen dürfen",
            "Cookies: Attribute Secure, HttpOnly, SameSite der bereits geladenen Seiten (keine Zusatzanfrage, Werte werden nicht gespeichert)",
            "CORS: je HTTPS-Endpunkt eine zusätzliche GET-Anfrage mit fremdem Origin-Header (nightwatch-probe.invalid)",
            "Gemischte Inhalte: Auswertung des HTML der bereits geladenen Startseite auf http://-Einbindungen",
            "MTA-STS/TLS-RPT: DNS-Abfragen und – falls angekündigt – ein Abruf der Richtliniendatei auf mta-sts.<domain>",
        ],
        "inv": ("Gefundene Hosts: {hosts} · davon von außen geprüft: {scanned} · offene Dienste: {services}"
                " · Anfragen gesamt: {probes} (gedrosselt, Scanner-Kennung mit Kontaktadresse)"),
        "skipped": ("Nicht geprüft, weil sie auf private/interne Adressen zeigen: {names}. "
                    "Die Namen sind trotzdem öffentlich sichtbar (DNS/Zertifikatslogs) und verraten interne Strukturen."),
        "tools": "Werkzeugversionen", "sources": "Datenquellen", "as_of": "Stand",
        "cov": {"subfinder": "Passive Subdomain-Suche (subfinder)", "crt.sh": "Zertifikatstransparenz (crt.sh)", "testssl.sh": "TLS-Tiefenprüfung (testssl.sh)", "ssh-audit": "SSH-Konfiguration (ssh-audit)",
                "headers": "Sicherheits-Header", "exposed-paths": "Offenliegende Dateien (16 Pfade)",
                "dns": "DNS-Hygiene (SPF/DMARC/DKIM/CNAME)", "security.txt": "security.txt (RFC 9116)",
                "hsts-preload": "HSTS-Preload-Liste", "caa": "CAA-Einträge (erlaubte Zertifizierungsstellen)",
                "cookies": "Cookie-Attribute", "cors": "CORS-Konfiguration", "mixed-content": "Gemischte Inhalte (Mixed Content)",
                "mta-sts": "MTA-STS / TLS-RPT"},
        "cov_preload": {True: "Domain steht auf der Preload-Liste", False: "Domain steht nicht auf der Preload-Liste"},
        "cov_nomx": "keine MX-Einträge – Domain empfängt keine Mail, nicht anwendbar",
        "cov_nohsts": "kein HSTS-Header auf der Hauptdomain gesehen",
        "cov_ok": "{n} {nt} geprüft, {f} {ft}", "cov_none": "kein passendes Ziel gefunden",
        "cov_nt": ("Ziel", "Ziele"), "cov_ft": ("Fund", "Funde"),
        "cov_err": "nicht vollständig geprüft bei {t}: {e}", "cov_skip": "{n} übersprungen (keine Seite mit Inhalt)",
        "cov_dkim": "DKIM-Selektoren gefunden: {s}", "cov_exit": "Exit-Code {c}", "cov_names": "{n} Namen gefunden",
        "sect": {"protocols": "Protokolle", "ciphers": "Cipher-Gruppen", "server_defaults": "Zertifikat/Server-Standards"},
        "sect_state": {"complete": "vollständig", "incomplete": "unvollständig", "inconclusive": "nicht eindeutig",
                       "missing": "nicht geprüft"},
        "cov_ct": "{n} Namen unter der Domain ({s} ohne DNS-Eintrag); {o} Namen anderer Domains aus denselben Zertifikaten verworfen",
        "cov_req": "{r} Anfragen", "cov_cap": "Anfragelimit ({c}) erreicht, Liste nicht vollständig geprüft",
        "not_scanned": "Gefunden, aber nicht geprüft: {items}",
        "ns_reason": {"not_allowlisted": "laut Einwilligung ausgenommen", "host_cap": "über dem Host-Limit",
                      "dns_error": "DNS-Abfrage fehlgeschlagen"},
        "cov_partial": "teilweise geprüft bei {t}: {u} von {n} Pfaden ohne verwertbare Antwort (keine Antwort, 429 oder 5xx)",
        "err": {"not_installed": "Werkzeug nicht installiert",
                "disabled": "in der Konfiguration abgeschaltet",
                "missing_deps": "benötigte Programme fehlen",
                "timeout": "Zeitüberschreitung",
                "tool_failed": "Werkzeug ließ sich nicht starten",
                "no_output": "keine Ausgabe",
                "invalid_output": "Ausgabe nicht lesbar",
                "incomplete_output": "Ausgabe unvollständig (Prüfung vorzeitig abgebrochen)",
                "incomplete_section": "Prüfabschnitt nur teilweise ausgegeben",
                "inconclusive_section": "ein oder mehrere Prüfschritte waren nicht eindeutig",
                "tool_error": "Werkzeug meldete einen Fehler, Ergebnis verworfen",
                "connection_error": "Verbindung zum SSH-Dienst fehlgeschlagen",
                "tool_fatal": "Werkzeug hat die Prüfung mit einem Fehler abgebrochen",
                "no_tls": "kein TLS-Handshake auf diesem Port",
                "no_ssh": "kein SSH-Handshake auf diesem Port",
                "dns_lookup_failed": "DNS-Abfragen fehlgeschlagen, davon abhängige Prüfungen ausgelassen",
                "http_5xx": "Serverfehler (HTTP {http_status})",
                "http_4xx": "Anfrage abgelehnt (HTTP {http_status})",
                "unreachable": "nicht erreichbar",
                "invalid_response_empty": "leere Antwort (Dienst vermutlich überlastet)",
                "invalid_response_truncated": "Antwort unvollständig übertragen",
                "invalid_response_not_json": "ungültige Antwort (kein JSON)",
                "invalid_response_not_list": "ungültige Antwort (unerwartetes Format)",
                "connect_failed": "keine Verbindung (abgelehnt oder Zeitüberschreitung)",
                "paths_unanswered": "kein Pfad verwertbar beantwortet ({unanswered} ohne Antwort, mit 429 oder 5xx)",
                "internal_error": "interner Fehler im Prüfprogramm (Details im Lauf-Protokoll)",
                "not_allowlisted": "laut Einwilligung ausgenommen, nicht kontaktiert"},
        "footer": ("Scan-Zeitpunkt: {ts}. Ergebnisse wurden ausschließlich mit nicht-invasiven Prüfungen und mit "
                   "Einwilligung ({consent}) erhoben. Vertraulich."),
        "name": "Deutsch",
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
        "area": {"services": "Services", "web": "Web", "mail": "Mail", "dns": "DNS", "certificates": "Certificates",
                 "vulnerabilities": "Known vulnerabilities", "discovery": "Inventory"},
        "closed": "Closed since last scan", "checked": "What was checked – and what was not",
        "not_checked": ("Not checked: internal networks, logins/passwords, exploitability, application logic, "
                        "leaked credentials, servers without public DNS. \"No findings\" does not mean \"secure\"."),
        "aged": "Results reflect the scan date and age within days.",
        "sev": {"high": "high", "medium": "medium", "low": "low", "info": "info"},
        "col": ("Area", "Finding", "System", "Severity", "Confidence", "Standard"),
        "std": "Standards", "diff": {"NEW": "NEW", "FIXED": "FIXED", "UNCHANGED": "UNCHANGED", "CHANGED": "CHANGED"},
        "diff_line": "Compared with the scan of {d}: {NEW} new, {CHANGED} changed, {UNCHANGED} unchanged, {FIXED} fixed.",
        "std_h": "Appendix: standards references",
        "std_intro": ("Every finding is mapped to the matching modules or controls of three widely used standards "
                      "(column \"Standard\", hover for the full names). The mapping shows which requirement is affected – "
                      "it does not replace an audit."),
        "std_text": {
            "bsi_grundschutz": ("BSI IT-Grundschutz (Kompendium Edition 2023)",
                                "The IT-Grundschutz Compendium of Germany's Federal Office for Information Security (BSI) "
                                "describes, in modules such as APP.3.2 Web server or CON.1 Crypto concept, which security "
                                "requirements apply to typical IT systems. It underpins ISO 27001 certification based on "
                                "IT-Grundschutz and many requirements of German authorities and insurers."),
            "iso_27001_annex_a": ("ISO/IEC 27001:2022, Annex A",
                                  "The international standard for information security management systems. Annex A lists "
                                  "93 controls, e.g. A.8.24 \"Use of cryptography\"; certified companies must justify how "
                                  "they implement every applicable control."),
            "nist_csf_2": ("NIST Cybersecurity Framework 2.0",
                           "Framework of the US National Institute of Standards and Technology (2024). It organises "
                           "security into the functions Govern, Identify, Protect, Detect, Respond and Recover with "
                           "numbered outcomes, e.g. PR.DS-02 \"data-in-transit is protected\"."),
        },
        "sent_h": "What was sent?",
        "sent_intro": ("Every request to the client's systems as it was sent (secrets redacted, cookie values only as "
                       "a hash). Third-party lookups (crt.sh, DNS-over-HTTPS, KEV/EPSS/NVD, HSTS preload list) do not "
                       "reach the client and are listed under \"Data sources\"."),
        "sent_cols": ("Kind", "Target", "Result", "Bytes", "ms"), "sent_more": "… {n} more entries in the JSON file",
        "checks": [
            "Inventory: certificate transparency (crt.sh), passive subdomain search (subfinder), DNS lookups",
            "Open ports: TCP connects to selected remote-access, database and web ports; only banners the service sends by itself are read",
            "Web: a few harmless GET requests per host (admin pages); security headers HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy",
            "Exposed files: fixed list of 16 paths (.git, .env, database backups, config copies, .svn/.hg, server-status, phpinfo, .DS_Store) – at most one HEAD and one GET per path, max. 34 requests per host, no fuzzing; content is not stored",
            "TLS/certificates: handshake, expiry date, validity; testssl.sh (-p -s -S only): protocol versions, weak cipher groups, certificate key/signature",
            "SSH: ssh-audit (a few connections with key exchange, no login, no connection-rate test): key exchange, host key, MAC and cipher selection, OpenSSH age",
            "Mail/DNS: SPF (presence, strictness, DNS lookup count), DMARC (policy), DKIM (common selectors, best effort), dangling CNAME records",
            "Known vulnerabilities: NVD, CISA KEV list, EPSS scores (cached locally)",
            "security.txt: at most two GET requests per web host (/.well-known/security.txt, /security.txt) – contact, expiry, canonical",
            "HSTS preload: lookup in the Chromium preload list (cached locally, no request to the client)",
            "CAA: one DNS query for which certificate authorities may issue certificates",
            "Cookies: Secure, HttpOnly and SameSite attributes of the pages already fetched (no extra request, values are not stored)",
            "CORS: one extra GET request per HTTPS endpoint with a foreign Origin header (nightwatch-probe.invalid)",
            "Mixed content: the HTML of the landing page already fetched is checked for http:// sub-resources",
            "MTA-STS/TLS-RPT: DNS lookups and – if announced – one fetch of the policy file on mta-sts.<domain>",
        ],
        "inv": ("Hosts found: {hosts} · checked from outside: {scanned} · open services: {services}"
                " · total requests: {probes} (rate-limited, scanner user agent with contact address)"),
        "skipped": ("Not checked because they point to private/internal addresses: {names}. "
                    "The names are still publicly visible (DNS/certificate logs) and reveal internal structure."),
        "tools": "Tool versions", "sources": "Data sources", "as_of": "as of",
        "cov": {"subfinder": "Passive subdomain search (subfinder)", "crt.sh": "Certificate transparency (crt.sh)", "testssl.sh": "TLS deep check (testssl.sh)", "ssh-audit": "SSH configuration (ssh-audit)",
                "headers": "Security headers", "exposed-paths": "Exposed files (16 paths)",
                "dns": "DNS hygiene (SPF/DMARC/DKIM/CNAME)", "security.txt": "security.txt (RFC 9116)",
                "hsts-preload": "HSTS preload list", "caa": "CAA records (allowed certificate authorities)",
                "cookies": "Cookie attributes", "cors": "CORS configuration", "mixed-content": "Mixed content",
                "mta-sts": "MTA-STS / TLS-RPT"},
        "cov_preload": {True: "domain is on the preload list", False: "domain is not on the preload list"},
        "cov_nomx": "no MX records – domain receives no mail, not applicable",
        "cov_nohsts": "no HSTS header seen on the main domain",
        "cov_ok": "{n} {nt} checked, {f} {ft}", "cov_none": "no matching target found",
        "cov_nt": ("target", "targets"), "cov_ft": ("finding", "findings"),
        "cov_err": "not fully checked on {t}: {e}", "cov_skip": "{n} skipped (no page with content)",
        "cov_dkim": "DKIM selectors found: {s}", "cov_exit": "exit code {c}", "cov_names": "{n} names found",
        "sect": {"protocols": "protocols", "ciphers": "cipher groups", "server_defaults": "certificate/server defaults"},
        "sect_state": {"complete": "complete", "incomplete": "incomplete", "inconclusive": "inconclusive",
                       "missing": "not checked"},
        "cov_ct": "{n} names under the domain ({s} without DNS record); {o} names of other domains from the same certificates discarded",
        "cov_req": "{r} requests", "cov_cap": "request cap ({c}) reached, list not fully checked",
        "not_scanned": "Discovered but not scanned: {items}",
        "ns_reason": {"not_allowlisted": "excluded by the consent", "host_cap": "over the host limit",
                      "dns_error": "DNS lookup failed"},
        "cov_partial": "partially checked on {t}: {u} of {n} paths without a usable answer (no answer, 429 or 5xx)",
        "err": {"not_installed": "tool not installed",
                "disabled": "turned off in the configuration",
                "missing_deps": "required programs missing",
                "timeout": "timed out",
                "tool_failed": "tool could not be started",
                "no_output": "no output",
                "invalid_output": "output not readable",
                "incomplete_output": "incomplete output (check stopped partway)",
                "incomplete_section": "check section only partly reported",
                "inconclusive_section": "one or more checks were inconclusive",
                "tool_error": "tool reported an error, result discarded",
                "connection_error": "SSH service connection failed",
                "tool_fatal": "tool stopped the check with an error",
                "no_tls": "no TLS handshake on this port",
                "no_ssh": "no SSH handshake on this port",
                "dns_lookup_failed": "DNS lookups failed, dependent checks left out",
                "http_5xx": "server error (HTTP {http_status})",
                "http_4xx": "request refused (HTTP {http_status})",
                "unreachable": "unreachable",
                "invalid_response_empty": "empty answer (service probably overloaded)",
                "invalid_response_truncated": "answer cut off during transfer",
                "invalid_response_not_json": "invalid answer (not JSON)",
                "invalid_response_not_list": "invalid answer (unexpected format)",
                "connect_failed": "no connection (refused or timed out)",
                "paths_unanswered": "no path answered usably ({unanswered} without answer, with 429 or 5xx)",
                "internal_error": "internal error in the scanner (details in the run log)",
                "not_allowlisted": "excluded by the consent, not contacted"},
        "footer": ("Scan time: {ts}. Results were collected only with non-intrusive checks and with "
                   "consent ({consent}). Confidential."),
        "name": "English",
    },
}

DEFAULT_LANGUAGES = ("en", "de")


def languages(cfg: Config) -> list[str]:
    """Configured report languages, default language first. Unknown codes are dropped."""
    langs = cfg.report.get("languages") or [cfg.report.get("language") or DEFAULT_LANGUAGES[0]]
    if isinstance(langs, str):
        langs = [langs]
    out = [lg for lg in dict.fromkeys(langs) if lg in L]
    return out or list(DEFAULT_LANGUAGES)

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
.tag.kev{background:#fed7d7;color:#822727}.tag.d-NEW{background:#bee3f8;color:#2a4365}
.tag.d-FIXED{background:#c6f6d5;color:#22543d}.tag.d-CHANGED{background:#feebc8;color:#7b341e}.tag.d-UNCHANGED{background:#edf2f7;color:#4a5568}
abbr.std{text-decoration:none;border-bottom:1px dotted #a0aec0;cursor:help;font-size:8pt}
details.sent summary{cursor:pointer;font-weight:600}details.sent table{font-size:7.8pt}.tag.likely{background:#fefcbf;color:#744210}
.ticket{border:1px solid #cbd5e0;border-radius:5px;padding:6px 9px;margin:6px 0;break-inside:avoid}
.ticket dl{display:grid;grid-template-columns:34mm 1fr;gap:2px 8px;margin:4px 0}.ticket dt{font-weight:600;color:#4a5568}.ticket dd{margin:0}
pre,code{font:8.5pt/1.3 ui-monospace,Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-word}
pre{background:#f7fafc;padding:3px 5px;margin:0;border-radius:3px}
table{border-collapse:collapse;width:100%;font-size:8.8pt}th,td{border-bottom:1px solid #e2e8f0;padding:3px 4px;text-align:left;vertical-align:top}
th{background:#f4f6f8}ul.checks{font-size:9pt;margin:4px 0;padding-left:18px}
footer{font-size:8pt;color:#718096;margin-top:12px;border-top:1px solid #e2e8f0;padding-top:4px}
.langs{font-size:8.5pt;margin-top:4px}.langs a{color:#2b6cb0}
@media print{.langs{display:none}}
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


def _std(check: str) -> str:
    r = refs(check)
    if not r:
        return ""
    return f'<abbr class="std" title="{escape(tooltip(check))}">{escape(", ".join(r))}</abbr>'


def _diff_tag(status: str, t: dict) -> str:
    return f'<span class="tag d-{escape(status)}">{escape(t["diff"].get(status, status))}</span>' if status else ""


def _tags(f: Finding, t: dict) -> str:
    out = _diff_tag(getattr(f, "diff", ""), t)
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
            + (f"<dt>{escape(t['std'])}</dt><dd>{_std(f.check)}</dd>" if refs(f.check) else "")
            + f"<dt>{escape(t['who'])}</dt><dd>{escape(f.owner_hint)}</dd>"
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


def _err_text(r: dict, t: dict) -> str:
    """Status row -> localized reason. Known codes are translated (placeholders filled from the row);
    unknown values pass through. Exit code, timeout and testssl.sh section states are appended."""
    tpl = t["err"].get(r["error"])
    if tpl is None:
        e = str(r["error"])
    else:
        try:
            e = tpl.format(**r)
        except (KeyError, ValueError, IndexError):
            e = tpl.split(" (")[0].split(" {")[0]
    extra = [r["detail"]] if r.get("detail") else []
    if r.get("timeout_s"):
        extra.append(f'{r["timeout_s"]:g} s')
    if r.get("exit_code"):
        extra.append(t["cov_exit"].format(c=r["exit_code"]))
    # testssl.sh: say which sections were complete, partial or not reached – "section skipped by
    # tool exit" must not read like "section complete, 0 findings"
    for k, v in (r.get("sections") or {}).items():
        extra.append(f"{t['sect'].get(k, k)}: {t['sect_state'].get(v, v)}")
    return f"{e} ({', '.join(extra)})" if extra else e


def _plural(n: int, forms: tuple[str, str]) -> str:
    return forms[0] if n == 1 else forms[1]


def _coverage(cov: dict, t: dict) -> list[str]:
    """One line per Tier 1 tool: what it ran against and what it found – a clean result is stated, not implied."""
    out = []
    for tool, label in t["cov"].items():
        if tool not in cov:
            continue
        rows = cov[tool]
        done = [r for r in rows if "findings" in r]
        errs = [r for r in rows if "error" in r]
        skipped = [r for r in rows if "skipped" in r]
        nf = sum(r["findings"] for r in done)
        if tool == "crt.sh":
            parts = [t["cov_ct"].format(n=r.get("names", 0), s=r.get("stale", 0), o=r.get("other_domains", 0)) for r in done]
        elif done and not all("names" in r for r in done):
            # discovery tools (subfinder) report names, not findings: state the name count instead
            parts = [t["cov_ok"].format(n=len(done), nt=_plural(len(done), t["cov_nt"]), f=nf,
                                        ft=_plural(nf, t["cov_ft"]))]
        else:
            parts = []
        req = sum(r.get("requests", 0) for r in rows)
        if req:
            parts.append(t["cov_req"].format(r=req))
        parts += [f'{r["target"]}: {t["cov_cap"].format(c=r["capped"])}' for r in rows if r.get("capped")]
        parts += [t["cov_partial"].format(t=r["target"], u=r["unanswered"], n=r["unanswered"] + r.get("paths", 0))
                  for r in done if r.get("unanswered")]
        if skipped:
            parts.append(t["cov_skip"].format(n=len(skipped)))
        parts += [t["cov_err"].format(t=r["target"], e=_err_text(r, t)) for r in errs]
        if tool != "crt.sh":
            parts += [t["cov_names"].format(n=r["names"]) for r in done if "names" in r]
        if tool == "hsts-preload":
            parts = [t["cov_preload"][bool(r.get("preloaded"))] for r in done]
            parts += [t["cov_nohsts"] for r in done if not r.get("preloaded") and not r.get("hsts_header")]
        if tool == "mta-sts" and any(r.get("skipped_reason") == "no_mx" for r in done):
            parts = [t["cov_nomx"]]
        sel = [s for r in done for s in r.get("dkim_selectors", [])]
        if sel:
            parts.append(t["cov_dkim"].format(s=", ".join(sel)))
        out.append(f"<li>{escape(label)}: {escape('; '.join(parts) or t['cov_none'])}</li>")
    return out


SENT_ROWS = 400  # rows shown in the HTML appendix; the JSON keeps the full (capped) log


def _standards_appendix(t: dict) -> list[str]:
    out = [f"<h2>{escape(t['std_h'])}</h2><p class='meta'>{escape(t['std_intro'])}</p>"]
    for fw in FRAMEWORKS:
        name, text = t["std_text"][fw]
        out.append(f"<p><b>{escape(name)}.</b> {escape(text)}</p>")
    return out


def _sent_appendix(log: list[dict], t: dict) -> list[str]:
    if not log:
        return []
    c = t["sent_cols"]
    rows = []
    for e in log[:SENT_ROWS]:
        hdr = e.get("headers") or {}
        extra = "".join(f"<br><small>{escape(k)}: {escape(str(v))}</small>" for k, v in hdr.items())
        st = e.get("status")
        rows.append(f"<tr><td>{escape(str(e.get('method', '')))}</td><td><code>{escape(str(e.get('url', '')))}</code>{extra}</td>"
                    f"<td>{escape('–' if st is None else str(st))}</td><td>{escape(str(e.get('bytes', 0)))}</td>"
                    f"<td>{escape(str(e.get('ms', '')))}</td></tr>")
    more = f"<p class='meta'>{escape(t['sent_more'].format(n=len(log) - SENT_ROWS))}</p>" if len(log) > SENT_ROWS else ""
    return [f"<details class='sent'><summary>{escape(t['sent_h'])} ({len(log)})</summary>"
            f"<p class='meta'>{escape(t['sent_intro'])}</p><table><tr>{''.join(f'<th>{escape(x)}</th>' for x in c)}</tr>"
            + "".join(rows) + f"</table>{more}</details>"]


def render(cfg: Config, run: dict, lang: str | None = None, alternates: dict[str, str] | None = None) -> str:
    """Render one report. `alternates` maps other language codes to relative links."""
    lang = lang if lang in L else languages(cfg)[0]
    t = L[lang]
    findings = [localized(Finding(**f) if isinstance(f, dict) else f, lang) for f in run["findings"]]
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
    if alternates:
        h.append('<div class="langs">' + " · ".join(
            f'<a href="{escape(href)}" hreflang="{escape(lg)}">{escape(L[lg]["name"])}</a>'
            for lg, href in alternates.items() if lg in L) + "</div>")
    h.append(f'<div class="light"><span class="dot {light}"></span><div><b>{escape(t["light"][light])}</b><br>'
             f'{escape(t["summary_n"].format(n=urgent) if urgent else t["summary_0"])}</div></div>')
    if run.get("diff"):
        dc = run["diff"].get("counts") or {}
        h.append("<p class='meta'>" + escape(t["diff_line"].format(
            d=(run["diff"].get("previous_scan_date") or "–")[:10],
            **{k: dc.get(k, 0) for k in ("NEW", "CHANGED", "UNCHANGED", "FIXED")})) + "</p>")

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
                h.append(f"<tr><td>{escape(t['area'][area])}</td><td>{_md(f.title)}{_tags(f, t)}<br><small>{_md(f.fix_summary)}"
                         f" <i>{escape(t['verify'])}:</i> {_md(f.verify)}</small></td><td><code>{escape(f.asset)}</code></td>"
                         f"<td>{escape(t['sev'].get(f.severity, f.severity))}</td><td>{escape(t['conf'][f.confidence].split(' (')[0])}</td>"
                         f"<td>{_std(f.check)}</td></tr>")
        h.append("</table>")
    else:
        h.append(f"<p>{escape(t['none_rest'])}</p>")

    if run.get("closed"):
        h.append(f"<h2>{escape(t['closed'])}</h2><ul>")
        h += [f"<li>✔ {_md(((c.get('i18n') or {}).get(lang) or {}).get('title') or c['title'])}"
              f"{_diff_tag(c.get('diff') or 'FIXED', t)} – "
              f"<code>{escape(c['asset'])}</code></li>" for c in run["closed"]]
        h.append("</ul>")

    tools = run.get("tools", {}) or {}
    ds = run.get("data_sources", {}) or {}
    inv = run.get("inventory", {})
    h.append(f"<h2>{escape(t['checked'])}</h2><ul class='checks'>")
    h += [f"<li>{escape(c)}</li>" for c in t["checks"]]
    skipped = run.get("skipped_private") or []
    n_hosts = inv.get("hosts")
    scanned = n_hosts - len(skipped) if isinstance(n_hosts, int) else "–"
    h.append("<li>" + escape(t["inv"].format(hosts=n_hosts if n_hosts is not None else "–", scanned=scanned,
                                             services=inv.get("services", "–"), probes=run.get("probes", "–"))) + "</li>")
    if skipped:
        names = ", ".join(s["host"] for s in skipped)
        h.append(f"<li>{escape(t['skipped'].format(names=names))}</li>")
    ns = run.get("not_scanned") or []
    if ns:
        items = ", ".join(f"{x['host']} ({t['ns_reason'].get(x['reason'], x['reason'])})" for x in ns)
        h.append(f"<li>{escape(t['not_scanned'].format(items=items))}</li>")
    h += _coverage(run.get("coverage") or {}, t)
    ver = ", ".join(f"{k} {v}" for k, v in {**tools, "nightwatch": run.get("version")}.items() if v)
    if ver:
        h.append(f"<li>{escape(t['tools'])}: {escape(ver)}</li>")
    dsl = ", ".join(f"{k.upper()} {t['as_of']} {v.get('date') or '–'}" for k, v in ds.items())
    if dsl:
        h.append(f"<li>{escape(t['sources'])}: {escape(dsl)}</li>")
    h.append(f"</ul><p class='meta'>{escape(t['not_checked'])}</p>")
    h += _standards_appendix(t)
    h += _sent_appendix(run.get("requests_log") or [], t)
    h.append(f"<footer>{escape(t['aged'])} "
             f"{escape(t['footer'].format(ts=run.get('scan_date', ''), consent=run.get('consent_reference', '')))}"
             "</footer></body></html>")
    return "\n".join(h)


def report_paths(cfg: Config, out: str | Path) -> dict[str, Path]:
    """`out/x.html` -> {"en": out/x.en.html, "de": out/x.de.html} (one file per configured language)."""
    p = Path(out)
    stem = p.name[:-5] if p.name.endswith(".html") else p.name
    return {lg: p.with_name(f"{stem}.{lg}.html") for lg in languages(cfg)}


def write_reports(cfg: Config, run: dict, out: str | Path) -> list[Path]:
    paths = report_paths(cfg, out)
    for lg, p in paths.items():
        p.parent.mkdir(parents=True, exist_ok=True)
        alt = {o: q.name for o, q in paths.items()} if len(paths) > 1 else None
        p.write_text(render(cfg, run, lg, alt), encoding="utf-8")
    return list(paths.values())
