---
title: "nightwatch – Exposure Check"
subtitle: "Eine Domain rein, ein priorisierter Sicherheitsbericht raus · One domain in, a prioritized security report out"
geometry: "a4paper, margin=1.6cm"
fontsize: 10pt
mainfont: "DejaVu Sans"
monofont: "DejaVu Sans Mono"
---

## Deutsch

Kleine Firmen haben keine Security-Abteilung, aber dieselben Angreifer wie alle anderen. **nightwatch** ist ein Kommando: Domain rein, ein zwei- bis dreiseitiger Bericht raus, mit priorisierten, ticketfertigen Befunden. Jeder Befund hat Nachweis, Fix, zuständige Rolle und einen Prüfbefehl, dazu die Zuordnung zu BSI IT-Grundschutz, ISO 27001 und NIST CSF.

Bewusst zahm: **nur mit schriftlicher Einwilligung** (Allowlist vor dem ersten Paket), **nicht-invasiv** (keine Exploits, Logins, Brute Force), **nachvollziehbar** (jede gesendete Anfrage steht im Bericht). Was nicht geprüft werden konnte, steht als „nicht geprüft“ da, nie als „alles grün“.

## English

Small businesses have no security team, but they face the same attackers. **nightwatch** is one command: a domain goes in, a two-to-three-page report comes out, with prioritized, ticket-ready findings in German and English. Each has evidence, a fix, an owner and a verification command, mapped to BSI IT-Grundschutz, ISO 27001 and NIST CSF.

Deliberately tame: **written consent only** (allowlist before the first packet), **non-intrusive** (no exploits, logins, brute force), **auditable** (every request sent is listed in the report). Anything that could not be checked says "not checked", never "all green".

## Installieren · Install

QR_CODE_PLACEHOLDER

```
curl -sSLO https://github.com/bboortz/nightwatch/releases/download/v0.1.0/nightwatch.pyz && python3 nightwatch.pyz --version
```

Python ≥ 3.11, keine Abhängigkeiten · no dependencies · MIT · <https://github.com/bboortz/nightwatch>

\newpage

## Einwilligung und Umfang · Consent and scope

Vor jedem Scan unterschreibt der Domain-Inhaber die einseitige Vorlage `SCOPE_TEMPLATE_DE.md` (maßgeblich) bzw. `SCOPE_TEMPLATE_EN.md`. Before every scan the domain owner signs the one-page template. It records:

| Feld · Field | Inhalt · Content |
| --- | --- |
| `domain` | Geprüfte Domains · domains in scope (plus public subdomains) |
| `exclude_hosts` | Ausgenommene Subdomains · excluded subdomains |
| `ip_ranges` | Zusätzliche eigene IP-Bereiche · extra owned IP ranges |
| `granted_by`, `granted_on` | Wer hat wann eingewilligt · who consented, and when |
| `contact` | Technische Ansprechperson · technical contact |
| `reference` | Ablage des unterschriebenen Dokuments · where the signed copy is filed |

**Methodik · Method:** passive Subdomain-Suche (CT-Logs, DNS), TCP-Verbindungen und Banner, TLS-Handshakes, wenige GET-Anfragen je Host, höchstens 2 Anfragen/s · passive subdomain discovery, TCP connects and banners, TLS handshakes, a few GETs per host, at most 2 requests/s.

**Ausgeschlossen · Excluded:** Exploits, Logins, Brute Force, Fuzzing, Lasttests, interne Netze · exploitation, logins, brute force, fuzzing, load tests, internal networks.

**Daten · Data:** nur lokal in Deutschland, Löschung auf Anfrage (`nightwatch delete`) · stored locally in Germany only, deleted on request.

*Die Vorlage ist ein Entwurf und noch nicht anwaltlich geprüft. · The template is a draft and has not been reviewed by a lawyer yet.*

## Sicherheitslücke in nightwatch? · Found a vulnerability in nightwatch?

Bitte vertraulich melden · please report privately: **bennib@mailbox.org** · GitHub → Security → *Report a vulnerability*.
Koordinierte Offenlegung nach ISO/IEC 29147, spätestens nach 90 Tagen · coordinated disclosure, 90 days at the latest. Details: `SECURITY.md`, `/.well-known/security.txt` (RFC 9116).
