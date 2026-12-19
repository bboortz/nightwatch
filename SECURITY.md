# Security policy / Sicherheitsrichtlinie

## Reporting a vulnerability

Please report security problems in nightwatch privately by email to **bennib@mailbox.org**, not in a public issue. You can also use GitHub's "Report a vulnerability" button on the Security tab.

The machine-readable contact is published as `/.well-known/security.txt` on the project's GitHub Pages site ([RFC 9116](https://www.rfc-editor.org/rfc/rfc9116)). The source is [`.well-known/security.txt`](.well-known/security.txt) in this repository.

Please include:
- the version (`nightwatch --version`) and how you installed it (zipapp, pip, Docker);
- the command you ran and a minimal `config` / `scope.yml` snippet, with real client data removed;
- what happened and what you expected;
- a proof of concept, if you have one.

English or German, both are fine. Deutsch oder Englisch, beides ist willkommen.

## How we handle reports

The process follows [ISO/IEC 29147](https://www.iso.org/standard/72311.html) (vulnerability disclosure) and the 90-day coordinated disclosure practice that CERT-Bund (BSI) uses.

| Step | Target |
| --- | --- |
| Acknowledgement of receipt | within 7 days |
| First assessment (valid / not valid, severity) | within 14 days |
| Fix and release | as fast as possible |
| Public disclosure | coordinated with the reporter, at the latest **90 days** after the report |

If a fix needs more than 90 days, we agree on a new date with you before the deadline. If the problem is already being exploited, we may disclose earlier, after telling you. Reporters are credited in the release notes unless they prefer not to be.

nightwatch is a one-person project without a bug bounty.

## Scope of this policy

This policy covers **nightwatch itself**: the code in this repository, the released `nightwatch.pyz`, the Python package and the Docker image built from this repository.

It does **not** cover:
- **third-party tools** bundled in the Docker image or found on `PATH` (subfinder, testssl.sh, ssh-audit, dig). Please report those upstream;
- **systems scanned with nightwatch.** A finding in someone's report belongs to the owner of that domain. Do not send it to us;
- the public data sources nightwatch queries (crt.sh, NVD, CISA KEV, FIRST EPSS, DNS-over-HTTPS resolvers).

Examples of what is in scope: a way to make nightwatch send requests to a domain that is not on the allowlist, requests that go beyond the documented non-intrusive set, secrets or cookie values that leak into the stored run or the report, HTML injection in the report, and path traversal through `render` or `delete`.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | yes |
| < 0.1 | no |

---

## Kurzfassung (Deutsch)

Sicherheitslücken in nightwatch bitte vertraulich an **bennib@mailbox.org** melden, nicht als öffentliches Issue. Wir bestätigen den Eingang innerhalb von 7 Tagen und veröffentlichen in Abstimmung mit der meldenden Person spätestens nach **90 Tagen**. Das entspricht der koordinierten Offenlegung nach ISO/IEC 29147 und der Praxis von CERT-Bund.

Diese Richtlinie gilt nur für nightwatch selbst. Sie gilt nicht für Werkzeuge Dritter und nicht für Systeme, die mit nightwatch geprüft wurden.
