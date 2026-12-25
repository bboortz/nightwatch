# Changelog

All notable changes to nightwatch are documented in this file.
The format follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- `nightwatch delete <domain>` now only removes a folder directly inside `data_dir` and refuses anything else (such as `..`, `.`, an empty name or an absolute path) with exit code 2.

## [0.1.0] — 2026-12-19

First public release. One domain in, a prioritized, ticket-ready security report out, in English and German.

### Added

**Pipeline and guardrails**
- One command, `nightwatch run <domain>`, that runs discover → scan → enrich → rank → render and writes an English and a German HTML report.
- An allowlist gate that runs before any network access. A domain without a consent entry (`granted_by`, `granted_on`, `contact`, `reference`) is refused with exit code 2.
- A second scope check before the first packet to every host. Private and CGNAT addresses are never probed unless the consent lists them.
- A global rate limit (default 2 requests per second), a hard cap on actively probed hosts, and a user agent that carries a contact address.
- `nightwatch delete <domain>` removes all stored results (GDPR).
- `nightwatch render` rebuilds the reports from a saved run, so re-rendering needs no network.
- A template-only report path that needs no language model and is always available.

**Discovery**
- Passive subdomain discovery from certificate transparency logs (crt.sh), DNS over HTTPS and, if installed, subfinder.

**Checks**
- Open TCP ports and service banners, with CVE matches from NVD by version range.
- Risk context from CISA KEV and FIRST EPSS, cached locally.
- TLS through testssl.sh (protocols, cipher groups, certificate quality), plus certificate validity and expiry from an in-process handshake.
- SSH algorithm audit through ssh-audit.
- Security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy).
- Mail and DNS hygiene: SPF, DMARC, DKIM (common selectors) and dangling CNAMEs.
- A fixed list of 16 exposed-file paths (`.git`, `.env`, backups, `server-status`, …) that rejects catch-all pages.
- security.txt (RFC 9116), HSTS preload status, CAA records, cookie attributes, CORS with credentials, mixed content, and MTA-STS / TLS-RPT.
- One page per check in `docs/checks/`, listing what it tests, what it does not test, the exact requests and the possible findings.

**Report**
- A 2–3 page HTML report in English and German. Each finding has evidence, a fix, the usual owner and a command that verifies the fix.
- Every CVE match based on a version banner is labeled "likely", never "confirmed".
- A check that crashed, timed out or was not installed is reported as "not fully checked" with a stable reason code. It never reads as "clean".
- A "Standard" column that maps each finding to BSI IT-Grundschutz modules, ISO/IEC 27001:2022 Annex A controls and NIST CSF 2.0 subcategories, plus an appendix that explains the three standards.
- NEW / CHANGED / UNCHANGED / FIXED badges compared with the previous run of the same domain.
- A collapsible "What was sent?" / "Was wurde gesendet?" appendix that lists every request the run sent, with secrets redacted and cookie values hashed.
- White-label settings (company name, contact block, logo).

**Output and integration**
- `--dry-run` prints every request a run would send, and sends nothing.
- `--sarif` writes SARIF 2.1.0 for GitHub code scanning. It coexists with CodeQL, and checks that could not run appear as tool notifications.
- `--csv` writes one row per finding, including the standards references.
- The run JSON follows a published schema (`schema/nightwatch-run-v1.json`).
- A ready-to-copy nightly GitHub Actions workflow in `examples/github-action/`.

**Packaging**
- No runtime dependencies (Python ≥ 3.11 standard library only).
- A reproducible single-file zipapp (`nightwatch.pyz`) with a sha256 file.
- `pip install nightwatch-scanner` (package metadata ready; PyPI upload is manual).
- A multi-stage Docker image with subfinder, testssl.sh, ssh-audit and `dig`, which runs as a non-root user.
- CI runs the tests on Python 3.11 and 3.12, plus ruff, a fresh-venv install, a reproducible-build check and a Docker build. A release workflow runs on `v*` tags.

**Project**
- A bilingual consent and scope template (`SCOPE_TEMPLATE_DE.md`, `SCOPE_TEMPLATE_EN.md`) and a `scope.yml` example.
- `CONTRIBUTING.md`, `SECURITY.md` with coordinated disclosure, issue and PR templates.
- A demo recipe and a one-page handout for 40C3.

### Known limits

- Banner-based CVE matching is imprecise, because distributions backport fixes. Every such finding is labeled "likely".
- DKIM is only checked against a list of common selectors. A domain with a custom selector looks like "no DKIM", so that finding is labeled "likely".
- Hosts without a public DNS name are not found.
- Dangling-CNAME detection only covers names that discovery found and that no longer resolve. A CNAME to a provider that still answers for unclaimed names (for example some CDNs) is not detected.
- The NVD API is slow without an API key. The first enrich run can take a few minutes; later runs use the cache.
- The standards mapping has not been reviewed by an auditor.
- The consent template has not been reviewed by a lawyer.

### Not included yet

- STIX / TAXII output.
- A DANE / TLSA check.
- Fingerprinting of outdated JavaScript libraries.
- Authenticated scanning or DAST of any kind. nightwatch stays non-intrusive by design.
- Signed release artifacts (Sigstore / GPG). The sha256 file is the only integrity check for now.
- A PyPI release.

[Unreleased]: https://github.com/bboortz/nightwatch/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/bboortz/nightwatch/releases/tag/v0.1.0
