# nightwatch

**EN:** One command turns one domain you are allowed to scan into a 2–3 page report of prioritized, ticket-ready security findings, in English and German. Non-intrusive, allowlist-only, standard library only.

**DE:** Ein Befehl macht aus einer Domain, für die eine Einwilligung vorliegt, einen 2–3-seitigen Bericht mit priorisierten, ticketfertigen Sicherheitsbefunden, auf Deutsch und Englisch. Nicht-intrusiv, nur mit Allowlist, nur Python-Standardbibliothek.

[![CI](https://github.com/bboortz/nightwatch/actions/workflows/ci.yml/badge.svg)](https://github.com/bboortz/nightwatch/actions/workflows/ci.yml)

**40C3 demo:** see the [demo recipe](docs/demo-40c3.md) and the one-page [handout](docs/handout.md) (EN/DE). The 90-second preview video `docs/demo/40c3-preview.mp4` is produced by [`docs/demo/record.sh`](docs/demo/record.sh). Security contact and disclosure policy: [SECURITY.md](SECURITY.md).

nightwatch glues together proven open-source scanners (crt.sh, subfinder, testssl.sh, ssh-audit, DNS over HTTPS) and public risk data (CISA KEV, FIRST EPSS, NVD). The result is one HTML report that a small business can hand to whoever runs its IT. Each finding comes with evidence, a fix, the usual owner, and a way to verify the fix. A check that could not run is reported as such, never as "clean".

**Sample report:** [`samples/benni.tech.en.html`](samples/benni.tech.en.html) (English) · [`samples/benni.tech.de.html`](samples/benni.tech.de.html) (German). These come from a real scan of the maintainer's own domain, so the real findings are left in: an exposed `.git`, OpenSSH 6.6 listed in KEV, and missing DMARC.

## Install

Python ≥ 3.11 is the only hard requirement. nightwatch has **no runtime dependencies**.

1. **Single file (zipapp).** Download `nightwatch.pyz` and `nightwatch.pyz.sha256` from the [releases](https://github.com/bboortz/nightwatch/releases), then:
   ```bash
   sha256sum -c nightwatch.pyz.sha256 && python3 nightwatch.pyz --version
   ```
   To build it yourself: `make zipapp` (writes `dist/nightwatch.pyz`). The build is reproducible: the same commit always gives the same sha256.
2. **pip** (once published on PyPI): `pip install nightwatch-scanner`, which gives you the `nightwatch` command. From a checkout: `pip install .`
3. **Docker** (from the first tagged release on): `ghcr.io/bboortz/nightwatch:latest`. The image includes subfinder, testssl.sh, ssh-audit and `dig`, and runs as a non-root user. To build it locally: `docker build -t nightwatch:local .`

## Quickstart

```bash
git clone https://github.com/bboortz/nightwatch && cd nightwatch
cp config/nightwatch.toml config/local.toml
$EDITOR config/local.toml        # [scanner] contact + an [[allowlist]] entry with your consent reference
python3 -m nightwatch run example.de
# -> out/example.de.en.html, out/example.de.de.html, data/example.de/<timestamp>.json
```

nightwatch picks its config file in this order: `--config`, then `$NIGHTWATCH_CONFIG`, then `./config/local.toml`, then `./config/nightwatch.toml`. `config/local.toml` is git-ignored.

With Docker, mount the config directory and an output directory:

```bash
docker run --rm -v "$PWD/config:/app/config:ro" -v "$PWD/out:/app/out" -v "$PWD/data:/app/data" \
  ghcr.io/bboortz/nightwatch:latest run example.de
```

**Optional scanners.** Without subfinder, testssl.sh or ssh-audit, the matching checks are skipped and the report names them under "What was checked". Pinned versions and a no-root install into `.tools/` are described in [`docs/prototype-overview.md`](docs/prototype-overview.md#running-from-a-clean-machine).

## Guardrails (built in, not optional)

- **Allowlist only.** `run` refuses any domain without an `[[allowlist]]` entry naming who consented, when, and a reference (exit code 2). The refusal happens before any network access. Every host is checked against the scope again before the first packet.
- **Non-intrusive.** TCP connects, banners, TLS handshakes, a few GETs, and a fixed list of 16 exposed-file paths (≤ 34 requests per host). The depth checks add at most two security.txt GETs per host, one CORS GET per HTTPS endpoint and one MTA-STS policy GET per domain; cookies and mixed content are read from pages already fetched. No exploitation, no logins, no brute force, no fuzzing. Rate-limited (default 2 req/s), and the user agent carries a contact address.
- **Auditable.** `--dry-run` prints every request a run would send and sends nothing. Every real run stores what it sent in `requests_log` (secrets redacted, cookie values hashed) and the report ends with a collapsible "What was sent?" appendix.
- **Honest confidence.** Every CVE match based on a version banner is labeled `likely`, never `confirmed`.
- **Failures are visible.** A tool that crashed, timed out or was not installed shows up as "not checked", both in the report and in SARIF.
- **Data stays local.** Results live in `data/` (git-ignored). `nightwatch delete <domain>` removes them (GDPR).

## Commands

```bash
nightwatch run example.de                         # discover -> scan -> enrich -> rank -> render
nightwatch run example.de --no-enrich             # offline: skip NVD/KEV/EPSS
nightwatch run example.de --sarif out.sarif       # also write SARIF 2.1.0 for GitHub code scanning
nightwatch run example.de --csv out.csv           # also write one CSV row per finding (incl. standards refs)
nightwatch run example.de --dry-run               # print every planned request (method, URL, headers); no network
nightwatch render data/example.de/<ts>.json       # re-render a saved run (also accepts --sarif, --csv)
nightwatch render new.json --previous old.json    # NEW / CHANGED / UNCHANGED / FIXED badges vs. an older run
nightwatch delete example.de                      # delete stored results (GDPR)
```

(`python3 -m nightwatch …` and `python3 nightwatch.pyz …` work the same way.)

### GitHub code scanning

`--sarif` writes SARIF 2.1.0 with `automationDetails.id = nightwatch/v1`, so the upload coexists with CodeQL. Severities map high/medium/low to `error`/`warning`/`note`, and `security-severity` is the CVSS score when there is one (otherwise 9.0/6.0/3.0). GitHub only shows alerts that point at a file in the repository, so every alert is anchored to the config file. Pass `--sarif-anchor scope.yml` to use a different file; the affected host is in the message. A ready-to-copy nightly workflow is in [`examples/github-action/nightwatch.yml`](examples/github-action/nightwatch.yml).

### Checks, standards, trends

- **Checks.** Besides ports, TLS, SSH, headers, exposed files and SPF/DMARC/DKIM, every run checks security.txt, HSTS preload status, CAA, cookie attributes, CORS with credentials, mixed content and MTA-STS/TLS-RPT. Each has a one-page description in [`docs/checks/`](docs/checks/) (what it tests, what not, the exact requests, the findings).
- **Standards.** Every finding class maps to BSI IT-Grundschutz modules, ISO/IEC 27001:2022 Annex A controls and NIST CSF 2.0 subcategories ([`nightwatch/standards.json`](nightwatch/standards.json), sources and rationale in [`docs/standards-mapping.md`](docs/standards-mapping.md)). The report shows them in a "Standard" column and explains the three standards in an appendix. The mapping has not been reviewed by an auditor yet.
- **Trends.** `run` compares with the most recent stored run for the domain (`data/<domain>/<UTC timestamp>.json`, newest by name) and marks each finding NEW, CHANGED or UNCHANGED; findings that disappeared are listed as FIXED. The first run of a domain has no badges.
- **Machine-readable output.** The run JSON follows [`schema/nightwatch-run-v1.json`](schema/nightwatch-run-v1.json).

## Legal and consent

Only scan domains whose owner has agreed in writing. The one-page consent and scope template is [`SCOPE_TEMPLATE_DE.md`](SCOPE_TEMPLATE_DE.md) (authoritative) / [`SCOPE_TEMPLATE_EN.md`](SCOPE_TEMPLATE_EN.md); [`scope.yml`](scope.yml) shows how a signed template maps to an `[[allowlist]]` entry. **No lawyer has reviewed the template yet.** Have it checked before you use it with a third party.

> **Reminder:** Benni must notify his employer before adding any paying client.

## More

- [Scanner roadmap](docs/tool-roadmap.md): what each tier checks and what comes next
- [Prototype overview](docs/prototype-overview.md): every check in detail, design choices, the hand-verified sample, known limits
- [CHANGELOG](CHANGELOG.md) · [CONTRIBUTING](CONTRIBUTING.md) · [SECURITY](SECURITY.md)

## Development

```bash
make test     # python3 -m unittest discover -s tests   (stdlib only)
make lint     # ruff check nightwatch/ tests/           (pip install -e '.[dev]')
make zipapp   # dist/nightwatch.pyz + sha256
make docker   # docker build -t nightwatch:local .
```

CI (`.github/workflows/ci.yml`) runs tests on Python 3.11 and 3.12, ruff, a fresh-venv `pip install`, a reproducible zipapp build, and a Docker build. Pushing a `v*` tag runs `release.yml`, which attaches `nightwatch.pyz` plus its sha256 to the GitHub Release and pushes the image to GHCR. PyPI publishing is intentionally manual.

License: MIT.
