# nightwatch – Exposure Check (prototype)

A throwaway prototype: **one command turns one allowlisted domain into an HTML report in English and German** of prioritized, ticket-ready security findings. The report is 2–3 pages and prints to PDF. `nightwatch` is the working name only.

> **Reminder:** Benni must notify his employer before adding any paying client.

## Guardrails (built in, not optional)

- **Allowlist only.** `run` refuses any domain that has no entry in the config's `[[allowlist]]` with `granted_by`, `granted_on`, `contact` and `reference` (exit code 2, nothing is sent over the network). During the scan, every host is checked again with `host_in_scope`, which allows only the domain, its subdomains and explicitly consented IP ranges.
- **Non-intrusive.** The scan only opens TCP connections, reads banners that services send anyway, does TLS handshakes, sends a few GET requests per host and runs `testssl.sh -p` (protocols only). There is no exploitation, no login attempts, no brute force and no fuzzing.
- **Rate-limited** (`[rate].requests_per_second`, default 2/s), and every request sends a **scanner user agent with a contact address** (`[scanner]`). The config will not load unless the user agent contains the contact address.
- **"likely" label.** Every CVE match based on a version banner is marked `likely`, never `confirmed`.
- **Data protection.** Results stay local in `data/` (git-ignored). `python -m nightwatch delete <domain>` deletes all stored results for a domain.
- **Consent.** The draft template is in [`docs/einwilligung-vorlage.md`](docs/einwilligung-vorlage.md). **It has not been reviewed by a lawyer**, and that review is Benni's step before any use with a third party.

## Running from a clean machine

Requirements: Linux or macOS, **Python ≥ 3.11** (standard library only, no pip install), `bash`, `openssl`, `curl`, `unzip`.

```bash
git clone https://github.com/bboortz/nightwatch && cd nightwatch

# Optional but recommended: pinned scanners in .tools/ (git-ignored)
mkdir -p .tools/dl .tools/subfinder .tools/testssl
curl -sSLo .tools/dl/subfinder.zip \
  https://github.com/projectdiscovery/subfinder/releases/download/v2.17.0/subfinder_2.17.0_linux_amd64.zip
unzip -o .tools/dl/subfinder.zip -d .tools/subfinder
curl -sSLo .tools/dl/testssl.tar.gz https://github.com/testssl/testssl.sh/archive/refs/tags/v3.2.5.tar.gz
tar -xzf .tools/dl/testssl.tar.gz -C .tools/testssl --strip-components=1

# Configuration: copy it and enter your own domain plus contact mailbox
cp config/nightwatch.toml config/local.toml
$EDITOR config/local.toml       # [scanner].contact/user_agent, [[allowlist]] entry
export NIGHTWATCH_CONFIG=config/local.toml

python3 -m nightwatch run example.de
#  -> data/example.de/<timestamp>.json   (raw findings)
#  -> out/example.de.en.html             (English report, the default; print to PDF from the browser)
#  -> out/example.de.de.html             (the same report in German)
```

The scanners are optional. Without subfinder, discovery uses only crt.sh and DNS. Without testssl.sh, the scan skips the protocol check. The "What was checked" section of the report lists the versions that were used.

Other commands:

```bash
python3 -m nightwatch run example.de --no-enrich          # without NVD/KEV/EPSS (offline)
python3 -m nightwatch render data/example.de/<ts>.json    # re-render the reports only
python3 -m nightwatch render new.json --previous old.json # compare: closed findings
python3 -m nightwatch delete example.de                   # GDPR deletion
python3 -m unittest                                       # tests (allowlist, rank, render)
```

**Rerun after a fix:** `run` compares automatically with the last run of the same domain. Findings that disappeared show up in the report under "Closed since last scan" ("Seit dem letzten Scan geschlossen" in German).

## Pipeline

Five stages, with one JSON run file passed between them (`nightwatch/`):

| Stage | Module | Content |
| --- | --- | --- |
| 1 discover | `discover.py` | crt.sh, subfinder (passive), DNS over HTTPS; at most `max_hosts` hosts |
| 2 scan | `scan.py` | ports (remote access/databases/web), web headers, admin pages, `.git`/`.env`, TLS certificate, testssl.sh protocols, SPF/DMARC |
| 3 enrich | `enrich.py` | NVD (CPE from banner), CISA KEV, FIRST EPSS; cached in `cache/` with the download date |
| 4 rank | `rank.py` | KEV → remote access/database → EPSS → CVSS → severity; traffic light; top 3–5; closed findings |
| 5 render | `render.py` | one HTML report per language (English + German), template-only; white-label block from the config |

Each finding has a title, asset, evidence, confidence (`confirmed`/`likely`), exploited in the wild, EPSS/CVSS, fix summary, numbered steps, who usually owns the fix, and how to verify the fix (`model.py`). The text fields are stored in German with an English version under `i18n.en`; facts (asset, severity, CVEs, scores) are shared, so both reports always say the same thing. A test fails if a scanner finding lacks its English text.

## Defaults for open questions (Benni can override)

| Question | Choice made | Where to change it |
| --- | --- | --- |
| Product name | blank, neutral working name `nightwatch` | `[report].product_name` |
| Report language | **English by default, every report also in German** (Benni, 2026-12-12) | `[report].languages = ["en", "de"]`; first entry = default; `["de"]` for German only |
| Delivery format | HTML file → PDF via the browser, no portal or feed | – |
| Hosting | local only; paths and config are relative, so a later homelab/cron run works unchanged | `NIGHTWATCH_CONFIG`, `[paths]` |
| Unattended operation | assumed for later: no interactive prompts, exit codes 0/2 | – |
| Language model | off; the report is built **entirely from templates** (`[llm].enabled = false`) | `[llm]` |
| Consent template / employer | template drafted; the lawyer review and employer notification are Benni's steps | – |

## Sample report

[`samples/benni.tech.en.html`](samples/benni.tech.en.html) (English) and [`samples/benni.tech.de.html`](samples/benni.tech.de.html) (German) are the sample report for Benni's own domain `benni.tech` (scan from 2026-12-12, consent recorded in the config, run time 79 s). Open it in a browser and print it to PDF. It is shown as a first scan, with no "closed since last scan" section. Raw JSON stays local in `data/`.

Hand-verification of that run (test plan step 1). All 5 findings were rechecked manually with curl, DNS and a TCP banner read:

| Finding | Hand check |
| --- | --- |
| OpenSSH 6.6.1p1 on `trx.benni.tech:22`, likely vulnerable, in KEV | Banner confirmed. The CVE match is only "likely" because Debian backports fixes |
| SSH reachable from the internet (`trx`) | Confirmed |
| `https://benni.tech/.git/HEAD` is public | Confirmed (`ref: refs/heads/main`; a random `.git/` path returns 404, so this is not a catch-all) |
| No DMARC record | Confirmed (NXDOMAIN) |
| `http://benni.tech/` serves the page without a redirect to HTTPS | Confirmed |

False positives found and fixed during verification:
- NVD CVEs outside the version range, for example old nginx 0.x CVEs reported for 1.26.3. Matching now uses NVD's version ranges.
- A 502 error page was reported as "served unencrypted".
- A 301 redirect was reported as "missing security headers".

Hosts whose DNS points to private, LAN or CGNAT/Tailscale addresses are not probed. The report lists them under "What was checked".


## Known limits of the prototype

- Banner-based CVE matching is imprecise, because distributions backport fixes, so every such finding is labeled "likely".
- DKIM is only checked when a selector is known. Hosts without a public DNS name are not found.
- The NVD API is slow without an API key. The first enrich run can take a few minutes, but later runs use the cache.
