# nightwatch – prototype overview (history)

> This was the repository README while nightwatch was a throwaway prototype (Dec 2026). It is kept as the detailed design record: guardrails, every check, choices made, and the hand-verified sample. The current landing page is the [README](../README.md).

A throwaway prototype: **one command turns one allowlisted domain into an HTML report in English and German** of prioritized, ticket-ready security findings. The report is 2–3 pages and prints to PDF. `nightwatch` is the working name only.

> **Reminder:** Benni must notify his employer before adding any paying client.

## Guardrails (built in, not optional)

- **Allowlist only.** `run` refuses any domain that has no entry in the config's `[[allowlist]]` with `granted_by`, `granted_on`, `contact` and `reference` (exit code 2, nothing is sent over the network). During the scan, every host is checked again (`require_in_scope`: only the domain, its subdomains minus any the entry lists in `exclude_hosts`, and explicitly consented IP ranges; only public IPs) before the first packet, including before the external tools testssl.sh and ssh-audit are started.
- **Non-intrusive.** The scan only opens TCP connections, reads banners that services send anyway, does TLS handshakes, sends a few GET requests per host plus the fixed 16-path exposed-file list (at most 34 HEAD/GET requests per host), runs `testssl.sh -p -s -S` (protocols, cipher categories, certificate; no `-U` vulnerability probes) and `ssh-audit --skip-rate-test` (a few connections with key exchange and host-key/modulus tests; never the connection-flood test), and reads public DNS records. There is no exploitation, no login attempts, no brute force and no fuzzing.
- **Rate-limited** (`[rate].requests_per_second`, default 2/s), and every request sends a **scanner user agent with a contact address** (`[scanner]`). The config will not load unless the user agent contains the contact address.
- **"likely" label.** Every CVE match based on a version banner is marked `likely`, never `confirmed`.
- **Data protection.** Results stay local in `data/` (git-ignored). `python -m nightwatch delete <domain>` deletes all stored results for a domain.
- **Consent.** The draft template is in [`docs/einwilligung-vorlage.md`](einwilligung-vorlage.md). **It has not been reviewed by a lawyer**, and that review is Benni's step before any use with a third party.

## Running from a clean machine

Requirements: Linux or macOS, **Python ≥ 3.11** (nightwatch itself is standard library only), `bash`, `openssl`, `curl`, `unzip`. For testssl.sh also `hexdump`, `ps` and one of `dig`/`host`/`drill` (Debian/Ubuntu: `apt install bsdextrautils procps dnsutils`; most desktops already have them). If one is missing, the report says "testssl.sh: not fully checked … required programs missing (hexdump)" instead of pretending the check passed.

```bash
git clone https://github.com/bboortz/nightwatch && cd nightwatch

# Optional but recommended: pinned scanners in .tools/ (git-ignored)
mkdir -p .tools/dl .tools/subfinder .tools/testssl
curl -sSLo .tools/dl/subfinder.zip \
  https://github.com/projectdiscovery/subfinder/releases/download/v2.17.0/subfinder_2.17.0_linux_amd64.zip
unzip -o .tools/dl/subfinder.zip -d .tools/subfinder
curl -sSLo .tools/dl/testssl.tar.gz https://github.com/testssl/testssl.sh/archive/refs/tags/v3.2.5.tar.gz
tar -xzf .tools/dl/testssl.tar.gz -C .tools/testssl --strip-components=1
pip install ssh-audit==3.9.0        # or, without pip: unpack the wheel into .tools/ssh-audit/
#   curl -sSLo .tools/dl/ssh_audit.whl https://files.pythonhosted.org/packages/24/79/ce022332cf59f0eb2e1b8ff6cdab3f80502449fdf3c053f05191a5a87326/ssh_audit-3.9.0-py3-none-any.whl
#   echo "3dad48d4678e0de31f6332cc7674f9d7dd1805f86babf3796f41c2fd879cb812  .tools/dl/ssh_audit.whl" | sha256sum -c
#   python3 -m zipfile -e .tools/dl/ssh_audit.whl .tools/ssh-audit

# Configuration: copy it and enter your own domain plus contact mailbox
cp config/nightwatch.toml config/local.toml
$EDITOR config/local.toml       # [scanner].contact/user_agent, [[allowlist]] entry
export NIGHTWATCH_CONFIG=config/local.toml

python3 -m nightwatch run example.de
#  -> data/example.de/<timestamp>.json   (raw findings)
#  -> out/example.de.en.html             (English report, the default; print to PDF from the browser)
#  -> out/example.de.de.html             (the same report in German)
```

The scanners are optional. Without subfinder, discovery uses only crt.sh and DNS. Without testssl.sh or ssh-audit, those checks are skipped and the report says so in "What was checked".

Minimal machines without root (e.g. a slim container): extract the Debian packages for `hexdump`/`ps`/`drill` into `.tools/sysroot/` (`dpkg-deb -x <pkg>.deb .tools/sysroot`); nightwatch puts `.tools/sysroot/usr/bin` on the tool PATH automatically. That is how the sample below was produced. The "What was checked" section of the report lists the versions that were used.

Other commands:

```bash
python3 -m nightwatch run example.de --no-enrich          # without NVD/KEV/EPSS (offline)
python3 -m nightwatch render data/example.de/<ts>.json    # re-render the reports only
python3 -m nightwatch render new.json --previous old.json # compare: closed findings
python3 -m nightwatch delete example.de                   # GDPR deletion
python3 -m unittest                                       # tests (allowlist, rank, render, Tier 1 parsers, Tier 2 against local fixture servers)
```

**Rerun after a fix:** `run` compares automatically with the last run of the same domain. Findings that disappeared show up in the report under "Closed since last scan" ("Seit dem letzten Scan geschlossen" in German).

## Pipeline

Five stages, with one JSON run file passed between them (`nightwatch/`):

| Stage | Module | Content |
| --- | --- | --- |
| 1 discover | `discover.py`, `ctlog.py` | crt.sh (Tier 2), subfinder (passive), DNS over HTTPS; at most `max_hosts` hosts; everything else listed as "discovered but not scanned" |
| 2 scan | `scan.py` + `checks/` | ports (remote access/databases/web), admin pages, TLS certificate; Tier 1: testssl.sh, ssh-audit, security headers, DNS hygiene; Tier 2: exposed-path list (see below) |
| 3 enrich | `enrich.py` | NVD (CPE from banner), CISA KEV, FIRST EPSS; cached in `cache/` with the download date |
| 4 rank | `rank.py` | KEV → remote access/database → EPSS → CVSS → severity; traffic light; top 3–5; closed findings |
| 5 render | `render.py` | one HTML report per language (English + German), template-only; white-label block from the config |

Each finding has a title, asset, evidence, confidence (`confirmed`/`likely`), exploited in the wild, EPSS/CVSS, fix summary, numbered steps, who usually owns the fix, and how to verify the fix (`model.py`). The text fields are stored in German with an English version under `i18n.en`; facts (asset, severity, CVEs, scores) are shared, so both reports always say the same thing. A test fails if a scanner finding lacks its English text.

## Tier 1 checks (`nightwatch/checks/`)

Roadmap and tiers: [`tool-roadmap.md`](tool-roadmap.md). Each module has a pure parser (tested with canned tool output in `tests/fixtures/`) and a thin runner that passes the scope gate first. Findings have the same shape as all others and go through enrich → rank → render unchanged, in both languages. "What was checked" lists, per tool, how many targets were checked and how many findings came out, so a clean result is stated rather than implied, and a tool that could not run is named.

| Tool | Runs against | Reports (check ids) |
| --- | --- | --- |
| testssl.sh 3.2.5 `-p -s -S` | every open 443/8443 | `tls.old_protocols` (SSLv2/3 high, TLS 1.0/1.1 medium), `tls.weak_ciphers` (NULL/EXPORT/LOW/3DES/obsolete), `tls.cert_quality` (weak key/signature, revoked…). An open port without TLS, a non-accepted exit code or a section with missing rows is reported as "not fully checked" (with the exit code and the state of each section), never as clean |
| ssh-audit 3.9.0 | every open SSH port (once per IP) | `ssh.weak_algorithms` (ssh-audit "critical": kex/host key/MAC/cipher to remove or change), `ssh.outdated` (OpenSSH < 8.0, `likely`; folded into the banner-CVE finding when NVD already flags that port). Exit 1 (upstream `CONNECTION_ERROR`) is "SSH service connection failed", never a clean result |
| Security headers | `GET /` on every HTTPS endpoint that serves a 2xx page | `web.headers` (missing HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy), `web.headers_weak` (HSTS < 180 days, CSP `unsafe-inline`/`unsafe-eval`/wildcards, invalid XFO, XCTO ≠ nosniff, `unsafe-url` referrer) |
| DNS hygiene | apex domain + discovered names (DNS over HTTPS only) | `mail.spf_missing/_multiple/_weak/_too_many_lookups`, `mail.dmarc_missing/_none/_partial`, `mail.dkim_not_found` (21 common selectors, `likely`), `dns.dangling_cname` (target NXDOMAIN/no address, `likely`; high for takeover-prone providers) |

Choices made (Benni can override):
- **HSTS is reported once**, by the header probe, not by testssl.sh too (testssl runs without `-h`). **Certificate validity and expiry** stay with the in-process TLS handshake so they work without testssl.sh; testssl adds key/signature/revocation quality.
- **The header probe reuses the `GET /` the scanner already sends** instead of a separate HEAD (`curl -I`) request: same headers, one request fewer, and no HEAD-vs-GET differences (some servers answer HEAD with 405).
- **testssl.sh now runs on every HTTPS host**, not just the apex and `www` (≈40 s each). `max_hosts` still caps the total.
- **Exit codes:** every external tool has an explicit list of accepted exit codes (testssl.sh 0/1, ssh-audit 0/2/3, subfinder 0); anything else is a tool error, and no findings are drawn from that run. testssl.sh exit 1 ("one ambiguous result") is accepted only if all three sections are complete. Details and upstream sources: "Exit code handling — audit" in `tool-roadmap.md`.
- testssl.sh and ssh-audit do their own handshakes outside the 2 req/s limiter; each run counts as one gated probe. Both are small: a few dozen handshakes per endpoint for testssl, a handful of connections for ssh-audit.

## Tier 2 checks

| Tool | Runs against | Reports |
| --- | --- | --- |
| crt.sh CT-log discovery (`ctlog.py`) | the consented domain, one JSON query to crt.sh (nothing sent to the target) | no findings of its own: feeds names into discovery. "What was checked" states how many names were found, how many had no DNS record, and how many names of *other* domains in the same certificates were discarded (counted, never stored). Timeout, 5xx/404, empty or truncated answer, non-JSON → "not run" with the reason in the report language; the rest of the run continues. A CT name whose DNS lookup *failed* (resolver unreachable, SERVFAIL) is listed as "discovered but not scanned (DNS lookup failed)"; only a real NXDOMAIN / empty NOERROR answer counts as "without DNS record" |
| Exposed-path list (`checks/exposed_paths.py`) | one web endpoint per host (HTTPS first, else HTTP) | `web.exposed_path` (16 fixed paths; severity per path: `.git`, `.env`, SQL/ZIP backups, config copies, `.svn`/`.hg` high; `server-status`, `phpinfo.php`, `/admin/` listing medium; `.DS_Store` low), `web.exposed_path_protected` (401/403 on listed paths: "blocked, existence not confirmed", one low/`likely` finding per host) |

Request budget for the exposed-path list, per host: 2 baseline HEADs to random missing paths (one plain, one starting with a dot) + 1 HEAD per path + 1 GET (≤ 2 KiB, content checked in memory, never stored) only for paths whose HEAD returned 200. Hard cap 34, typical 18–21. `[rate].exposed_paths_max_requests` can only lower the cap (larger values are clamped to 34); when it is hit, the report says so.

A path that gets no answer, a 429 or a 5xx is *not* counted as "not found": the report says "partially checked: n of 16 paths without a usable answer", and if no path got a usable answer the check is listed as "not run".

Classification: a 200 is only a finding if the content matches the file's signature (`confirmed`), or if the content type fits the file and is neither HTML nor what the server returns for a missing path (`likely`). For file paths (everything except the `.git/`/`.svn/`/`.hg/`/`/admin/` directory listings and the `server-status`/`phpinfo.php` pages) a `text/html` answer is always a catch-all/soft-404 page and never a match, whatever words it contains. 401/403 counts as "blocked (existence not confirmed)" only if the matching baseline (the dot-prefixed one for dot-paths) did *not* get 401/403 too; servers that deny every dot-path therefore produce no finding.

**Excluding subdomains from the consent:** an allowlist entry may list `exclude_hosts = ["shop.example.de", "*.legacy.example.de"]` (e.g. a shop run by a SaaS provider the client cannot consent for). Such names are never contacted (enforced in the scope gate, not just in discovery) and appear in the report as "discovered but not scanned".

Choices made (Benni can override):
- **`/.git/HEAD` stays on the list** in addition to the 15 paths from the task: it was already probed before Tier 2 and is the most reliable sign of an exposed repository. The old check id `web.sensitive_file` is now `web.exposed_path`; `rank` does not report the old finding as "closed" while the new one still sees the *same path* on the same host name (any port: the old check ran on every web port, the new one on one port per host). A different path on the same host does not keep an old finding open.
- **`/admin/` only reports an open directory listing.** A login page there is the existing `web.admin_login` check, so it is not reported twice.
- **One endpoint per host**, not per port: only the first answering web port is probed (443, then 8443, 80, 8080). The same vhost on 80 and 443 usually serves the same files, and the request budget is meant per host. A file that is only exposed on the other port of the same host is not found.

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

[`samples/benni.tech.en.html`](../samples/benni.tech.en.html) (English) and [`samples/benni.tech.de.html`](../samples/benni.tech.de.html) (German) are the sample report for Benni's own domain `benni.tech` (scan from 2026-12-18 with the Tier 1 and Tier 2 checks after the Reviewer iteration 3 rework of both, consent recorded in the config, run time 232 s). It is compared with the earlier scans; none of the earlier findings has been closed yet (the old `web.sensitive_file` finding is carried by `web.exposed_path`). crt.sh answered this time: 14 names under the domain, 9 of them without a DNS record. The run goes through one hardened error path for real: `trx.benni.tech:443` is listed as "not fully checked: no TLS handshake on this port (exit code 1)". Raw JSON stays local in `data/`.

Hand-verification (curl, DNS with `drill`, TCP banner and a raw SSH `KEXINIT` read, `openssl s_client`):

| Finding | Hand check |
| --- | --- |
| OpenSSH 6.6.1p1 on `trx.benni.tech:22`, likely vulnerable, in KEV | Banner confirmed. The CVE match is only "likely" because Debian backports fixes |
| SSH reachable from the internet (`trx`) | Confirmed |
| **New (ssh-audit):** `trx.benni.tech:22` offers insecure SSH algorithms | Confirmed from the server's own `KEXINIT`: `diffie-hellman-group1-sha1`, `-group14-sha1`, `-group-exchange-sha1`, NIST ECDH, `ssh-dss`, `ssh-rsa`, `hmac-sha1` are offered |
| `https://benni.tech/.git/HEAD` is public | Confirmed (`ref: refs/heads/main`; a random `.git/` path returns 404, so this is not a catch-all) |
| No DMARC record | Confirmed (`_dmarc.benni.tech` NXDOMAIN) |
| `http://benni.tech/` serves the page without a redirect to HTTPS | Confirmed |
| **New (DNS hygiene):** no DKIM key under 21 common selectors (`likely`) | `MBO0001._domainkey` and the others return no record. Only a header of a mail Benni sends can confirm the real selector, so the finding stays "likely" |

Tier 1 checks that came back clean (stated in "What was checked"):
- **testssl.sh:** `benni.tech:443` (now behind BunnyCDN) and `www.benni.tech:443` offer TLS 1.2/1.3 only, no weak cipher groups, Let's Encrypt ECDSA P-256 / SHA-384. `trx.benni.tech:443` is open but does not speak TLS (`openssl s_client`: no peer certificate), so it is listed as "not fully checked: no TLS handshake on this port" (testssl.sh's own "doesn't seem to be a TLS/SSL enabled server" message; exit code shown).
- **Security headers:** `benni.tech` sends all five (HSTS 2 years, CSP `default-src 'none'`, XFO DENY, nosniff, `no-referrer`). `www` only redirects (301), so it is not judged.
- **subfinder:** completed with exit 0, 23 names (listed as "passive subdomain search: 23 names found").
- **SPF:** `v=spf1 include:mailbox.org ~all` (2 DNS lookups including the nested `mx`, limit 10). **Dangling CNAMEs:** none.

Bugs found while building Tier 1:
- **The 2026-12-12 sample listed "testssl.sh 3.2.5" as used, but testssl.sh had never run.** It aborted at start-up ("You need to install hexdump") and the wrapper read the missing output as "no old protocols". Tool failures are now visible in the report, and testssl.sh starts with a clean environment.
- An open port without TLS made testssl.sh say "not offered" for everything, which first read as clean. It is now "not fully checked".
- Reviewer iteration 1 (2026-12-14): a testssl.sh run that stopped partway, an empty/WARN-only output, and DNS outages could still read as clean or produce false findings. Missing sections are now "incomplete output", "no TLS" needs positive evidence, failed DNS lookups suppress dependent findings, and error reasons are translated codes.
- Reviewer iteration 2 (2026-12-18): testssl.sh error exits (e.g. 246 = connection lost mid-scan) and sections with only some of their rows still read as clean, ssh-audit exit 1 (connection error) read as "0 findings", and subfinder ignored its exit code entirely. Each wrapper now has an accepted-exit-code policy, and testssl.sh sections are checked against a fixed id list.

Earlier false positives (2026-12-12): NVD CVEs outside the version range, a 502 error page as "served unencrypted", a 301 redirect as "missing security headers".

Hosts whose DNS points to private, LAN or CGNAT/Tailscale addresses are not probed. The report lists them under "What was checked".


## Known limits of the prototype

- Banner-based CVE matching is imprecise, because distributions backport fixes, so every such finding is labeled "likely".
- DKIM is checked only against a list of common selectors; a custom selector looks like "no DKIM" (hence `likely`). Hosts without a public DNS name are not found.
- Dangling-CNAME detection only covers names that discovery found and that no longer resolve; a CNAME to a provider that still answers for unclaimed names (e.g. some CDNs) is not detected.
- The NVD API is slow without an API key. The first enrich run can take a few minutes, but later runs use the cache.
