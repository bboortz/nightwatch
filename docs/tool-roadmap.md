# Nightwatch — scanner tool roadmap

This document records the agreed tool additions for the Nightwatch prototype, grouped in tiers by confidence and risk. Tier 1 was approved on 2026-12-13 and is implemented (PR #1). Later tiers are documented so we don't lose context; they are not implementation commitments.

Guiding principle: every tool must be **non-intrusive by default**, **allowlist-enforced**, and shaped like the kind of finding an SMB actually gets bitten by. We trade breadth for signal.

---

## Tier 1 — implemented (2026-12-13, reworked 2026-12-14 and 2026-12-18)

Clear value, non-intrusive, and exactly the shape of thing SMBs get bitten by.

| Tool | What it checks | Why |
| --- | --- | --- |
| **testssl.sh** (`-p -s -S` only) | TLS/HTTPS: deprecated protocol versions, weak cipher groups, certificate key/signature quality (weak key, SHA-1, revoked). Certificate validity and expiry come from the in-process handshake (`scan.scan_tls`); HSTS comes from the headers probe – neither is reported twice | SSL misconfig is a top finding in real SMB audits; default-mode runs are non-destructive |
| **ssh-audit** | SSH: weak kex/MACs/host keys, outdated OpenSSH, bad algorithm selection | Would have added algorithm-level context to the existing `trx.benni.tech:22` finding instead of just the CVE match |
| **Security headers probe** | HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy | Trivial to add, catches real exposures. Implemented on the `GET /` response the web scan already sends instead of a separate `curl HEAD` (one request fewer; some servers answer HEAD with 405). Only 2xx responses are judged |
| **DNS hygiene** | SPF, DMARC, DKIM, dangling CNAMEs | Email spoofability is a top-5 SMB issue; purely passive DNS lookups |

**Integration contract**:
- A tool that could not run, stopped partway, or whose DNS lookups failed is reported as "not fully checked" with a stable reason code (translated per report language) and its exit code, never as a clean result.
- Each tool fits the existing discover → scan → enrich → rank → render pipeline.
- Allowlist enforcement runs before any network call.
- Findings produce the same shape as existing ones so they flow through rank + render unchanged.
- Both EN and DE reports regenerate from the same findings.
- Every wrapper around an external binary has an explicit accepted-exit-code policy (see the audit below); any other exit code is an error, never "0 findings".

**Reviewer iteration 2 fixes (2026-12-18, PR #1 iteration 3):**
- **N1 — testssl.sh exit code / partial sections.** `run_testssl` accepts only exit 0 and 1 (`tls.ACCEPTED_EXIT`). Exit 1 means "exactly one ambiguous result or error" upstream, so it counts only when every section is complete. Any other code is `tool_error`: the exit code is kept and no findings are drawn from that run. `parse_testssl` checks each requested section against its expected id set (`tls.EXPECTED_IDS`: `-p` 6 protocol ids, `-s` 8 cipher-group ids, `-S` 9 certificate/server-default ids). A section with no rows is `incomplete_output`; a section with only some of its ids is `incomplete_section`. The report lists each section as complete / incomplete / not checked, so "section skipped by tool exit" never reads as "section complete, 0 findings".
- **N2 — ssh-audit rc=1.** rc=1 is upstream `CONNECTION_ERROR` and now maps to `connection_error` ("Verbindung zum SSH-Dienst fehlgeschlagen" / "SSH service connection failed"). The host is listed under "not fully checked" and no finding is drawn from a banner-only JSON. The misleading "0-3 = good/warn/fail" comment is corrected.

### Exit code handling — audit

Every place nightwatch starts an external program (`subprocess.run`). There is no `Popen`, `os.system` or `check_output` in the code, and nmap is not used (port checks are in-process TCP connects via `net.Prober`). Each wrapper has one test that drives a real subprocess (a fake binary) with a non-success exit code and populated output and asserts the error classification (`tests/test_wrappers.py`).

| Wrapper | Upstream exit codes (source) | Accepted | Everything else | Test (non-success exit + populated output) |
| --- | --- | --- | --- | --- |
| `checks/tls.py` `run_testssl` (testssl.sh 3.2.5) | 0 = no errors/ambiguous results; 1 = exactly one ambiguous result or error; 1+n = more; 50–200 reserved; 242–255 = testssl errors, e.g. `ERR_CONNECT=246`, `ERR_CLUELESS=245` ([doc/testssl.1.md "EXIT STATUS"](https://github.com/testssl/testssl.sh/blob/v3.2.5/doc/testssl.1.md#exit-status), `declare -r ERR_*` in [testssl.sh](https://github.com/testssl/testssl.sh/blob/v3.2.5/testssl.sh)) | 0; 1 only with every section complete | `tool_error` + `exit_code` + per-section state; no findings | `test_n1_repro_a_protocol_rows_dropped_and_err_connect`, `test_full_sections_with_error_exit_is_still_tool_error`, `test_tool_error_exit_discards_findings_from_offered_rows` |
| `checks/ssh.py` `run_ssh_audit` (ssh-audit 3.9.0) | `GOOD=0`, `CONNECTION_ERROR=1`, `WARNING=2`, `FAILURE=3`, `UNKNOWN_ERROR=-1` (→255) ([ssh_audit/exitcodes.py](https://github.com/jtesta/ssh-audit/blob/v3.9.0/src/ssh_audit/exitcodes.py)) | 0, 2, 3 (audit completed; verdict is in the JSON) | 1 → `connection_error`; others → `tool_error`; `exit_code` kept, no findings | `test_n2_banner_only_json_with_rc_1_is_connection_error`, `test_unknown_error_exit_with_full_json_is_tool_error` |
| `discover.py` `from_subfinder` (subfinder 2.17.0) | 0 = enumeration completed (failures of single sources are logged, still 0); 1 = `gologger.Fatal` (config/provider error), 2 = flag parse error (verified locally against the 2.17.0 binary) ([runner/options.go](https://github.com/projectdiscovery/subfinder/blob/v2.17.0/v2/pkg/runner/options.go), [gologger](https://github.com/projectdiscovery/gologger/blob/main/gologger.go)) | 0 | `tool_error` + `exit_code`; the name list is dropped; listed in the report as "passive subdomain search: not fully checked". Previously any failure (exit code, timeout, exception) silently became "0 names" | `test_fatal_exit_with_populated_output_is_tool_error` |
| `discover.py` `subfinder_version` (`subfinder -version`) | as above | 0 | no version is claimed | `test_version_exit_error_gives_no_version` |

Not subprocess wrappers, listed for completeness: `testssl_version` reads the pinned `VERSION=` string from the script file; the ssh-audit version is the pinned `ssh.PINNED` and is only listed after a successful run. crt.sh, DoH, NVD/KEV/EPSS are HTTP fetches with their own failure handling (DNS: `dns_lookup_failed`, iteration 1). The crt.sh "fetch failed = 0 names" case belongs to the Tier 2 CT-log work and is left to Tier 2 iteration 3, as agreed.

---

## Tier 2 — implemented (2026-12-14, reworked 2026-12-14 and 2026-12-18)

Widens the picture without going intrusive. Pulled forward by Godfather (BEN-36) ahead of the first real customer run.

| Tool | What it checks | Why |
| --- | --- | --- |
| **CT-log subdomain discovery** via `crt.sh` | Every certificate name below the consented domain (wildcards stripped, de-duplicated, names of other domains counted and dropped) | Maps what else of the client's is on the internet before we scan. Passive, no touch on the target |
| **Common exposed-path wordlist** | Fixed list: `/.git/`, `/.git/HEAD`, `/.git/config`, `/.env`, `/backup.sql`, `/backup.zip`, `/dump.sql`, `/wp-config.php.bak`, `/wp-config.php~`, `/admin/`, `/.svn/`, `/.hg/`, `/server-status`, `/phpinfo.php`, `/.DS_Store`, `/web.config.bak` | Generalizes the `.git/` catch. Capped list, no fuzzing |

**Reviewer iteration 2 fixes (2026-12-18, PR #2 iteration 3):**
- **N1 — catch-all HTML and directory listings.** Directory specs (`/.git/`, `/.svn/`, `/.hg/`) match only on a real listing: an `Index of /…/.git` (`.svn`, `.hg`) title or an anchor with the exact file name and a closing quote (`href="HEAD"`, `href="entries"`, `href="hgrc"`, …). Prefixes such as `href="store"` or `href="storefront/"` no longer match. A body that is byte-identical (SHA-256) to the host's baseline answer is rejected. Tested with a catch-all site that answers 200 `text/html` for every path: zero directory findings.
- **N2 — NOERROR with records.** `net.dns_rcode` returns NOERROR/NXDOMAIN only when the answer holds no A/AAAA/CNAME record. A name whose first lookups failed but whose follow-up query finds a record is listed as `dns_error` ("not scanned, DNS lookup failed"), never as stale.
- **N3 — crt.sh code bugs.** `ctlog.query` maps expected network and protocol exceptions to `unreachable` / `timeout` / `invalid_response_*`. Any other exception is `internal_error` ("interner Fehler im Prüfprogramm" / "internal error in the scanner"), and its traceback goes to stderr. A regression is no longer reported as a crt.sh outage.
- **N4 — truncated DoH.** `net._doh` catches `http.client.HTTPException` (for example `IncompleteRead` during `json.load`) as `invalid_response_truncated`. Discovery keeps running, and the name is listed as `dns_error`.

**Integration contract** (same as Tier 1, plus):
- crt.sh is a discovery *feed*: its names go through the allowlist like every other discovered name. Names the consent excludes (`exclude_hosts`) or that exceed `max_hosts` are listed in the report as "discovered but not scanned", never silently scanned or silently dropped.
- crt.sh timeouts and 5xx answers do not fail the run; the report says "not run".
- Exposed paths: one HEAD per path, one GET (≤ 2 KiB, not stored) only after a 200, two baseline HEADs per host (plain and dot-prefixed), hard cap of 34 requests per host (was 33 before the 2026-12-14 rework). 401/403 is "blocked, existence not confirmed" (low, likely) unless the host answers 401/403 for the matching missing-path baseline too.

## Tier 3 — later, with care

Potential value but needs more guardrails than Tier 1–2.

- **nuclei** (ProjectDiscovery) with a **curated non-intrusive** template subset. Huge library, but default templates can be loud; needs a filtered list we trust and allowlist enforcement wired through.
- **Shodan / Censys passive lookup** — external view of exposed services without us scanning. Needs an API-key budget line and secret handling for the key.

---

## Deliberately out of scope

Tools the product does **not** use and will not acquire without an explicit scope change:

- Full port scans beyond common ports (intrusive, not SMB-shaped).
- Web app vuln scanners (nikto, wapiti, zap-baseline): noisy, high false-positive rate, risk of touching prod state.
- Any login/credential probing — single hardest trip-wire for consent and legal.

---

## Change log

- **2026-12-13** — Initial roadmap. Tier 1 approved by Benni. Tiers 2–3 documented for future decisions.
- **2026-12-13** — Tier 1 implemented (PR #1, `988ce0c`). Departures from the plan: the headers probe reuses `GET /` instead of `curl HEAD`; testssl.sh does not report HSTS (headers probe) or certificate validity/expiry (in-process handshake).
- **2026-12-14** — Tier 1 rework after Reviewer iteration 1 (BEN-35/BEN-38): testssl.sh output missing any requested section (`-p`, `-s`, `-S`) is "incomplete output" with the exit code, not a pass; "no TLS" only on testssl's explicit message or six-of-six "not offered"; DNS hygiene tells "lookup failed" from "no record" and drops findings that rest on a failed lookup; tool errors are stable codes rendered in DE/EN (no raw tool text or exception names); wrapper-level tests with fake binaries; `use_testssl = false` reported as "turned off", testssl.sh version only listed after a successful run; ssh-audit described as "a few connections".
- **2026-12-14** — Tier 2 (CT-log discovery via crt.sh, common exposed-path wordlist) implemented (BEN-36). `/.git/HEAD` kept on the list from the earlier `.git/` check. Tier 3 and out-of-scope unchanged.
- **2026-12-14** — Tier 2 rework after Reviewer iteration 1 (BEN-37 → BEN-39): crt.sh and path-probe errors are stable codes translated in the report (no English in the German report); truncated/empty crt.sh answers are "not run" instead of a crash or "0 names"; failed DNS lookups are "not scanned (DNS lookup failed)" instead of "stale"; HTML catch-all pages never match file signatures; paths without a usable answer (none/429/5xx) are reported as "partially checked" or "not run", never as a clean pass; a second, dot-prefixed baseline (request cap 33 → 34) and softer wording for 401/403 ("existence not confirmed"); the configured cap can only lower the hard cap; the `web.sensitive_file` successor match is per host and path. Scope unchanged.
- **2026-12-18** — Tier 1 rework after Reviewer iteration 2 (BEN-40/BEN-52): N1 – testssl.sh accepts exit 0 (and 1 only with every section complete); any other exit code is `tool_error` with the exit code, no findings drawn; each section is checked against an expected id set (`incomplete_section` for partial sections) and the report shows per-section state. N2 – ssh-audit rc=1 is `connection_error`, other non-accepted codes `tool_error`. Sweep: audited every `subprocess.run` caller for "non-zero exit treated as a clean result"; subfinder had the same bug (exit code ignored, every exception read as "0 names") and now has a policy plus a report coverage row. The report wording changes from "not run" to "not fully checked". New "Exit code handling — audit" section above.
- **2026-12-18** — Tier 1 rework after Reviewer iteration 3 (BEN-53/BEN-60): F1 – a testssl.sh section counts as complete only if every expected id is present **and** each row carries a verdict. Rows with `WARN` severity or "SERVER_ERROR, test inconclusive" / "not supported by local OpenSSL" text make the section `inconclusive`; the run is reported as `inconclusive_section` ("not fully checked: one or more checks were inconclusive") with no findings drawn, never as "complete, 0 findings".
- **2026-12-18** — Tier 2 rework after Reviewer iteration 2 (BEN-41/BEN-54): N1 – directory-listing paths need an `Index of` title or an exact-file anchor, and a body identical to the catch-all baseline is rejected, so catch-all sites give no `.git`/`.svn`/`.hg` findings. N2 – NOERROR with A/AAAA/CNAME records is no longer read as stale (`dns_error` instead). N3 – unexpected exceptions in the crt.sh query are `internal_error` with a traceback on stderr, not "unreachable". N4 – truncated DoH answers (`HTTPException`) are `invalid_response_truncated` instead of crashing discovery. Rebased on Tier 1 iteration 3.
- **2026-12-18** — Tier 1 rework after Reviewer iteration 4 (BEN-61/BEN-64): F6 – the verdict check in `section_states()` now runs on every row whose base id is expected, not only the last row per id. testssl.sh suffixes per-certificate ids with ` <hostCert#n>`, so on dual-certificate hosts (RSA+ECDSA) an inconclusive row on certificate #1 (e.g. `cert_keySize <hostCert#1>` WARN "test inconclusive") was hidden by a clean row on certificate #2 and the run read as "complete, 0 findings"; it is now `inconclusive_section`. Known follow-up (not in this fix): `parse_testssl` still draws findings from the last certificate's row only, so a real finding on certificate #1 can be missed.
