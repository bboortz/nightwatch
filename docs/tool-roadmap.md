# Nightwatch — scanner tool roadmap

This document records the agreed tool additions for the Nightwatch prototype, grouped in tiers by confidence and risk. Tier 1 was approved on 2026-12-13 and is implemented (PR #1). Later tiers are documented so we don't lose context; they are not implementation commitments.

Guiding principle: every tool must be **non-intrusive by default**, **allowlist-enforced**, and shaped like the kind of finding an SMB actually gets bitten by. We trade breadth for signal.

---

## Tier 1 — implemented (2026-12-13, reworked 2026-12-14)

Clear value, non-intrusive, and exactly the shape of thing SMBs get bitten by.

| Tool | What it checks | Why |
| --- | --- | --- |
| **testssl.sh** (`-p -s -S` only) | TLS/HTTPS: deprecated protocol versions, weak cipher groups, certificate key/signature quality (weak key, SHA-1, revoked). Certificate validity and expiry come from the in-process handshake (`scan.scan_tls`); HSTS comes from the headers probe – neither is reported twice | SSL misconfig is a top finding in real SMB audits; default-mode runs are non-destructive |
| **ssh-audit** | SSH: weak kex/MACs/host keys, outdated OpenSSH, bad algorithm selection | Would have added algorithm-level context to the existing `trx.benni.tech:22` finding instead of just the CVE match |
| **Security headers probe** | HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy | Trivial to add, catches real exposures. Implemented on the `GET /` response the web scan already sends instead of a separate `curl HEAD` (one request fewer; some servers answer HEAD with 405). Only 2xx responses are judged |
| **DNS hygiene** | SPF, DMARC, DKIM, dangling CNAMEs | Email spoofability is a top-5 SMB issue; purely passive DNS lookups |

**Integration contract**:
- A tool that could not run, stopped partway, or whose DNS lookups failed is reported as "not run" with a stable reason code (translated per report language), never as a clean result.
- Each tool fits the existing discover → scan → enrich → rank → render pipeline.
- Allowlist enforcement runs before any network call.
- Findings produce the same shape as existing ones so they flow through rank + render unchanged.
- Both EN and DE reports regenerate from the same findings.

---

## Tier 2 — queued, decide after first real customer run

Widens the picture without going intrusive. Pick these up when we have calibration data from Tier 1 on at least one real client.

- **CT-log subdomain discovery** via `crt.sh` — maps what else of the client's is on the internet before we scan. Passive, no touch on the target.
- **Common exposed-path wordlist** — generalize the `.git/` catch: `/.env`, `/backup.sql`, `/wp-config.php.bak`, `/admin/`, `/.svn/`, `/server-status`, `/phpinfo.php`. Capped list, no fuzzing.

---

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
