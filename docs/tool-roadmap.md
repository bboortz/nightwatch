# Nightwatch — scanner tool roadmap

This document records the agreed tool additions for the Nightwatch prototype, grouped in tiers by confidence and risk. Tier 1 is approved for implementation now (2026-12-13). Later tiers are documented so we don't lose context; they are not implementation commitments.

Guiding principle: every tool must be **non-intrusive by default**, **allowlist-enforced**, and shaped like the kind of finding an SMB actually gets bitten by. We trade breadth for signal.

---

## Tier 1 — approved for implementation (current task)

Clear value, non-intrusive, and exactly the shape of thing SMBs get bitten by.

| Tool | What it checks | Why |
| --- | --- | --- |
| **testssl.sh** | TLS/HTTPS: weak ciphers, deprecated TLS versions, expired/misissued certs, missing HSTS | SSL misconfig is a top finding in real SMB audits; default-mode runs are non-destructive |
| **ssh-audit** | SSH: weak kex/MACs/host keys, outdated OpenSSH, bad algorithm selection | Would have added algorithm-level context to the existing `trx.benni.tech:22` finding instead of just the CVE match |
| **Security headers probe** | HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy | Trivial to add (curl HEAD), catches real exposures |
| **DNS hygiene** | SPF, DMARC, DKIM, dangling CNAMEs | Email spoofability is a top-5 SMB issue; purely passive DNS lookups |

**Integration contract**:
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
