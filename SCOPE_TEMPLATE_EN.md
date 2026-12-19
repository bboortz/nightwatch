# Consent and scope – external, non-intrusive security check (Exposure Check)

> **DRAFT – not reviewed by a lawyer.** Have it checked before the first use with a third party.
> The German version ([`SCOPE_TEMPLATE_DE.md`](SCOPE_TEMPLATE_DE.md)) is authoritative. This English version is for information only.

**Client / authorising party**

| | |
| --- | --- |
| Company | ______________________________________ |
| Address | ______________________________________ |
| Person granting consent (name, role) – `granted_by` | ______________________________________ |
| Technical contact (name, phone, email) – `contact` | ______________________________________ |

**Tester**

| | |
| --- | --- |
| Name / company | ______________________________________ |
| Contact during the check | ______________________________________ |
| Scanner identifier (user agent) | `nightwatch-exposure-check/0.1 (+non-intrusive exposure scan; contact: <contact address>)` |

## 1. Scope (exhaustive)

Only the following domains, their publicly discoverable subdomains and the IP ranges named here are checked:

| Domain – `domain` | Excluded subdomains – `exclude_hosts` (e.g. shops run by a provider) |
| --- | --- |
| ______________________ | ______________________________________ |
| ______________________ | ______________________________________ |
| ______________________ | ______________________________________ |

Additional IP addresses / ranges (own or explicitly rented only) – `ip_ranges`: ______________________________________

The client confirms that they are entitled to authorise checks of these domains and IP ranges, or that they have obtained the consent of the operator (e.g. web host, cloud provider). Private and internal address ranges are only checked if they are listed here.

## 2. Methodology (non-intrusive)

The check only sees what is already publicly reachable. Subdomains are first collected passively from public sources (certificate transparency logs, DNS over HTTPS, passive subdomain directories). Then the scanner connects to selected TCP ports and reads the service identifier (banner) the service sends on its own. It performs TLS handshakes to check certificates and protocol versions, sends a few plain HTTP GET requests per host (security headers, cookies, CORS, security.txt, MTA-STS) and requests a fixed list of 16 files that are often published by accident (e.g. `.git`, `.env`, backups). That is at most about 40 requests per host, throttled to at most 2 requests per second. Detected versions are compared with public vulnerability databases (NVD, CISA KEV, FIRST EPSS); such matches are only labelled "likely". Every request sent is logged and listed in the report.

**Explicitly excluded:** exploitation of vulnerabilities, login attempts, password guessing or brute force, fuzzing, load or denial-of-service tests, access to internal networks, changes to data or systems.

## 3. Period

This consent is valid from __________ to __________ (or, for monthly recurring checks, until revoked). It can be revoked at any time by a simple email; running checks are stopped immediately.

## 4. Handling of results (GDPR)

Results are treated as confidential, stored only locally in Germany and handed only to the client (or the IT provider the client names). Personal data that comes up during research (e.g. names, email addresses) is not stored separately. All stored results are deleted on request. Retention without a deletion request: ______ months.

## 5. Note

An external check only shows what is visible from outside at the time of the check. "No findings" does not mean "secure". Liability for undetected vulnerabilities is excluded as far as the law permits.

## 6. Signatures

| | Client | Tester (countersignature) |
| --- | --- | --- |
| Place, date – `granted_on` | ______________________ | ______________________ |
| Name in block letters | ______________________ | ______________________ |
| Signature | ______________________ | ______________________ |

---

**For the tester – transfer into the allowlist** (`config/local.toml`, format see [`scope.yml`](scope.yml)):

| Field | Value |
| --- | --- |
| `domain` | one entry per domain from section 1 |
| `granted_by` | person granting consent, role |
| `granted_on` | date of signature (YYYY-MM-DD) |
| `contact` | technical contact |
| `reference` | where this signed document is filed, e.g. "Consent company X of DD.MM.YYYY, filed at …" |
| `ip_ranges` | from section 1 |
| `exclude_hosts` | from section 1 |
