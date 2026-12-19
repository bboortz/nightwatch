# Standards mapping – BSI IT-Grundschutz, ISO/IEC 27001:2022 Annex A, NIST CSF 2.0

Every finding class (`Finding.check`, e.g. `web.exposed_path`, `nw.caa_missing`) has an entry in
[`nightwatch/standards.json`](../nightwatch/standards.json). The report shows the short references in the
"Standard" column (full names as tooltip) and explains the three standards in an appendix; the CSV export
carries them pipe-separated. `tests/test_depth.py::StandardsTest` fails the build if a finding class in the
source has no entry, or an entry uses a reference that is not in the `_catalog`.

> **Note on ids.** The task text called the keys "finding ids". In nightwatch the per-finding `id` is a
> 12-hex hash (check + asset + title, so reruns can match findings); the stable *class* is `check`. The mapping
> is therefore keyed by `check`. New classes from this wave are namespaced `nw.<check>`; existing classes keep
> their ids (`web.*`, `tls.*`, …) so earlier run files and SARIF rule ids stay comparable.

## Sources

| Framework | Document | Used for |
|---|---|---|
| BSI IT-Grundschutz | *IT-Grundschutz-Kompendium, Edition 2023*, Bundesamt für Sicherheit in der Informationstechnik – <https://www.bsi.bund.de/dok/it-grundschutz-kompendium> | module ids and German titles |
| ISO/IEC 27001 | *ISO/IEC 27001:2022 Information security, cybersecurity and privacy protection – ISMS – Requirements*, Annex A (control titles identical to ISO/IEC 27002:2022 clauses 5–8) – <https://www.iso.org/standard/27001> | control ids and titles |
| NIST CSF | *The NIST Cybersecurity Framework (CSF) 2.0*, NIST CSWP 29, 26 Feb 2024 – <https://doi.org/10.6028/NIST.CSWP.29> | subcategory ids and outcome text |

Edition 2023 is the latest edition of the Kompendium that nightwatch maps against; BSI is reworking IT-Grundschutz
(announced successor "IT-Grundschutz++"), so the BSI column should be re-checked when that is published.

## Rules used

1. **Fewer but defensible.** Each finding gets the one to three references a technician or auditor would
   recognise immediately – not every control that could be argued.
2. **BSI at module level** (e.g. `APP.3.2 Webserver`), not requirement level (`APP.3.2.A11`). Requirement numbers
   move between editions; the module is stable and is what an SMB's ISMS documentation lists. Requirement-level
   mapping is left to the auditor.
3. **ISO = Annex A control the fix implements**, e.g. TLS findings → A.8.24 *Use of cryptography*,
   outdated software → A.8.8 *Management of technical vulnerabilities*.
4. **NIST CSF = the outcome the finding violates**, e.g. data in transit → PR.DS-02, exposed management
   ports → PR.IR-01, missing vulnerability-disclosure channel → ID.RA-08.
5. The mapping says which requirement a finding touches. It is not a compliance statement – the report says so.

## Mapping table

| Finding class | BSI IT-Grundschutz | ISO 27001:2022 Annex A | NIST CSF 2.0 | Rationale |
|---|---|---|---|---|
| `ports.remote_access` | NET.3.2 Firewall, OPS.1.2.5 Fernwartung | A.8.20 Networks security | PR.IR-01 | management/database port open to the internet |
| `ssh.outdated` | OPS.1.1.3 Patch- und Änderungsmanagement, SYS.1.3 Server unter Linux und Unix | A.8.8 | ID.RA-01, PR.PS-02 | unmaintained software |
| `ssh.weak_algorithms` | CON.1 Kryptokonzept, SYS.1.3 | A.8.24 | PR.DS-02 | weak crypto in transit |
| `tls.cert_quality`, `tls.expiring`, `tls.invalid_cert`, `tls.old_protocols`, `tls.weak_ciphers` | CON.1, APP.3.2 Webserver | A.8.24 | PR.DS-02 | transport encryption |
| `vuln.banner_cve` | OPS.1.1.3 | A.8.8 | ID.RA-01, PR.PS-02 | known vulnerable version |
| `web.admin_login` | APP.3.1 Webanwendungen und Webservices, ORP.4 Identitäts- und Berechtigungsmanagement | A.8.5 Secure authentication | PR.AA-03, PR.IR-01 | public login surface |
| `web.exposed_path` (and legacy `web.sensitive_file`) | APP.3.2, APP.3.1 | A.8.9 Configuration management, A.8.12 Data leakage prevention | PR.DS-01, PR.PS-01 | files at rest leak through misconfiguration |
| `web.exposed_path_protected` | APP.3.2 | A.8.9 | PR.PS-01 | configuration hygiene |
| `web.headers`, `web.headers_weak` | APP.3.1, CON.10 Entwicklung von Webanwendungen | A.8.9, A.8.26 Application security requirements | PR.PS-01 | browser-side hardening |
| `web.no_https_redirect` | APP.3.2, CON.1 | A.8.24 | PR.DS-02 | unencrypted transport |
| `mail.spf_*`, `mail.dmarc_*`, `mail.dkim_not_found` | APP.5.3 Allgemeiner E-Mail-Client und -Server | A.5.14 Information transfer, A.8.21 Security of network services | PR.PS-01 | mail sender authentication is configuration |
| `dns.dangling_cname` | APP.3.6 DNS-Server | A.5.9 Inventory of information and other associated assets, A.8.9 | ID.AM-02, PR.PS-01 | stale inventory entry → takeover |
| `nw.security_txt_*` | DER.2.1 Behandlung von Sicherheitsvorfällen | A.8.8 (27002:2022 §8.8 guidance covers external vulnerability reporting) | ID.RA-08 | vulnerability-disclosure channel |
| `nw.hsts_not_preloaded` | APP.3.2, CON.1 | A.8.24 | PR.DS-02 | first-visit downgrade |
| `nw.caa_missing`, `nw.caa_no_issuance` | CON.1 | A.8.24 | PR.PS-01 | certificate issuance policy |
| `nw.cookie_no_secure`, `nw.cookie_samesite_none_insecure` | APP.3.1, CON.10 | A.8.26 | PR.DS-02 | session token in transit |
| `nw.cookie_no_httponly`, `nw.cookie_no_samesite` | APP.3.1, CON.10 | A.8.26 | PR.PS-06 | secure development defaults |
| `nw.cors_reflected_credentials` | APP.3.1, CON.10 | A.8.26 | PR.PS-06 | application access-control logic |
| `nw.mixed_content_active`, `nw.mixed_content_passive` | APP.3.1, CON.10 | A.8.24, A.8.26 | PR.DS-02 | unencrypted sub-resources |
| `nw.mta_sts_missing`, `nw.mta_sts_not_enforced` | APP.5.3, CON.1 | A.5.14, A.8.24 | PR.DS-02 | mail transport encryption |
| `nw.tls_rpt_missing` | APP.5.3 | A.5.14 | DE.CM-01 | monitoring of mail TLS failures |

## Review status

The mapping was written by the Nightwatch engineer against the documents above. It has **not** yet been reviewed
by an ISO 27001 lead auditor or a BSI-certified consultant. Before it is used in client-facing sales material,
have one of them spot-check it.
