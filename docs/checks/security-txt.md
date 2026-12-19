# security.txt (RFC 9116)

Module: `nightwatch/checks/security_txt.py` · coverage key `security.txt`

**Tests:** whether each web host publishes a machine-readable vulnerability-reporting contact, and whether that file is usable (contact present, not expired, canonical location stated when served from several hosts).

**Does not test:** whether the contact address works or is monitored; PGP signatures; the content of the linked policy; hosts without a web endpoint.

**Requests (per web host, on the endpoint the exposed-path probe uses – HTTPS first):**

```
GET https://<host>/.well-known/security.txt      (≤ 8 KiB)
GET https://<host>/security.txt                  (≤ 8 KiB, only if the first had no valid file)
```

A file counts only if the answer is `200` with `Content-Type: text/plain` – a soft-404 HTML page is "missing". No answer on both paths → coverage row `error: unreachable` (never a silent pass).

| Finding | Severity | When |
|---|---|---|
| `nw.security_txt_missing` | medium | no valid file on a checked host (one finding listing all such hosts) |
| `nw.security_txt_expired` | medium | `Expires:` is in the past |
| `nw.security_txt_no_contact` | medium | no `Contact:` field |
| `nw.security_txt_no_canonical` | low | file served on more than one host and lacks `Canonical:` |

**Standards:** BSI DER.2.1 · ISO 27001:2022 A.8.8 · NIST CSF 2.0 ID.RA-08 (see [../standards-mapping.md](../standards-mapping.md)).
