# CAA records (RFC 8659)

Module: `nightwatch/checks/caa.py` · coverage key `caa`

**Tests:** whether the registrable domain restricts which certificate authorities may issue certificates for it.

**Does not test:** CAA on individual subdomains (CAA is inherited from the closest ancestor, so the domain's own set is what applies unless a subdomain overrides it); whether the listed CA matches the certificates actually in use; `accounturi`/`validationmethods` parameters.

**Request:** one DNS query through the DNS-over-HTTPS resolver the DNS-hygiene check already uses – stdlib only, passive for the client:

```
GET https://cloudflare-dns.com/dns-query?name=<domain>&type=CAA     (Accept: application/dns-json)
```

The task suggested a raw `socket`+`struct` query or `dig`; both are unnecessary because every DNS lookup in nightwatch already goes through DoH (`net.dns_strict`). Both the readable form (`0 issue "letsencrypt.org"`) and RFC 3597 generic form (`\# 22 00 05 …`) are parsed. A failed lookup (SERVFAIL, no answer) gives `error: dns_lookup_failed`, never "no CAA".

| Finding | Severity | When |
|---|---|---|
| `nw.caa_missing` | low | no CAA record at the domain |
| `nw.caa_no_issuance` | info | every `issue` tag is `";"` – no CA may issue (intended for mail-only domains) |

A CAA set naming any CA (e.g. only `letsencrypt.org`) is fine and produces no finding.

**Standards:** BSI CON.1 · ISO A.8.24 · NIST PR.PS-01.
