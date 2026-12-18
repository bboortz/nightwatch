# MTA-STS (RFC 8461) and TLS-RPT (RFC 8460)

Module: `nightwatch/checks/mta_sts.py` · coverage key `mta-sts`

**Tests:** for domains that receive mail (MX records found in discovery): whether MTA-STS forces sending servers to use TLS, and whether TLS failure reports are requested.

**Does not test:** whether the `mx:` lines of the policy match the real MX hosts; `max_age`; DANE/TLSA; the MX servers' TLS itself.

**Requests:**

```
GET https://cloudflare-dns.com/dns-query?name=_mta-sts.<domain>&type=TXT      (third party, passive)
GET https://cloudflare-dns.com/dns-query?name=_smtp._tls.<domain>&type=TXT    (third party, passive)
GET https://mta-sts.<domain>/.well-known/mta-sts.txt                          (client, ≤ 8 KiB)
```

The policy file is fetched only if the `_mta-sts` TXT record exists, and only if `mta-sts.<domain>` passes `host_in_scope` – an excluded host gives `error: not_allowlisted` and is not contacted. No MX → coverage line "not applicable". Failed DNS → `error: dns_lookup_failed`.

| Finding | Severity | When |
|---|---|---|
| `nw.mta_sts_missing` | low | MX present, but no `v=STSv1` TXT, or the policy file is unreachable/invalid |
| `nw.mta_sts_not_enforced` | info | policy `mode: testing` or `mode: none` |
| `nw.tls_rpt_missing` | low | MX present, no `v=TLSRPTv1` TXT at `_smtp._tls.<domain>` |

**Standards:** BSI APP.5.3, CON.1 · ISO A.5.14, A.8.24 · NIST PR.DS-02 (TLS-RPT: DE.CM-01).
