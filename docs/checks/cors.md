# CORS misconfiguration

Module: `nightwatch/checks/cors.py` · coverage key `cors`

**Tests:** whether an HTTPS endpoint reflects an arbitrary `Origin` back in `Access-Control-Allow-Origin` **and** allows credentials – then any website a logged-in visitor opens can read their data.

**Does not test:** API paths other than `/`; preflight (`OPTIONS`) behaviour; `null` origin; subdomain-suffix tricks; wildcard `*` (browsers refuse `*` with credentials, so it is not exploitable this way).

**Request:** exactly one extra request per HTTPS endpoint that answered, through `net.Prober` (scope gate + `[rate]` limit), body not read:

```
GET https://<host>[:port]/
Origin: https://nightwatch-probe.invalid
```

`.invalid` is reserved (RFC 2606), so the origin can never belong to a real site. No answer → `error: unreachable`.

| Finding | Severity | When |
|---|---|---|
| `nw.cors_reflected_credentials` | high | `Access-Control-Allow-Origin: https://nightwatch-probe.invalid` and `Access-Control-Allow-Credentials: true` |

Reflection without credentials is recorded on the coverage row (`reflected: true`) but is not a finding.

**Standards:** BSI APP.3.1, CON.10 · ISO A.8.26 · NIST PR.PS-06.
