# HSTS preload status

Module: `nightwatch/checks/hsts_preload.py` · coverage key `hsts-preload`

**Tests:** whether the consented (registrable) domain – or a parent entry with `include_subdomains` – is on Chromium's HSTS preload list, which Chrome, Edge, Firefox and Safari build on.

**Does not test:** preload *eligibility* (hstspreload.org's own checks such as the redirect chain); subdomains individually; pending submissions.

**Requests:** none to the client. The `Strict-Transport-Security` header comes from the `GET https://<domain>/` the header probe already sends. The list itself is a third-party download, cached for 30 days:

```
GET https://chromium.googlesource.com/chromium/src/+/main/net/http/transport_security_state_static.json?format=TEXT
    -> cache/hsts_preload.json  (name -> include_subdomains, force-https entries only)
```

The task named the `source.chromium.org` viewer URL; that page is HTML for humans, so the raw file is fetched from googlesource instead (`?format=TEXT` = base64). If the download fails, a stale cache is used; with no cache at all the coverage row says `error: unreachable`.

| Result | Output |
|---|---|
| domain serves HSTS but is not preloaded | finding `nw.hsts_not_preloaded` (low) |
| domain is preloaded | coverage line "domain is on the preload list" (good state, no finding) |
| no HSTS header on the main domain | coverage line only – the missing header is already reported by `web.headers` |

**Standards:** BSI APP.3.2, CON.1 · ISO A.8.24 · NIST PR.DS-02.
