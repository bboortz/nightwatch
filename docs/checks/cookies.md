# Cookie attributes

Module: `nightwatch/checks/cookies.py` · coverage key `cookies`

**Tests:** the `Secure`, `HttpOnly` and `SameSite` attributes of every `Set-Cookie` line on the HTTPS pages the web scan already fetches (`GET /` and, if found, the admin login page).

**Does not test:** cookies set by JavaScript; cookies only set after login or on other pages; cookie lifetime, `Domain`/`Path` scope, or `__Host-`/`__Secure-` prefixes. Cookie **values are never stored** – findings name cookies only, and the request log hashes any `Set-Cookie` value.

**Requests:** none extra. `net.Prober` now keeps every `Set-Cookie` header line (`set_cookies`) instead of only the last one.

Session-like names (contain `session`, `sess`, `auth`, `jwt`, `token`, `sid`, `login`, `remember`, `phpsessid`, `jsessionid`, `asp.net_sessionid`, `connect.sid`, `laravel_session`, `wordpress_logged_in`, `csrf`, `xsrf` – `cookies.SESSIONISH`) are expected to be `HttpOnly`.

| Finding | Severity | When |
|---|---|---|
| `nw.cookie_no_secure` | medium | cookie without `Secure` on HTTPS |
| `nw.cookie_no_httponly` | medium | session-like cookie without `HttpOnly` |
| `nw.cookie_samesite_none_insecure` | medium | `SameSite=None` without `Secure` |
| `nw.cookie_no_samesite` | low | no `SameSite` attribute |

One finding per class and endpoint, listing the affected cookie names.

**Standards:** BSI APP.3.1, CON.10 · ISO A.8.26 · NIST PR.DS-02 (Secure-related) / PR.PS-06 (HttpOnly, SameSite).
