"""Cookie attributes – evaluated on the `Set-Cookie` lines of the landing page `GET /`
that scan.scan_web already sends. No extra request.

Only cookie *names* and attributes reach the findings; values are never stored.
"""
from __future__ import annotations

import re

from ._common import finding

TOOL = "cookies"
# names that usually carry a login/session – HttpOnly is expected on these
SESSIONISH = ("session", "sess", "auth", "jwt", "token", "sid", "login", "remember", "phpsessid", "jsessionid",
              "asp.net_sessionid", "connect.sid", "laravel_session", "wordpress_logged_in", "csrf", "xsrf")
_SESSION_RE = re.compile("|".join(re.escape(s) for s in SESSIONISH), re.I)


def parse_set_cookie(line: str) -> tuple[str, dict[str, str]]:
    """`sid=x; Path=/; Secure; SameSite=Lax` -> ("sid", {"path": "/", "secure": "", "samesite": "Lax"})."""
    parts = [p.strip() for p in (line or "").split(";")]
    name = parts[0].split("=", 1)[0].strip() if parts else ""
    attrs = {}
    for p in parts[1:]:
        if not p:
            continue
        k, _, v = p.partition("=")
        attrs[k.strip().lower()] = v.strip()
    return name, attrs


def sessionish(name: str) -> bool:
    return bool(_SESSION_RE.search(name or ""))


def evaluate_cookies(set_cookies: list[str], https: bool) -> dict[str, list[str]]:
    """-> problem class -> cookie names. Classes: no_secure, no_httponly, no_samesite, samesite_none_insecure."""
    out: dict[str, list[str]] = {"no_secure": [], "no_httponly": [], "no_samesite": [], "samesite_none_insecure": []}
    for line in set_cookies or []:
        name, a = parse_set_cookie(line)
        if not name:
            continue
        secure = "secure" in a
        if https and not secure:
            out["no_secure"].append(name)
        if sessionish(name) and "httponly" not in a:
            out["no_httponly"].append(name)
        ss = a.get("samesite")
        if ss is None:
            out["no_samesite"].append(name)
        elif ss.lower() == "none" and not secure:
            out["samesite_none_insecure"].append(name)
    return {k: sorted(set(v)) for k, v in out.items() if v}


def cookie_findings(host: str, port: int, url: str, set_cookies: list[str], https: bool = True) -> list:
    probs = evaluate_cookies(set_cookies, https)
    asset = f"{host}:{port}"
    out = []
    test = f"`curl -sI {url} | grep -i '^set-cookie'`"
    if "no_secure" in probs:
        n = ", ".join(probs["no_secure"])
        out.append(finding(
            "nw.cookie_no_secure", "web", "medium", asset,
            de=dict(title="Cookies ohne `Secure`-Attribut auf einer HTTPS-Seite", evidence=f"GET {url} -> Set-Cookie ohne Secure: {n}",
                    why="Ohne `Secure` schickt der Browser das Cookie auch über unverschlüsselte Verbindungen mit, "
                        "wo es mitgelesen werden kann.",
                    fix_summary="Alle Cookies mit `Secure` setzen.",
                    fix_steps=[f"In der Anwendung bzw. im Webserver `Secure` für die Cookies {n} setzen.",
                               "Bei PHP: `session.cookie_secure = 1`; bei Frameworks die Cookie-Option `secure` aktivieren."],
                    verify=f"{test} zeigt bei jedem Cookie `Secure`."),
            en=dict(title="Cookies without the `Secure` attribute on an HTTPS site", evidence=f"GET {url} -> Set-Cookie without Secure: {n}",
                    why="Without `Secure` the browser also sends the cookie over unencrypted connections, where it can be read.",
                    fix_summary="Set every cookie with `Secure`.",
                    fix_steps=[f"Set `Secure` for the cookies {n} in the application or web server.",
                               "PHP: `session.cookie_secure = 1`; frameworks: enable the cookie option `secure`."],
                    verify=f"{test} shows `Secure` on every cookie.")))
    if "no_httponly" in probs:
        n = ", ".join(probs["no_httponly"])
        out.append(finding(
            "nw.cookie_no_httponly", "web", "medium", asset,
            de=dict(title="Sitzungs-Cookie ohne `HttpOnly`", evidence=f"GET {url} -> Set-Cookie ohne HttpOnly: {n}",
                    why="Ein Skript-Fehler auf der Seite (XSS) reicht, um das Anmelde-Cookie auszulesen und die Sitzung zu übernehmen.",
                    fix_summary="Sitzungs-/Anmelde-Cookies mit `HttpOnly` setzen.",
                    fix_steps=[f"`HttpOnly` für {n} setzen.", "Bei PHP: `session.cookie_httponly = 1`."],
                    verify=f"{test} zeigt bei {n} `HttpOnly`."),
            en=dict(title="Session cookie without `HttpOnly`", evidence=f"GET {url} -> Set-Cookie without HttpOnly: {n}",
                    why="One script flaw on the site (XSS) is enough to read the login cookie and take over the session.",
                    fix_summary="Set session/login cookies with `HttpOnly`.",
                    fix_steps=[f"Set `HttpOnly` for {n}.", "PHP: `session.cookie_httponly = 1`."],
                    verify=f"{test} shows `HttpOnly` on {n}.")))
    if "samesite_none_insecure" in probs:
        n = ", ".join(probs["samesite_none_insecure"])
        out.append(finding(
            "nw.cookie_samesite_none_insecure", "web", "medium", asset,
            de=dict(title="Cookie mit `SameSite=None` ohne `Secure`", evidence=f"GET {url} -> SameSite=None ohne Secure: {n}",
                    why="Das Cookie wird bei Anfragen fremder Seiten mitgeschickt und ist nicht auf HTTPS beschränkt; "
                        "aktuelle Browser verwerfen es deshalb ganz.",
                    fix_summary="`Secure` ergänzen oder `SameSite=Lax` verwenden.",
                    fix_steps=[f"Für {n} `Secure` setzen.", "Prüfen, ob `SameSite=None` wirklich nötig ist; sonst `Lax`."],
                    verify=f"{test} zeigt bei {n} `SameSite=None; Secure` oder `SameSite=Lax`."),
            en=dict(title="Cookie with `SameSite=None` but without `Secure`", evidence=f"GET {url} -> SameSite=None without Secure: {n}",
                    why="The cookie is sent along with requests from other sites and is not limited to HTTPS; "
                        "current browsers therefore drop it altogether.",
                    fix_summary="Add `Secure` or use `SameSite=Lax`.",
                    fix_steps=[f"Set `Secure` for {n}.", "Check whether `SameSite=None` is really needed; otherwise use `Lax`."],
                    verify=f"{test} shows `SameSite=None; Secure` or `SameSite=Lax` on {n}.")))
    if "no_samesite" in probs:
        n = ", ".join(probs["no_samesite"])
        out.append(finding(
            "nw.cookie_no_samesite", "web", "low", asset,
            de=dict(title="Cookies ohne `SameSite`-Attribut", evidence=f"GET {url} -> Set-Cookie ohne SameSite: {n}",
                    why="`SameSite` ist ein einfacher Schutz gegen untergeschobene Anfragen von fremden Seiten (CSRF).",
                    fix_summary="`SameSite=Lax` (oder `Strict`) ausdrücklich setzen.",
                    fix_steps=[f"`SameSite=Lax` für {n} setzen.", "Danach Anmeldung und Formulare einmal durchtesten."],
                    verify=f"{test} zeigt bei jedem Cookie `SameSite=`."),
            en=dict(title="Cookies without the `SameSite` attribute", evidence=f"GET {url} -> Set-Cookie without SameSite: {n}",
                    why="`SameSite` is a simple protection against forged requests from other sites (CSRF).",
                    fix_summary="Set `SameSite=Lax` (or `Strict`) explicitly.",
                    fix_steps=[f"Set `SameSite=Lax` for {n}.", "Test login and forms once afterwards."],
                    verify=f"{test} shows `SameSite=` on every cookie.")))
    return out
