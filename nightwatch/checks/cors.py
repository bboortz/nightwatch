"""CORS misconfiguration – does the server trust any origin *with* credentials?

Request: exactly one extra `GET /` per HTTPS endpoint, with
`Origin: https://nightwatch-probe.invalid` (`.invalid` is reserved by RFC 2606, so it can
never be a real site). Body is not read. Through net.Prober (scope gate, rate limit).

Finding only when the response echoes that origin in Access-Control-Allow-Origin AND
sets Access-Control-Allow-Credentials: true – then any website a logged-in visitor opens
could read their data from this server.
"""
from __future__ import annotations

from ._common import finding, status

PROBE_ORIGIN = "https://nightwatch-probe.invalid"
TOOL = "cors"


def evaluate_cors(headers: dict[str, str], origin: str = PROBE_ORIGIN) -> str | None:
    """-> "reflected_credentials", "reflected" or None."""
    h = {k.lower(): v for k, v in (headers or {}).items()}
    acao = h.get("access-control-allow-origin", "").strip()
    if acao.rstrip("/").lower() != origin.lower():
        return None
    return "reflected_credentials" if h.get("access-control-allow-credentials", "").strip().lower() == "true" else "reflected"


def run_cors(prober, host: str, port: int, url: str) -> tuple[list, dict]:
    target = f"{host}:{port}"
    r = prober.http_get(url, max_bytes=0, headers={"Origin": PROBE_ORIGIN})
    if r is None:
        return [], status(TOOL, target, error="unreachable", requests=1)
    res = evaluate_cors(r["headers"])
    if res != "reflected_credentials":
        return [], status(TOOL, target, 0, requests=1, reflected=res == "reflected")
    acao = r["headers"].get("access-control-allow-origin")
    ev = (f"GET {url} mit `Origin: {PROBE_ORIGIN}` -> HTTP {r['status']}, "
          f"Access-Control-Allow-Origin: {acao}, Access-Control-Allow-Credentials: true")
    ev_en = (f"GET {url} with `Origin: {PROBE_ORIGIN}` -> HTTP {r['status']}, "
             f"Access-Control-Allow-Origin: {acao}, Access-Control-Allow-Credentials: true")
    check = f"`curl -sI -H 'Origin: https://evil.example' {url}`"
    f = finding(
        "nw.cors_reflected_credentials", "web", "high", target,
        de=dict(title="CORS: Server vertraut jeder fremden Webseite samt Anmeldung",
                evidence=ev,
                why="Jede beliebige Webseite, die ein angemeldeter Nutzer öffnet, kann in seinem Namen Daten von "
                    "diesem Server lesen.",
                fix_summary="Nur feste, bekannte Origins erlauben – den Origin-Header nie ungeprüft zurückspiegeln.",
                fix_steps=["In der Anwendung/dem Webserver eine feste Liste erlaubter Origins hinterlegen.",
                           "`Access-Control-Allow-Credentials: true` nur für diese Origins senden.",
                           "Prüfen, ob CORS mit Anmeldedaten überhaupt nötig ist; sonst abschalten."],
                verify=f"{check} zeigt keinen `Access-Control-Allow-Origin: https://evil.example`."),
        en=dict(title="CORS: server trusts any other website, including logins",
                evidence=ev_en,
                why="Any website a logged-in user opens can read data from this server in the user's name.",
                fix_summary="Allow only fixed, known origins – never echo the Origin header back unchecked.",
                fix_steps=["Configure a fixed list of allowed origins in the application or web server.",
                           "Send `Access-Control-Allow-Credentials: true` only for those origins.",
                           "Check whether CORS with credentials is needed at all; otherwise turn it off."],
                verify=f"{check} shows no `Access-Control-Allow-Origin: https://evil.example`."))
    return [f], status(TOOL, target, 1, requests=1)
