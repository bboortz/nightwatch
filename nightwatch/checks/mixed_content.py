"""Mixed content on the HTTPS landing page – parses the HTML of the `GET /` that
scan.scan_web already sends (body capped at LANDING_BYTES). No extra request.

Active mixed content (script, iframe, stylesheet, form target) loaded over http://
lets anyone on the network path take over the page; passive (images, media) leaks
what is viewed and can be swapped. Only sub-resources count – ordinary <a href> links
to http:// sites are not mixed content.
"""
from __future__ import annotations

from html.parser import HTMLParser

from ._common import finding

TOOL = "mixed-content"
LANDING_BYTES = 512 * 1024
ACTIVE = {"script": "src", "iframe": "src", "frame": "src", "embed": "src", "object": "data", "form": "action"}
PASSIVE = {"img": "src", "video": "src", "audio": "src", "source": "src", "track": "src"}


class _Collector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.active: list[str] = []
        self.passive: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        tag = tag.lower()
        if tag == "link":
            rel = a.get("rel", "").lower().split()
            if "stylesheet" in rel or ("preload" in rel and a.get("as", "").lower() in ("script", "style")):
                self._add(self.active, a.get("href"))
            elif "icon" in rel:
                self._add(self.passive, a.get("href"))
            return
        if tag in ACTIVE:
            self._add(self.active, a.get(ACTIVE[tag]))
        elif tag in PASSIVE:
            self._add(self.passive, a.get(PASSIVE[tag]))
            if a.get("poster"):
                self._add(self.passive, a.get("poster"))

    handle_startendtag = handle_starttag

    @staticmethod
    def _add(bucket: list[str], url: str | None):
        u = (url or "").strip()
        if u.lower().startswith("http://") and u not in bucket:
            bucket.append(u)


def find_mixed(html: bytes | str) -> tuple[list[str], list[str]]:
    """-> (active http:// URLs, passive http:// URLs) in document order, de-duplicated."""
    text = html.decode("utf-8", "replace") if isinstance(html, bytes) else (html or "")
    c = _Collector()
    try:
        c.feed(text)
        c.close()
    except Exception:  # malformed markup must never stop the scan; keep what was parsed
        pass
    return c.active, c.passive


def _list(urls: list[str], n: int = 5) -> str:
    return ", ".join(urls[:n]) + (f" (+{len(urls) - n})" if len(urls) > n else "")


def mixed_content_findings(host: str, port: int, url: str, body: bytes) -> list:
    active, passive = find_mixed(body)
    asset = f"{host}:{port}"
    out = []
    devtools_de = "Seite im Browser öffnen, Entwicklerwerkzeuge (F12) -> Konsole: keine Meldung „Mixed Content“."
    devtools_en = "Open the page in a browser, developer tools (F12) -> console: no \"Mixed Content\" message."
    if active:
        out.append(finding(
            "nw.mixed_content_active", "web", "high", asset,
            de=dict(title="HTTPS-Seite lädt Skripte/Styles/Formulare über unverschlüsseltes HTTP",
                    evidence=f"GET {url}: {len(active)} aktive http://-Einbindung(en): {_list(active)}",
                    why="Wer die Verbindung mitlesen kann (WLAN, Provider), kann diese Teile austauschen und damit die "
                        "ganze Seite übernehmen – die HTTPS-Verschlüsselung ist ausgehebelt.",
                    fix_summary="Alle eingebundenen Skripte, Styles, iframes und Formularziele auf https:// umstellen.",
                    fix_steps=["Die genannten URLs im Seiten-Template bzw. CMS auf `https://` ändern.",
                               "Prüfen, ob die Fremdquellen HTTPS anbieten; sonst Dateien selbst hosten.",
                               "Optional CSP `upgrade-insecure-requests` setzen."],
                    verify=devtools_de),
            en=dict(title="HTTPS page loads scripts/styles/forms over unencrypted HTTP",
                    evidence=f"GET {url}: {len(active)} active http:// reference(s): {_list(active)}",
                    why="Anyone who can see the connection (Wi-Fi, provider) can swap these parts and take over the whole "
                        "page – HTTPS no longer protects it.",
                    fix_summary="Switch every embedded script, stylesheet, iframe and form target to https://.",
                    fix_steps=["Change the listed URLs to `https://` in the page template or CMS.",
                               "Check whether the third-party sources offer HTTPS; otherwise host the files yourself.",
                               "Optionally set the CSP `upgrade-insecure-requests`."],
                    verify=devtools_en)))
    if passive:
        out.append(finding(
            "nw.mixed_content_passive", "web", "medium", asset,
            de=dict(title="HTTPS-Seite lädt Bilder/Medien über unverschlüsseltes HTTP",
                    evidence=f"GET {url}: {len(passive)} passive http://-Einbindung(en): {_list(passive)}",
                    why="Mitlesende sehen, welche Inhalte aufgerufen werden, und können Bilder austauschen; "
                        "Browser zeigen die Seite als „nicht vollständig sicher“.",
                    fix_summary="Bilder und Medien über https:// einbinden.",
                    fix_steps=["Die genannten URLs auf `https://` ändern (z. B. Suchen/Ersetzen in der CMS-Datenbank).",
                               "Optional CSP `upgrade-insecure-requests` setzen."],
                    verify=devtools_de),
            en=dict(title="HTTPS page loads images/media over unencrypted HTTP",
                    evidence=f"GET {url}: {len(passive)} passive http:// reference(s): {_list(passive)}",
                    why="Eavesdroppers see which content is viewed and can swap images; browsers mark the page "
                        "as \"not fully secure\".",
                    fix_summary="Embed images and media via https://.",
                    fix_steps=["Change the listed URLs to `https://` (e.g. search/replace in the CMS database).",
                               "Optionally set the CSP `upgrade-insecure-requests`."],
                    verify=devtools_en)))
    return out
