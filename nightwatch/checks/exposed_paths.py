"""Tier 2 – common exposed-path probe (docs/tool-roadmap.md).

A fixed, short list of paths that should never be downloadable from a public
web server (repository metadata, .env, database dumps, config backups, status
pages). No fuzzing, no directory brute force, nothing outside this list.

Request budget per web endpoint (host:port):
  * 2 GETs (≤ 2 KiB) to random, surely-missing paths (baselines: how does this server
    answer for things that do not exist – one plain, one dot-prefixed, because
    many servers deny every dot-path),
  * per listed path: 1 HEAD; only if that answers 200 (or HEAD is not
    supported), 1 GET of at most 2 KiB to look at the content,
  * a hard cap of 34 (`rate.exposed_paths_max_requests` can only lower it) –
    when it is reached the probe stops and the report says so.
Every request goes through net.Prober (scope gate, rate limit, scanner UA).
Response bodies are inspected in memory and never stored.

Classification:
  200 + text/html for a file path (not a directory
        listing or status page)                     -> not found (catch-all / soft-404 page)
  200 + body byte-identical to the baseline body     -> not found (catch-all page)
  200 + content matches the path's signature        -> finding, confirmed
        (listings: "Index of /<dir>" title, or ≥ 2
         exact, quoted hrefs to entries of that dir)
  200 + content type matches the path's kind
        (not HTML, not what the server sends for
        missing paths)                              -> finding, likely
  200 + anything else (soft-404 / catch-all page)   -> not found
  401 / 403                                         -> "blocked (existence not confirmed)", low, likely
                                                       (skipped if the server answers 401/403 for the
                                                        matching missing-path baseline too)
  404, 410, 3xx                                     -> not found
  no answer, 429, 5xx                               -> unknown: counted as "without answer" in the
                                                       coverage row, never as "not found"
"""
from __future__ import annotations

import hashlib
import re
import secrets
from dataclasses import dataclass

from ..model import CONFIRMED, LIKELY, Finding, finding_id

OCTET = "application/octet-stream"


@dataclass(frozen=True)
class PathSpec:
    path: str
    severity: str
    signature: re.Pattern          # matched against the first 2 KiB of the body
    kinds: tuple[str, ...]          # content types that fit the path's kind
    de: str                         # label (German base text)
    en: str
    owner_de: str = "Webagentur / Entwickler"
    owner_en: str = "Web agency / developer"


_SQL = re.compile(rb"(?i)(--\s*(mysql|mariadb|postgresql)[^\n]*dump|create\s+table|insert\s+into|drop\s+table)")
_WPC = re.compile(rb"DB_(NAME|USER|PASSWORD|HOST)|<\?php")
# Directory-listing signatures (.git/, .svn/, .hg/, /admin/). A catch-all site answers every
# path with the same ordinary page, so loose matches are not enough (Reviewer iter-2 N1):
#  * the listing title must name exactly this directory: "<title>Index of /[sub/].git[/]</title>"
#    (case-insensitive, closing tag required – "/.git-tutorial" or "/.gitignore-docs" do not match), or
#  * the page links at least two *different* entries of the directory by exact, quoted href
#    (closing quote required; "store" or "storefront/" alone, one shared name, or a prefix never match).
_TITLE = r"(?i)<title>\s*index of\s+/(?:[^<]*/)?{d}/?\s*</title>"


def _listing(d: str, members: tuple[str, ...]) -> re.Pattern:
    """Title pattern; member hrefs are counted separately (see listing_members)."""
    return re.compile(_TITLE.format(d=d).encode())


def _hrefs(members: tuple[str, ...]) -> re.Pattern:
    alt = "|".join(re.escape(m) for m in members)
    return re.compile(rf"""(?i:href)\s*=\s*(["'])({alt})\1""".encode())


# entries that every such directory has, and that are unusual as ordinary link targets
_MEMBERS = {
    "/.git/": ("HEAD", "objects/", "refs/", "packed-refs", "ORIG_HEAD", "FETCH_HEAD", "logs/"),
    "/.svn/": ("entries", "wc.db", "pristine/", "format", "wc.db-journal"),
    "/.hg/": ("hgrc", "requires", "store/", "00changelog.i", "dirstate", "branch", "undo.desc"),
}
LISTING_MIN_MEMBERS = 2

PATHS: tuple[PathSpec, ...] = (
    PathSpec("/.git/", "high", _listing(r"\.git", _MEMBERS["/.git/"]),
             ("text/html",), "Git-Verzeichnis (Verzeichnisliste)", "Git directory (directory listing)"),
    # inherited from the pre-Tier-2 .git check: the most reliable sign of an exposed repository
    PathSpec("/.git/HEAD", "high", re.compile(rb"\Aref: refs/|\A[0-9a-f]{40}\s*\Z"),
             ("text/plain", OCTET), "Git-Repository (.git/HEAD)", "Git repository (.git/HEAD)"),
    PathSpec("/.git/config", "high", re.compile(rb"(?m)^\s*\[(core|remote|branch)"),
             ("text/plain", OCTET, "application/x-git"), "Git-Konfiguration (.git/config)", "Git configuration (.git/config)"),
    PathSpec("/.env", "high", re.compile(rb"(?m)^\s*(export\s+)?[A-Z][A-Z0-9_]{2,}\s*="),
             ("text/plain", OCTET), "Umgebungsdatei (.env)", "Environment file (.env)"),
    PathSpec("/backup.sql", "high", _SQL, ("application/sql", "application/x-sql", "text/x-sql", OCTET, "text/plain"),
             "Datenbank-Sicherung (backup.sql)", "Database backup (backup.sql)"),
    PathSpec("/backup.zip", "high", re.compile(rb"\APK\x03\x04"),
             ("application/zip", "application/x-zip-compressed", OCTET), "Sicherungsarchiv (backup.zip)", "Backup archive (backup.zip)"),
    PathSpec("/dump.sql", "high", _SQL, ("application/sql", "application/x-sql", "text/x-sql", OCTET, "text/plain"),
             "Datenbank-Dump (dump.sql)", "Database dump (dump.sql)"),
    PathSpec("/wp-config.php.bak", "high", _WPC, ("text/plain", OCTET, "application/x-trash", "application/x-php"),
             "WordPress-Konfigurationskopie (wp-config.php.bak)", "WordPress configuration copy (wp-config.php.bak)"),
    PathSpec("/wp-config.php~", "high", _WPC, ("text/plain", OCTET, "application/x-trash", "application/x-php"),
             "WordPress-Konfigurationskopie (wp-config.php~)", "WordPress configuration copy (wp-config.php~)"),
    # /admin/: a login page there is the separate web.admin_login check; this one only
    # flags an open directory listing.
    PathSpec("/admin/", "medium", _listing("admin", ()), (),
             "Verzeichnisliste des Admin-Bereichs (/admin/)", "Admin area directory listing (/admin/)",
             "Webhoster / Webagentur", "Web host / web agency"),
    PathSpec("/.svn/", "high", _listing(r"\.svn", _MEMBERS["/.svn/"]),
             ("text/html",), "Subversion-Verzeichnis (.svn)", "Subversion directory (.svn)"),
    PathSpec("/.hg/", "high", _listing(r"\.hg", _MEMBERS["/.hg/"]),
             ("text/html",), "Mercurial-Verzeichnis (.hg)", "Mercurial directory (.hg)"),
    # Signatures for the two status pages are anchored to the generated page structure
    # (title / first heading / line start), not to words a blog post could contain.
    PathSpec("/server-status", "medium",
             re.compile(rb"(?im)<h1>\s*Apache Server Status for|^Active connections:\s*\d|^Scoreboard:\s"),
             (), "Server-Statusseite (/server-status)", "Server status page (/server-status)",
             "Webhoster", "Web host"),
    PathSpec("/phpinfo.php", "medium", re.compile(rb"(?i)<title>[^<]*phpinfo\(\)\s*</title>|<h1 class=\"p\">PHP Version \d"),
             (), "PHP-Infoseite (phpinfo.php)", "PHP info page (phpinfo.php)"),
    PathSpec("/.DS_Store", "low", re.compile(rb"\A\x00\x00\x00\x01Bud1"), (OCTET,),
             "macOS-Ordnerdatei (.DS_Store)", "macOS folder file (.DS_Store)"),
    PathSpec("/web.config.bak", "high", re.compile(rb"(?i)<configuration|connectionString"),
             ("text/plain", OCTET, "text/xml", "application/xml"),
             "IIS-Konfigurationskopie (web.config.bak)", "IIS configuration copy (web.config.bak)"),
)

_MEMBER_RE = {path: _hrefs(m) for path, m in _MEMBERS.items()}

DEFAULT_MAX_REQUESTS = 2 + 2 * len(PATHS)  # two baselines + HEAD and GET per path = 34; hard ceiling
GET_BYTES = 2048

_WHY = {
    "high": ("Solche Dateien enthalten oft Passwörter, Datenbankinhalte oder den Quellcode der Seite.",
             "Such files often contain passwords, database contents or the site's source code."),
    "medium": ("Die Seite verrät Interna (Software-Versionen, Pfade, Besucher-Adressen), die Angriffe erleichtern.",
               "The page reveals internals (software versions, paths, visitor addresses) that make attacks easier."),
    "low": ("Die Datei verrät Datei- und Ordnernamen auf dem Server.",
            "The file reveals file and folder names on the server."),
}


def _ctype(headers: dict) -> str:
    return (headers.get("content-type") or "").split(";")[0].strip().lower()


def _size(head: dict | None, get: dict | None) -> str:
    for r in (get, head):
        if r and str(r["headers"].get("content-length", "")).isdigit():
            return f"{int(r['headers']['content-length'])} B"
    if get is not None:
        n = len(get.get("body") or b"")
        return f"{n} B" + ("+" if n >= GET_BYTES else "")
    return "?"


def html_allowed(spec: PathSpec) -> bool:
    """Only directory listings (.git/, .svn/, .hg/, /admin/) and the two status pages are HTML by nature.

    For every other path (files: .env, dumps, archives, config copies, …) an HTML body is
    a catch-all / soft-404 page and can never count as a match – not even a signature match.
    """
    return not spec.kinds or "text/html" in spec.kinds


def signature_match(spec: PathSpec, body: bytes) -> bool:
    if spec.signature.search(body):
        return True
    rx = _MEMBER_RE.get(spec.path)
    return rx is not None and len({m.group(2) for m in rx.finditer(body)}) >= LISTING_MIN_MEMBERS


def same_body(a: dict | None, b: dict | None) -> bool:
    """Byte-identical 200 bodies (first GET_BYTES): the server sends the same page for this path as for a
    surely-missing one, so whatever that page contains says nothing about this path."""
    if a is None or b is None or a.get("status") != 200 or b.get("status") != 200:
        return False
    ba, bb = a.get("body") or b"", b.get("body") or b""
    return bool(ba) and hashlib.sha256(ba).digest() == hashlib.sha256(bb).digest()


def unanswered(r: dict | None) -> bool:
    """No usable answer: no response at all, rate-limited (429) or a server error (5xx)."""
    return r is None or r["status"] == 429 or r["status"] >= 500


def classify(spec: PathSpec, head: dict | None, get: dict | None, baseline: dict | None) -> tuple[str, str | None]:
    """-> (outcome, confidence). outcome: "exposed" | "protected" | "absent". Pure; unit-tested.

    `baseline` is the server's answer (GET, first 2 KiB) for a surely-missing path of the same
    kind (a dotfile baseline for dot-paths). Without a usable baseline a 401/403 proves nothing;
    a 200 body identical to the baseline body is a catch-all page and never a finding.
    """
    r = get if get is not None else head
    if r is None:
        return "absent", None
    status = r["status"]
    if status in (401, 403):
        if baseline is None or baseline["status"] in (401, 403) or unanswered(baseline):
            return "absent", None  # the server says 401/403 for missing paths too (or we can't tell)
        return "protected", LIKELY
    if status != 200 or get is None:
        return "absent", None
    body = get.get("body") or b""
    if _ctype(get["headers"]) == "text/html" and not html_allowed(spec):
        return "absent", None  # catch-all / soft-404 page, whatever words it contains
    if same_body(get, baseline):
        return "absent", None  # catch-all: same page as for a path that surely does not exist
    if body and signature_match(spec, body):
        return "exposed", CONFIRMED
    ct = _ctype(get["headers"])
    base_ct = _ctype(baseline["headers"]) if baseline is not None and baseline["status"] == 200 else None
    if body and spec.kinds and ct in spec.kinds and ct != "text/html" and ct != base_ct:
        return "exposed", LIKELY
    return "absent", None


def _finding(spec: PathSpec, base: str, host: str, port: int, conf: str, status: int, size: str, ct: str) -> Finding:
    url = f"{base}{spec.path}"
    how_de = "Inhalt entspricht der erwarteten Datei" if conf == CONFIRMED else "Inhaltstyp passt zur Datei, Inhalt nicht eindeutig erkannt"
    how_en = "content matches the expected file" if conf == CONFIRMED else "content type fits the file, content not positively recognised"
    ev = f"GET {url} -> HTTP {status}, {size}, Content-Type: {ct or '–'}; {how_de} (Inhalt nicht gespeichert)."
    ev_en = f"GET {url} -> HTTP {status}, {size}, Content-Type: {ct or '–'}; {how_en} (content not stored)."
    why_de, why_en = _WHY[spec.severity]
    secret = spec.severity == "high"
    return Finding(
        check="web.exposed_path", area="web", severity=spec.severity, confidence=conf,
        title=f"{spec.de} ist öffentlich abrufbar", asset=f"{host}:{port}", evidence=ev, why=why_de,
        fix_summary=f"Zugriff auf {spec.path} sperren" + (" und enthaltene Zugangsdaten austauschen." if secret else "."),
        fix_steps=[f"Datei bzw. Verzeichnis {spec.path} vom Webserver entfernen oder per Konfiguration sperren.",
                   ("Alle darin enthaltenen Passwörter und Schlüssel als kompromittiert behandeln und ändern."
                    if secret else "Prüfen, ob die Seite bzw. Datei überhaupt öffentlich gebraucht wird."),
                   "Deployment so umstellen, dass solche Dateien nicht mehr auf den Server gelangen."],
        owner_hint=spec.owner_de,
        verify=f"`curl -s -o /dev/null -w '%{{http_code}}' {url}` liefert 403 oder 404.",
        i18n={"en": dict(
            title=f"{spec.en} is publicly downloadable", evidence=ev_en, why=why_en,
            fix_summary=f"Block access to {spec.path}" + (" and replace any credentials it contains." if secret else "."),
            fix_steps=[f"Remove the file or directory {spec.path} from the web server, or block it in the configuration.",
                       ("Treat every password and key in it as compromised and change them."
                        if secret else "Check whether the page or file needs to be public at all."),
                       "Change the deployment so such files no longer reach the server."],
            owner_hint=spec.owner_en,
            verify=f"`curl -s -o /dev/null -w '%{{http_code}}' {url}` returns 403 or 404.")},
        id=_id(host, port, spec.path),
    )


def _id(host: str, port: int, path: str) -> str:
    return finding_id("web.exposed_path", f"{host}:{port}", path)


def _protected_finding(paths: list[tuple[str, int]], base: str, host: str, port: int) -> Finding:
    lst = ", ".join(f"{p} ({s})" for p, s in paths)
    return Finding(
        check="web.exposed_path_protected", area="web", severity="low", confidence=LIKELY,
        title="Sensible Pfade gesperrt (Existenz nicht bestätigt)", asset=f"{host}:{port}",
        evidence=(f"HEAD {base}<Pfad> -> {lst}. Abfragen auf sicher nicht vorhandene Pfade (normal und mit Punkt am Anfang) "
                  "lieferten keinen 401/403."),
        why=("Der Server sperrt genau diese Pfade. Das deutet darauf hin, dass die Dateien vorhanden sind (nicht bestätigt: "
             "auch eine gezielte Sperrregel kann so antworten); ein Fehler in der Sperre würde sie freigeben."),
        fix_summary="Prüfen, ob die Dateien auf dem Webserver überhaupt gebraucht werden, und sie sonst entfernen.",
        fix_steps=["Für jeden genannten Pfad prüfen, ob die Datei bzw. das Verzeichnis auf dem Server liegt.",
                   "Nicht benötigte Dateien entfernen statt sie nur zu sperren.",
                   "Die Sperrregel im Webserver beibehalten."],
        owner_hint="Webagentur / Webhoster",
        verify=f"`curl -sI {base}{paths[0][0]}` liefert 404 (oder weiterhin 403, wenn die Datei bewusst bleibt).",
        i18n={"en": dict(
            title="Sensitive paths blocked (existence not confirmed)",
            evidence=(f"HEAD {base}<path> -> {lst}. Requests for paths that surely do not exist (plain and dot-prefixed) "
                      "did not get 401/403."),
            why=("The server blocks exactly these paths. That suggests the files exist (not confirmed: a targeted blocking "
                 "rule answers the same way); one mistake in the block would expose them."),
            fix_summary="Check whether the files are needed on the web server at all and remove them otherwise.",
            fix_steps=["For each listed path, check whether the file or directory exists on the server.",
                       "Remove files that are not needed instead of only blocking them.",
                       "Keep the blocking rule in the web server."],
            owner_hint="Web agency / web host",
            verify=f"`curl -sI {base}{paths[0][0]}` returns 404 (or still 403 if the file stays on purpose).")},
        # explicit id: the default id hashes the title, so rewording it would show a false "closed"
        id=finding_id("web.exposed_path_protected", f"{host}:{port}"),
    )


def probe_exposed_paths(p, host: str, scheme: str, port: int,
                        max_requests: int = DEFAULT_MAX_REQUESTS) -> tuple[list[Finding], dict]:
    """Run the fixed path list against one web endpoint. -> (findings, coverage row).

    Coverage row keys: target, tool, requests, and then either
      findings (+ paths = paths with a usable answer, unanswered = paths without one,
                + capped when the request cap stopped the list), or
      error: "connect_failed" (no answer at all) | "paths_unanswered" (every listed path
             went unanswered, was rate-limited (429) or got a 5xx – nothing was checked).
    A path without a usable answer is never counted as "not found".
    `max_requests` can only lower DEFAULT_MAX_REQUESTS, never raise it.
    """
    max_requests = min(int(max_requests), DEFAULT_MAX_REQUESTS)
    base = f"{scheme}://{host}" + ("" if port in (80, 443) else f":{port}")
    status: dict = {"target": f"{host}:{port}", "tool": "exposed-paths"}
    sent = 0

    def req(kind: str, url: str):
        nonlocal sent
        sent += 1
        return p.http_head(url) if kind == "HEAD" else p.http_get(url, max_bytes=GET_BYTES)

    token = secrets.token_hex(6)
    # baselines are GETs (≤ 2 KiB) so a catch-all body can be compared byte for byte (N1);
    # same request count as the former HEADs
    baseline = req("GET", f"{base}/nightwatch-{token}-404")
    # many servers/WAFs deny every dot-path (nginx `location ~ /\.`); a dot-path 403 only
    # means something if a surely-missing dot-path does not get it too
    dot_baseline = req("GET", f"{base}/.nightwatch-{token}") if sent < max_requests else None
    findings: list[Finding] = []
    protected: list[tuple[str, int]] = []
    answered = baseline is not None or dot_baseline is not None
    checked = missed = 0
    capped = False
    for spec in PATHS:
        if sent >= max_requests:
            capped = True
            break
        head = req("HEAD", base + spec.path)
        answered |= head is not None
        get = None
        wants_get = head is not None and head["status"] in (200, 405, 501)  # 405/501: HEAD not supported
        if wants_get:
            if sent >= max_requests:
                capped = True
                break
            get = req("GET", base + spec.path)
            answered |= get is not None
        if unanswered(get if wants_get else head):
            missed += 1  # no answer / 429 / 5xx: unknown, not "absent"
            continue
        checked += 1
        outcome, conf = classify(spec, head, get, dot_baseline if spec.path.startswith("/.") else baseline)
        if outcome == "exposed":
            r = get
            findings.append(_finding(spec, base, host, port, conf, r["status"], _size(head, get), _ctype(r["headers"])))
        elif outcome == "protected":
            protected.append((spec.path, (get or head)["status"]))
    if protected:
        findings.append(_protected_finding(protected, base, host, port))
    status["requests"] = sent
    if not answered:
        return [], {**status, "error": "connect_failed"}
    if missed and not checked:
        return [], {**status, "error": "paths_unanswered", "unanswered": missed}
    status.update(findings=len(findings), paths=checked, unanswered=missed)
    if capped:
        status["capped"] = max_requests
    return findings, status
