"""Stage 2 – light, non-intrusive scan of discovered assets.

Only TCP connects, reading what a service volunteers on connect, TLS
handshakes, a handful of harmless GET requests, the Tier 1 tools in
nightwatch/checks (testssl.sh, ssh-audit, header probe, DNS hygiene) and the
Tier 2 exposed-path probe (fixed list of 16 paths, capped per host). No payloads, no logins,
no brute force, no fuzzing. Every probe goes through net.Prober (scope gate,
rate limit, scanner user agent).
"""
from __future__ import annotations

import re
import ssl
import sys
from datetime import UTC, datetime
from pathlib import Path

from .checks.caa import run_caa
from .checks.cookies import cookie_findings
from .checks.cors import run_cors
from .checks.dns_hygiene import DohResolver, check_dns, mail_findings
from .checks.exposed_paths import DEFAULT_MAX_REQUESTS as EXPOSED_MAX
from .checks.exposed_paths import probe_exposed_paths
from .checks.headers import header_findings
from .checks.hsts_preload import run_hsts_preload
from .checks.mixed_content import LANDING_BYTES, mixed_content_findings
from .checks.mta_sts import run_mta_sts
from .checks.security_txt import run_security_txt
from .checks.ssh import PINNED as SSH_AUDIT_PINNED
from .checks.ssh import run_ssh_audit
from .checks.tls import run_testssl, testssl_version
from .config import Config, Consent, NotAllowed, ip_probe_allowed
from .model import CONFIRMED, Finding
from .net import Prober

ROOT = Path(__file__).resolve().parent.parent

# port -> (service label, remote-access/database?, owner hint) – German base text
PORTS = {
    21: ("FTP", True, "Server-/Hosting-Admin"),
    22: ("SSH", True, "Server-Admin"),
    23: ("Telnet", True, "Netzwerk-/Firewall-Admin"),
    80: ("HTTP", False, "Webhoster"),
    443: ("HTTPS", False, "Webhoster"),
    445: ("SMB (Windows-Dateifreigabe)", True, "Firewall-Admin"),
    1433: ("Microsoft SQL Server", True, "Datenbank-/Firewall-Admin"),
    3306: ("MySQL/MariaDB", True, "Datenbank-/Firewall-Admin"),
    3389: ("RDP (Windows-Remotedesktop)", True, "Firewall-Admin"),
    5432: ("PostgreSQL", True, "Datenbank-/Firewall-Admin"),
    5900: ("VNC (Fernsteuerung)", True, "Firewall-Admin"),
    6379: ("Redis", True, "Datenbank-/Firewall-Admin"),
    8080: ("HTTP (alternativ)", False, "Webhoster"),
    8443: ("HTTPS (alternativ)", False, "Webhoster"),
    9200: ("Elasticsearch", True, "Datenbank-/Firewall-Admin"),
    10443: ("VPN-/Firewall-Portal", True, "Firewall-Admin"),
    27017: ("MongoDB", True, "Datenbank-/Firewall-Admin"),
}
# English label / owner hint per port (same order as PORTS)
PORTS_EN = {
    21: ("FTP", "Server/hosting admin"), 22: ("SSH", "Server admin"), 23: ("Telnet", "Network/firewall admin"),
    80: ("HTTP", "Web host"), 443: ("HTTPS", "Web host"), 445: ("SMB (Windows file sharing)", "Firewall admin"),
    1433: ("Microsoft SQL Server", "Database/firewall admin"), 3306: ("MySQL/MariaDB", "Database/firewall admin"),
    3389: ("RDP (Windows Remote Desktop)", "Firewall admin"), 5432: ("PostgreSQL", "Database/firewall admin"),
    5900: ("VNC (remote control)", "Firewall admin"), 6379: ("Redis", "Database/firewall admin"),
    8080: ("HTTP (alternate)", "Web host"), 8443: ("HTTPS (alternate)", "Web host"),
    9200: ("Elasticsearch", "Database/firewall admin"), 10443: ("VPN/firewall portal", "Firewall admin"),
    27017: ("MongoDB", "Database/firewall admin"),
}
BANNER_PORTS = {21, 22, 25}
ADMIN_PATHS = ("/wp-login.php", "/administrator/", "/phpmyadmin/", "/admin/")


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")


def _remote_finding(host, port, label, owner, banner, product):
    conf = CONFIRMED
    now = _now()
    ev = f"{now}: TCP-Verbindung zu {host}:{port} aus dem Internet erfolgreich."
    ev_en = f"{now}: TCP connection to {host}:{port} from the internet succeeded."
    if banner:
        ev += f" Dienst meldet sich mit: {banner[:120]!r}"
        ev_en += f" Service greeting: {banner[:120]!r}"
    label_en, owner_en = PORTS_EN.get(port, (label, owner))
    return Finding(
        check="ports.remote_access", area="services", severity="high", remote_access=True,
        title=f"{label} ist aus dem Internet erreichbar",
        asset=f"{host}:{port}", evidence=ev, confidence=conf, product=product,
        why="Fernzugänge und Datenbanken gehören zu den häufigsten Einstiegspunkten bei Angriffen auf kleine Firmen.",
        fix_summary=f"{label} nur über VPN oder für feste Absender-IP-Adressen freigeben.",
        fix_steps=[
            f"Prüfen, ob {label} auf {host} von außen überhaupt gebraucht wird.",
            f"Falls nicht: Port {port} in der Firewall bzw. beim Hoster für eingehende Verbindungen schließen.",
            "Falls doch: Zugriff auf VPN oder eine feste Liste von Absender-IP-Adressen beschränken.",
            "Zugangsdaten prüfen und Mehr-Faktor-Anmeldung aktivieren, wo möglich.",
        ],
        owner_hint=owner,
        verify=f"Von einem externen Anschluss (z. B. Mobilfunk): `nc -vz -w 3 {host} {port}` muss fehlschlagen.",
        i18n={"en": dict(
            title=f"{label_en} is reachable from the internet", evidence=ev_en,
            why="Remote access and databases are among the most common entry points in attacks on small companies.",
            fix_summary=f"Allow {label_en} only via VPN or from fixed source IP addresses.",
            fix_steps=[f"Check whether {label_en} on {host} needs to be reachable from outside at all.",
                       f"If not: close port {port} for inbound connections in the firewall or at the hosting provider.",
                       "If it does: restrict access to the VPN or a fixed list of source IP addresses.",
                       "Review the credentials and turn on multi-factor sign-in where possible."],
            owner_hint=owner_en,
            verify=f"From an outside connection (e.g. mobile data): `nc -vz -w 3 {host} {port}` must fail.")},
    )


def _parse_product(port: int, banner: str) -> str | None:
    m = re.search(r"SSH-2\.0-OpenSSH_([0-9.p]+)", banner)
    if m:
        return f"openssh {m.group(1)}"
    m = re.search(r"(ProFTPD|vsFTPd|Pure-FTPd|FileZilla Server)[ /]?([0-9][0-9a-z.]*)", banner, re.I)
    if m:
        return f"{m.group(1).lower()} {m.group(2)}"
    m = re.search(r"(Postfix|Exim|Microsoft ESMTP MAIL Service)[ /]?([0-9][0-9.]*)?", banner, re.I)
    if m and m.group(2):
        return f"{m.group(1).lower()} {m.group(2)}"
    return None


def _server_product(server: str) -> str | None:
    m = re.match(r"(Apache|nginx|Microsoft-IIS|lighttpd|LiteSpeed)/([0-9][0-9.]*)", server or "", re.I)
    return f"{m.group(1).lower()} {m.group(2)}" if m else None


def scan_ports(p: Prober, host: str, ip: str) -> list[dict]:
    open_ = []
    for port in list(PORTS) + [25]:
        if p.tcp_open(host, port, ip):
            b = p.banner(host, port, ip) if port in BANNER_PORTS else ""
            open_.append({"port": port, "banner": b})
    return open_


def scan_web(p: Prober, host: str, scheme: str, port: int) -> tuple[list[Finding], dict]:
    base = f"{scheme}://{host}" + ("" if port in (80, 443) else f":{port}")
    out: list[Finding] = []
    r = p.http_get(base + "/", max_bytes=LANDING_BYTES if scheme == "https" else 4096)
    if r is None:
        return out, {}
    hdr = r["headers"]
    info = {"url": base + "/", "status": r["status"], "server": hdr.get("server", ""),
            "hsts": hdr.get("strict-transport-security")}
    cookies = list(r.get("set_cookies") or [])
    # Only a 2xx response actually serves page content. Error pages (e.g. 502 from a
    # dead upstream) and redirects are not evidence for these two findings.
    serves_content = 200 <= r["status"] < 300

    if scheme == "http":
        if serves_content:
            out.append(Finding(
                check="web.no_https_redirect", area="web", severity="medium", confidence=CONFIRMED,
                title="Webseite wird unverschlüsselt ausgeliefert", asset=f"{host}:{port}",
                evidence=f"GET {base}/ -> HTTP {r['status']} mit Seiteninhalt, keine Weiterleitung auf https://",
                why="Ohne Verschlüsselung können Daten unterwegs mitgelesen oder verändert werden.",
                fix_summary="Alle HTTP-Aufrufe dauerhaft (301) auf HTTPS weiterleiten.",
                fix_steps=["Im Webserver bzw. Hosting-Panel eine permanente Weiterleitung von http:// auf https:// einrichten.",
                           "Danach HSTS-Header setzen (siehe Sicherheits-Header)."],
                owner_hint="Webhoster", verify=f"`curl -sI {base}/` zeigt `301` und `Location: https://…`.",
                i18n={"en": dict(
                    title="Website is served unencrypted",
                    evidence=f"GET {base}/ -> HTTP {r['status']} with page content, no redirect to https://",
                    why="Without encryption, data can be read or changed on the way.",
                    fix_summary="Permanently redirect (301) all HTTP requests to HTTPS.",
                    fix_steps=["Set up a permanent redirect from http:// to https:// in the web server or hosting panel.",
                               "Then set the HSTS header (see security headers)."],
                    owner_hint="Web host", verify=f"`curl -sI {base}/` shows `301` and `Location: https://…`.")}))
        return out, info

    if serves_content:
        out += header_findings(host, port, base + "/", r["status"], hdr)
        mixed = mixed_content_findings(host, port, base + "/", r.get("body") or b"")
        out += mixed
        info["mixed_content"] = {"target": f"{host}:{port}", "tool": "mixed-content", "findings": len(mixed),
                                 "truncated": len(r.get("body") or b"") >= LANDING_BYTES}
    # CORS: one extra GET with a probe Origin per HTTPS endpoint that answered
    f, info["cors"] = run_cors(p, host, port, base + "/")
    out += f

    prod = _server_product(hdr.get("server", "")) or _server_product(hdr.get("x-powered-by", ""))
    if prod:
        info["product"] = prod

    for path in ADMIN_PATHS:
        rr = p.http_get(base + path, max_bytes=2048)
        if rr and rr["status"] == 200 and re.search(rb"(?i)<input[^>]+type=.?password", rr["body"]):
            out.append(Finding(
                check="web.admin_login", area="web", severity="medium", confidence=CONFIRMED,
                title="Admin-Anmeldeseite ist öffentlich erreichbar", asset=f"{host}:{port}",
                evidence=f"GET {base}{path} -> HTTP 200 mit Passwortfeld.",
                why="Öffentliche Admin-Logins werden automatisiert mit gestohlenen Passwörtern angegriffen.",
                fix_summary="Admin-Bereich auf bekannte IP-Adressen beschränken oder zusätzlich absichern.",
                fix_steps=[f"Zugriff auf {path} per Webserver-Regel auf Büro-/VPN-IP-Adressen beschränken.",
                           "Mehr-Faktor-Anmeldung für alle Admin-Konten aktivieren.",
                           "Begrenzung fehlgeschlagener Anmeldeversuche aktivieren."],
                owner_hint="Webagentur / Webhoster",
                verify=f"Von einer fremden IP: `curl -s -o /dev/null -w '%{{http_code}}' {base}{path}` liefert 403.",
                i18n={"en": dict(
                    title="Admin login page is publicly reachable",
                    evidence=f"GET {base}{path} -> HTTP 200 with a password field.",
                    why="Public admin logins are attacked automatically with stolen passwords.",
                    fix_summary="Restrict the admin area to known IP addresses or add extra protection.",
                    fix_steps=[f"Restrict access to {path} to office/VPN IP addresses with a web server rule.",
                               "Turn on multi-factor sign-in for all admin accounts.",
                               "Turn on a limit for failed login attempts."],
                    owner_hint="Web agency / web host",
                    verify=f"From an outside IP: `curl -s -o /dev/null -w '%{{http_code}}' {base}{path}` returns 403.")}))
            cookies += list(rr.get("set_cookies") or [])
            break
    ck = cookie_findings(host, port, base + "/", cookies, https=True)
    out += ck
    info["cookies"] = {"target": f"{host}:{port}", "tool": "cookies", "findings": len(ck), "cookies": len(cookies)}
    return out, info


def scan_tls(p: Prober, host: str, ip: str, port: int) -> tuple[list[Finding], dict]:
    t = p.tls_cert(host, port, ip)
    out: list[Finding] = []
    asset = f"{host}:{port}"
    if t.get("valid") is False:
        out.append(Finding(
            check="tls.invalid_cert", area="certificates", severity="medium", confidence=CONFIRMED,
            title="Ungültiges TLS-Zertifikat", asset=asset,
            evidence=f"TLS-Handshake mit {asset}: {t.get('error')}",
            why="Browser zeigen eine Warnung; Nutzer gewöhnen sich daran und übersehen echte Angriffe.",
            fix_summary="Gültiges Zertifikat für genau diesen Hostnamen einspielen (z. B. Let's Encrypt).",
            fix_steps=["Zertifikat für den Hostnamen ausstellen lassen (inkl. aller benötigten Namen).",
                       "Zertifikat samt Zwischenzertifikaten im Webserver hinterlegen.",
                       "Automatische Verlängerung einrichten."],
            owner_hint="Webhoster", verify=f"`openssl s_client -connect {asset} -servername {host} </dev/null` zeigt `Verify return code: 0 (ok)`.",
            i18n={"en": dict(
                title="Invalid TLS certificate", evidence=f"TLS handshake with {asset}: {t.get('error')}",
                why="Browsers show a warning; users get used to it and miss real attacks.",
                fix_summary="Install a valid certificate for exactly this host name (e.g. Let's Encrypt).",
                fix_steps=["Have a certificate issued for the host name (including all names needed).",
                           "Install the certificate with its intermediate certificates in the web server.",
                           "Set up automatic renewal."],
                owner_hint="Web host",
                verify=f"`openssl s_client -connect {asset} -servername {host} </dev/null` shows `Verify return code: 0 (ok)`.")}))
    cert = t.get("cert") or {}
    if cert.get("notAfter"):
        exp = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), UTC)
        days = (exp - datetime.now(UTC)).days
        t["days_left"] = days
        if days < 21:
            out.append(Finding(
                check="tls.expiring", area="certificates", severity="medium" if days >= 0 else "high",
                confidence=CONFIRMED, title=f"TLS-Zertifikat läuft in {days} Tagen ab" if days >= 0 else "TLS-Zertifikat ist abgelaufen",
                asset=asset, evidence=f"Zertifikat gültig bis {exp:%Y-%m-%d} (notAfter={cert['notAfter']}).",
                why="Nach Ablauf ist die Seite für Besucher nicht mehr ohne Warnung erreichbar.",
                fix_summary="Zertifikat verlängern und automatische Verlängerung prüfen.",
                fix_steps=["Zertifikat erneuern.", "Prüfen, warum die automatische Verlängerung nicht gegriffen hat."],
                owner_hint="Webhoster", verify=f"`echo | openssl s_client -connect {asset} -servername {host} 2>/dev/null | openssl x509 -noout -enddate` zeigt ein Datum > 30 Tage.",
                i18n={"en": dict(
                    title=f"TLS certificate expires in {days} days" if days >= 0 else "TLS certificate has expired",
                    evidence=f"Certificate valid until {exp:%Y-%m-%d} (notAfter={cert['notAfter']}).",
                    why="Once it expires, visitors can no longer reach the site without a warning.",
                    fix_summary="Renew the certificate and check the automatic renewal.",
                    fix_steps=["Renew the certificate.", "Find out why the automatic renewal did not run."],
                    owner_hint="Web host",
                    verify=f"`echo | openssl s_client -connect {asset} -servername {host} 2>/dev/null | openssl x509 -noout -enddate` shows a date more than 30 days ahead.")}))
    t.pop("cert", None)
    return out, t


def scan_mail(cfg: Config | None, disc: dict) -> list[Finding]:
    """SPF/DMARC from the records discovery already fetched (no extra lookups)."""
    dn = disc.get("dns", {})
    return mail_findings(disc["domain"], dn.get("mx", []), dn.get("txt", []), dn.get("dmarc", []))


def path_cap(cfg: Config) -> int:
    """Exposed-path request cap per host: the config can only lower the hard cap, never raise it."""
    return min(int(cfg.rate.get("exposed_paths_max_requests", EXPOSED_MAX)), EXPOSED_MAX)


def scan(cfg: Config, consent: Consent, disc: dict, resolver=None) -> dict:
    p = Prober(cfg, consent)
    findings: list[Finding] = []
    services: list[dict] = []
    seen_ip: dict[str, list[dict]] = {}
    skipped: list[dict] = []
    coverage: dict[str, list[dict]] = {"testssl.sh": [], "ssh-audit": [], "headers": [], "dns": [],
                                       "exposed-paths": [], "security.txt": [], "hsts-preload": [], "caa": [],
                                       "cookies": [], "cors": [], "mixed-content": [], "mta-sts": []}
    sectxt_endpoints: dict[str, str] = {}
    apex_hsts: str | None = None
    sf = (disc.get("sources") or {}).get("subfinder_status")
    if sf:
        coverage["subfinder"] = [sf]
    for h in disc["hosts"]:
        host = h["host"]
        ips = [x for x in (h.get("a") or []) + (h.get("aaaa") or []) if ip_probe_allowed(consent, x)]
        if not ips:
            if h.get("a") or h.get("aaaa"):
                skipped.append({"host": host, "ips": (h.get("a") or []) + (h.get("aaaa") or [])})
            continue
        ip = ips[0]
        if ip not in seen_ip:  # port scan (and SSH audit) once per IP
            seen_ip[ip] = scan_ports(p, host, ip)
            for o in seen_ip[ip]:
                port = o["port"]
                label, remote, owner = PORTS.get(port, ("SMTP", False, "Mail-Admin"))
                prod = _parse_product(port, o["banner"])
                services.append({"host": host, "ip": ip, "port": port, "service": label,
                                 "banner": o["banner"][:200], "product": prod, "owner_hint": owner,
                                 "owner_hint_en": PORTS_EN.get(port, (label, "Mail admin"))[1]})
                if remote:
                    findings.append(_remote_finding(host, port, label, owner, o["banner"], prod))
                if port == 22 or o["banner"].startswith("SSH-"):
                    f, st = run_ssh_audit(p, host, ip, port)
                    findings += f
                    coverage["ssh-audit"].append(st)
        open_ports = {o["port"] for o in seen_ip[ip]}
        web_ok: dict[int, str] = {}
        for port, scheme in ((80, "http"), (443, "https"), (8080, "http"), (8443, "https")):
            if port in open_ports:
                f, info = scan_web(p, host, scheme, port)
                findings += f
                if info:
                    web_ok[port] = scheme
                if scheme == "https":
                    for k in ("cookies", "cors", "mixed-content"):
                        row = info.get(k.replace("-", "_"))
                        if row:
                            coverage[k].append(row)
                    if host == consent.domain and port == 443 and info.get("hsts"):
                        apex_hsts = info["hsts"]
                    coverage["headers"].append({"target": f"{host}:{port}", "tool": "headers",
                                                "findings": sum(x.check.startswith("web.headers") for x in f)}
                                               if 200 <= info.get("status", 0) < 300 else
                                               {"target": f"{host}:{port}", "tool": "headers",
                                                "skipped": f"HTTP {info['status']}" if info else "no response"})
                if info.get("product"):
                    services.append({"host": host, "ip": ip, "port": port, "service": "Webserver",
                                     "owner_hint": "Webhoster", "owner_hint_en": "Web host",
                                     "banner": info.get("server", ""), "product": info["product"]})
        # Tier 2 exposed-path probe: once per host, on its first answering web endpoint
        # (HTTPS preferred), so the request budget is per host, not per port.
        for port in (443, 8443, 80, 8080):
            if port in web_ok:
                f, st = probe_exposed_paths(p, host, web_ok[port], port, path_cap(cfg))
                findings += f
                coverage["exposed-paths"].append(st)
                sectxt_endpoints[host] = f"{web_ok[port]}://{host}" + ("" if port in (80, 443) else f":{port}")
                break
        for port in (443, 8443):
            if port in open_ports:
                f, _ = scan_tls(p, host, ip, port)
                findings += f
                f, st = run_testssl(p, cfg, host, ip, port)
                findings += f
                coverage["testssl.sh"].append(st)
    resolver = resolver or DohResolver(cfg.user_agent)
    f, st = check_dns(consent, disc, resolver)
    findings += f
    coverage["dns"].append(st)
    findings += depth_checks(cfg, consent, disc, p, resolver, sectxt_endpoints, apex_hsts, coverage)
    # de-duplicate by id
    uniq = {f.id: f for f in findings}
    tools = {"testssl.sh": testssl_version() if any("error" not in c for c in coverage["testssl.sh"]) else None,
             "ssh-audit": SSH_AUDIT_PINNED if any("error" not in c for c in coverage["ssh-audit"]) else None}
    return {"findings": list(uniq.values()), "services": services, "probes": p.count,
            "skipped_private": skipped, "tools": tools, "coverage": coverage, "requests_log": p.log}


def depth_checks(cfg: Config, consent: Consent, disc: dict, p: Prober, resolver, sectxt_endpoints: dict[str, str],
                 apex_hsts: str | None, coverage: dict) -> list[Finding]:
    """Domain-level depth checks (BEN-57): security.txt, HSTS preload, CAA, MTA-STS/TLS-RPT.
    Per-endpoint ones (cookies, CORS, mixed content) run inside scan_web.

    A crash in one check becomes `error: internal_error` on its coverage row (never a silent pass,
    never a failed run). NotAllowed always propagates: the scope gate is not an error to swallow.
    """
    out: list[Finding] = []
    domain = consent.domain
    mx = (disc.get("dns") or {}).get("mx") or []
    jobs = [
        ("security.txt", lambda: run_security_txt(p, domain, sectxt_endpoints) if sectxt_endpoints else ([], [])),
        ("hsts-preload", lambda: run_hsts_preload(cfg.paths.get("cache_dir", "cache"), cfg.user_agent, domain, apex_hsts)),
        ("caa", lambda: run_caa(resolver, domain)),
        ("mta-sts", lambda: run_mta_sts(p, resolver, domain, mx)),
    ]
    for tool, job in jobs:
        try:
            f, st = job()
        except NotAllowed:
            raise
        except Exception as e:  # noqa: BLE001 - reported on the coverage row, see docstring
            print(f"nightwatch: internal error in {tool} check: {e!r}", file=sys.stderr)
            f, st = [], {"target": domain, "tool": tool, "error": "internal_error"}
        out += f
        coverage[tool] += st if isinstance(st, list) else [st]
    return out
