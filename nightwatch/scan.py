"""Stage 2 – light, non-intrusive scan of discovered assets.

Only TCP connects, reading what a service volunteers on connect, TLS
handshakes and a handful of harmless GET requests. No payloads, no logins,
no brute force, no fuzzing. Every probe goes through net.Prober (scope gate,
rate limit, scanner user agent).
"""
from __future__ import annotations

import re
import shutil
import ssl
import subprocess
import tempfile
import json
from datetime import datetime, timezone
from pathlib import Path

from .config import Config, Consent, ip_probe_allowed
from .model import CONFIRMED, LIKELY, Finding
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
SEC_HEADERS = {
    "strict-transport-security": "erzwingt HTTPS im Browser (HSTS)",
    "content-security-policy": "begrenzt, welche Skripte die Seite laden darf",
    "x-content-type-options": "verhindert falsche Interpretation von Dateitypen",
    "x-frame-options": "verhindert Einbettung der Seite in fremde Seiten (Clickjacking)",
}
SEC_HEADERS_EN = {
    "strict-transport-security": "forces HTTPS in the browser (HSTS)",
    "content-security-policy": "limits which scripts the page may load",
    "x-content-type-options": "stops browsers from misreading file types",
    "x-frame-options": "stops other sites from embedding the page (clickjacking)",
}
SENSITIVE_PATHS = {
    "/.git/HEAD": (re.compile(rb"^ref: refs/"), "Git-Repository"),
    "/.env": (re.compile(rb"(?m)^[A-Z_]{3,}=\S"), "Umgebungsdatei (.env)"),
}
SENSITIVE_EN = {"/.git/HEAD": "Git repository", "/.env": "Environment file (.env)"}
ADMIN_PATHS = ("/wp-login.php", "/administrator/", "/phpmyadmin/", "/admin/")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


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
    r = p.http_get(base + "/")
    if r is None:
        return out, {}
    hdr = r["headers"]
    info = {"url": base + "/", "status": r["status"], "server": hdr.get("server", "")}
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

    missing = [h for h in SEC_HEADERS if h not in hdr] if serves_content else []
    if missing:
        out.append(Finding(
            check="web.headers", area="web", severity="low", confidence=CONFIRMED,
            title="Sicherheits-Header der Webseite fehlen", asset=f"{host}:{port}",
            evidence=f"GET {base}/ -> HTTP {r['status']}; fehlend: {', '.join(missing)}",
            why="Diese Header sind ein günstiger Zusatzschutz gegen häufige Browser-Angriffe.",
            fix_summary="Fehlende Sicherheits-Header im Webserver ergänzen.",
            fix_steps=[f"Header `{h}` setzen – {SEC_HEADERS[h]}." for h in missing]
                      + ["Seite danach einmal komplett durchklicken, da eine zu strenge Content-Security-Policy Funktionen blockieren kann."],
            owner_hint="Webhoster / Webagentur",
            verify=f"`curl -sI {base}/` listet die Header {', '.join(missing)}.",
            i18n={"en": dict(
                title="Website security headers are missing",
                evidence=f"GET {base}/ -> HTTP {r['status']}; missing: {', '.join(missing)}",
                why="These headers are a cheap extra layer of protection against common browser attacks.",
                fix_summary="Add the missing security headers in the web server.",
                fix_steps=[f"Set header `{h}` – {SEC_HEADERS_EN[h]}." for h in missing]
                          + ["Click through the whole site afterwards; a too-strict Content-Security-Policy can block features."],
                owner_hint="Web host / web agency",
                verify=f"`curl -sI {base}/` lists the headers {', '.join(missing)}.")}))

    prod = _server_product(hdr.get("server", "")) or _server_product(hdr.get("x-powered-by", ""))
    if prod:
        info["product"] = prod

    for path, (rx, label) in SENSITIVE_PATHS.items():
        rr = p.http_get(base + path, max_bytes=512)
        if rr and rr["status"] == 200 and rx.search(rr["body"]):
            out.append(Finding(
                check="web.sensitive_file", area="web", severity="high", confidence=CONFIRMED,
                title=f"{label} ist öffentlich abrufbar", asset=f"{host}:{port}",
                evidence=f"GET {base}{path} -> HTTP 200, Inhalt entspricht einer {label} (Inhalt nicht gespeichert).",
                why="Solche Dateien enthalten oft Passwörter, Schlüssel oder den Quellcode der Seite.",
                fix_summary=f"Zugriff auf {path} sperren und enthaltene Zugangsdaten austauschen.",
                fix_steps=[f"Datei bzw. Verzeichnis {path} vom Webserver entfernen oder per Konfiguration sperren.",
                           "Alle darin enthaltenen Passwörter und Schlüssel als kompromittiert behandeln und ändern.",
                           "Deployment so umstellen, dass solche Dateien nicht mehr auf den Server gelangen."],
                owner_hint="Webagentur / Entwickler",
                verify=f"`curl -s -o /dev/null -w '%{{http_code}}' {base}{path}` liefert 403 oder 404.",
                i18n={"en": dict(
                    title=f"{SENSITIVE_EN[path]} is publicly downloadable",
                    evidence=f"GET {base}{path} -> HTTP 200, content matches a {SENSITIVE_EN[path].lower()} (content not stored).",
                    why="Such files often contain passwords, keys or the site's source code.",
                    fix_summary=f"Block access to {path} and replace any credentials it contains.",
                    fix_steps=[f"Remove the file or directory {path} from the web server, or block it in the configuration.",
                               "Treat every password and key in it as compromised and change them.",
                               "Change the deployment so such files no longer reach the server."],
                    owner_hint="Web agency / developer",
                    verify=f"`curl -s -o /dev/null -w '%{{http_code}}' {base}{path}` returns 403 or 404.")}))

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
            break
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
        exp = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
        days = (exp - datetime.now(timezone.utc)).days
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


def _testssl_bin() -> str | None:
    local = ROOT / ".tools" / "testssl" / "testssl.sh"
    return str(local) if local.exists() else shutil.which("testssl.sh")


def testssl_protocols(cfg: Config, consent: Consent, host: str) -> tuple[list[Finding], str | None]:
    """Run testssl.sh protocol check only (-p): a few TLS handshakes, nothing intrusive."""
    exe = _testssl_bin()
    if not exe or not cfg.scanner.get("use_testssl", True):
        return [], None
    from .config import host_in_scope
    if not host_in_scope(consent, host):
        return [], None
    with tempfile.TemporaryDirectory() as d:
        jf = Path(d) / "t.json"
        try:
            subprocess.run(["bash", exe, "--quiet", "--warnings", "off", "-p", "--connect-timeout", "5",
                            "--openssl-timeout", "5", "--user-agent", cfg.user_agent, "--jsonfile", str(jf),
                            f"{host}:443"], capture_output=True, text=True, timeout=240)
            rows = json.loads(jf.read_text()) if jf.exists() else []
        except Exception:
            return [], "3.2.5"
    old = [r["id"] for r in rows if r.get("id") in ("SSLv2", "SSLv3", "TLS1", "TLS1_1")
           and str(r.get("finding", "")).startswith("offered")]
    if not old:
        return [], "3.2.5"
    names = ", ".join(o.replace("TLS1_1", "TLS 1.1").replace("TLS1", "TLS 1.0") for o in old)
    return [Finding(
        check="tls.old_protocols", area="certificates", severity="medium", confidence=CONFIRMED,
        title="Veraltete Verschlüsselungsprotokolle aktiv", asset=f"{host}:443",
        evidence=f"testssl.sh -p: angeboten: {names}",
        why="Diese Protokollversionen gelten als unsicher und werden von aktuellen Browsern nicht mehr genutzt.",
        fix_summary="Nur noch TLS 1.2 und TLS 1.3 zulassen.",
        fix_steps=[f"In der Webserver-/Load-Balancer-Konfiguration {names} deaktivieren.",
                   "Nur TLS 1.2 und TLS 1.3 erlauben.", "Webserver neu laden."],
        owner_hint="Webhoster", verify=f"`openssl s_client -connect {host}:443 -tls1_1 </dev/null` schlägt fehl.",
        i18n={"en": dict(
            title="Outdated encryption protocols enabled", evidence=f"testssl.sh -p: offered: {names}",
            why="These protocol versions are considered insecure and current browsers no longer use them.",
            fix_summary="Allow only TLS 1.2 and TLS 1.3.",
            fix_steps=[f"Disable {names} in the web server / load balancer configuration.",
                       "Allow only TLS 1.2 and TLS 1.3.", "Reload the web server."],
            owner_hint="Web host", verify=f"`openssl s_client -connect {host}:443 -tls1_1 </dev/null` fails.")})], "3.2.5"


OWNER_MAIL_EN = "Mail admin / DNS manager"


def scan_mail(cfg: Config, disc: dict) -> list[Finding]:
    d = disc["domain"]
    dn = disc.get("dns", {})
    out: list[Finding] = []
    if not dn.get("mx"):
        return out
    spf = [t for t in dn.get("txt", []) if t.lower().startswith("v=spf1")]
    dmarc = [t for t in dn.get("dmarc", []) if t.lower().startswith("v=dmarc1")]
    common = dict(area="mail", confidence=CONFIRMED, owner_hint="Mail-Admin / DNS-Verwalter", asset=d)
    if not spf:
        out.append(Finding(check="mail.spf_missing", severity="medium", title="Kein SPF-Eintrag für die Domain",
            evidence=f"DNS TXT {d}: kein Eintrag mit v=spf1 (MX: {', '.join(dn['mx'])})",
            why="Ohne SPF können Dritte leichter E-Mails im Namen der Firma verschicken.",
            fix_summary="SPF-Eintrag anlegen, der nur die tatsächlichen Mailserver erlaubt.",
            fix_steps=["Alle Dienste auflisten, die Mails für die Domain versenden (Mailserver, Newsletter, Shop).",
                       f"TXT-Eintrag auf {d} anlegen, z. B. `v=spf1 mx include:<Anbieter> -all`."],
            verify=f"`dig +short TXT {d}` zeigt genau einen Eintrag mit `v=spf1`.",
            i18n={"en": dict(title="No SPF record for the domain",
                evidence=f"DNS TXT {d}: no record with v=spf1 (MX: {', '.join(dn['mx'])})",
                why="Without SPF, others can more easily send email in the company's name.",
                fix_summary="Create an SPF record that allows only the real mail servers.",
                fix_steps=["List every service that sends mail for the domain (mail server, newsletter, shop).",
                           f"Create a TXT record on {d}, e.g. `v=spf1 mx include:<provider> -all`."],
                owner_hint=OWNER_MAIL_EN, verify=f"`dig +short TXT {d}` shows exactly one record with `v=spf1`.")},
            **common))
    elif re.search(r"[+?]all\b", spf[0]) or "all" not in spf[0]:
        out.append(Finding(check="mail.spf_weak", severity="low", title="SPF-Eintrag ist zu großzügig",
            evidence=f"DNS TXT {d}: {spf[0]}",
            why="Der Eintrag erlaubt auch fremden Servern das Versenden im Namen der Firma.",
            fix_summary="SPF auf `-all` oder `~all` enden lassen.",
            fix_steps=["Endung des SPF-Eintrags auf `~all` (Testphase) und später `-all` ändern."],
            verify=f"`dig +short TXT {d}` endet auf `-all` oder `~all`.",
            i18n={"en": dict(title="SPF record is too permissive", evidence=f"DNS TXT {d}: {spf[0]}",
                why="The record also lets other servers send mail in the company's name.",
                fix_summary="End the SPF record with `-all` or `~all`.",
                fix_steps=["Change the end of the SPF record to `~all` (test phase) and later to `-all`."],
                owner_hint=OWNER_MAIL_EN, verify=f"`dig +short TXT {d}` ends with `-all` or `~all`.")},
            **common))
    if not dmarc:
        out.append(Finding(check="mail.dmarc_missing", severity="medium", title="Kein DMARC-Eintrag",
            evidence=f"DNS TXT _dmarc.{d}: kein Eintrag mit v=DMARC1",
            why="DMARC sagt Empfängern, was mit gefälschten Mails im Namen der Firma passieren soll.",
            fix_summary="DMARC-Eintrag zunächst im Beobachtungsmodus anlegen, dann verschärfen.",
            fix_steps=[f"TXT-Eintrag `_dmarc.{d}` anlegen: `v=DMARC1; p=none; rua=mailto:<Postfach>`.",
                       "Berichte zwei bis vier Wochen auswerten.", "Dann auf `p=quarantine` und später `p=reject` umstellen."],
            verify=f"`dig +short TXT _dmarc.{d}` zeigt `v=DMARC1`.",
            i18n={"en": dict(title="No DMARC record", evidence=f"DNS TXT _dmarc.{d}: no record with v=DMARC1",
                why="DMARC tells receiving servers what to do with forged mail in the company's name.",
                fix_summary="Create a DMARC record in monitoring mode first, then tighten it.",
                fix_steps=[f"Create TXT record `_dmarc.{d}`: `v=DMARC1; p=none; rua=mailto:<mailbox>`.",
                           "Review the reports for two to four weeks.", "Then switch to `p=quarantine` and later `p=reject`."],
                owner_hint=OWNER_MAIL_EN, verify=f"`dig +short TXT _dmarc.{d}` shows `v=DMARC1`.")},
            **common))
    elif re.search(r"\bp=none\b", dmarc[0], re.I):
        out.append(Finding(check="mail.dmarc_none", severity="low", title="DMARC nur im Beobachtungsmodus",
            evidence=f"DNS TXT _dmarc.{d}: {dmarc[0]}",
            why="Mit `p=none` werden gefälschte Mails weiterhin zugestellt.",
            fix_summary="DMARC-Richtlinie auf quarantine bzw. reject anheben, sobald die Berichte sauber sind.",
            fix_steps=["DMARC-Berichte auf legitime Absender prüfen, die noch durchfallen.", "`p=quarantine`, später `p=reject` setzen."],
            verify=f"`dig +short TXT _dmarc.{d}` zeigt `p=quarantine` oder `p=reject`.",
            i18n={"en": dict(title="DMARC is in monitoring mode only", evidence=f"DNS TXT _dmarc.{d}: {dmarc[0]}",
                why="With `p=none`, forged mail is still delivered.",
                fix_summary="Raise the DMARC policy to quarantine or reject once the reports are clean.",
                fix_steps=["Check the DMARC reports for legitimate senders that still fail.", "Set `p=quarantine`, later `p=reject`."],
                owner_hint=OWNER_MAIL_EN, verify=f"`dig +short TXT _dmarc.{d}` shows `p=quarantine` or `p=reject`.")},
            **common))
    return out


def scan(cfg: Config, consent: Consent, disc: dict) -> dict:
    p = Prober(cfg, consent)
    findings: list[Finding] = []
    services: list[dict] = []
    seen_ip: dict[str, list[dict]] = {}
    ts_ver = None
    skipped: list[dict] = []
    for h in disc["hosts"]:
        host = h["host"]
        ips = [x for x in (h.get("a") or []) + (h.get("aaaa") or []) if ip_probe_allowed(consent, x)]
        if not ips:
            if h.get("a") or h.get("aaaa"):
                skipped.append({"host": host, "ips": (h.get("a") or []) + (h.get("aaaa") or [])})
            continue
        ip = ips[0]
        if ip not in seen_ip:  # port scan once per IP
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
                elif prod:
                    services[-1]["product"] = prod
        open_ports = {o["port"] for o in seen_ip[ip]}
        for port, scheme in ((80, "http"), (443, "https"), (8080, "http"), (8443, "https")):
            if port in open_ports:
                f, info = scan_web(p, host, scheme, port)
                findings += f
                if info.get("product"):
                    services.append({"host": host, "ip": ip, "port": port, "service": "Webserver",
                                     "owner_hint": "Webhoster", "owner_hint_en": "Web host",
                                     "banner": info.get("server", ""), "product": info["product"]})
        if 443 in open_ports:
            f, _ = scan_tls(p, host, ip, 443)
            findings += f
            f, ts_ver = testssl_protocols(cfg, consent, host) if host == disc["domain"] or host.startswith("www.") else ([], ts_ver)
            findings += f
    findings += scan_mail(cfg, disc)
    # de-duplicate by id
    uniq = {f.id: f for f in findings}
    return {"findings": list(uniq.values()), "services": services, "probes": p.count,
            "skipped_private": skipped, "tools": {"testssl.sh": ts_ver}}
