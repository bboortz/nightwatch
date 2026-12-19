"""Stage 3 – enrich with vulnerability data (NVD, CISA KEV, FIRST EPSS).

Data is downloaded once and cached under cache_dir together with the download
date, which the report states. Version matches come from banners only, so
every CVE finding created here is labelled LIKELY, never confirmed.
"""
from __future__ import annotations

import json
import re
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

from .config import Config
from .model import LIKELY, Finding
from .net import fetch_public

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# banner product -> CPE vendor:product
CPE = {
    "openssh": "openbsd:openssh",
    "apache": "apache:http_server",
    "nginx": "f5:nginx",
    "microsoft-iis": "microsoft:internet_information_services",
    "lighttpd": "lighttpd:lighttpd",
    "proftpd": "proftpd:proftpd",
    "vsftpd": "beasts:vsftpd",
    "pure-ftpd": "pureftpd:pure-ftpd",
    "postfix": "postfix:postfix",
    "exim": "exim:exim",
}
MAX_CVES_SHOWN = 5


def _today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


class Cache:
    def __init__(self, cfg: Config):
        self.dir = Path(cfg.paths["cache_dir"])
        self.dir.mkdir(parents=True, exist_ok=True)
        self.ua = cfg.user_agent
        self.max_age_days = float(cfg.rate.get("cache_max_age_days", 1))
        self.meta_path = self.dir / "meta.json"
        self.meta = json.loads(self.meta_path.read_text()) if self.meta_path.exists() else {}

    def _fresh(self, key: str) -> bool:
        ts = self.meta.get(key, {}).get("ts")
        return bool(ts) and (time.time() - ts) < self.max_age_days * 86400

    def get_json(self, key: str, url: str, timeout: float = 60):
        f = self.dir / f"{key}.json"
        if f.exists() and self._fresh(key):
            return json.loads(f.read_text())
        try:
            data = json.loads(fetch_public(url, self.ua, timeout=timeout))
        except Exception:
            if f.exists():  # stale cache beats no data; the date stays the old one
                return json.loads(f.read_text())
            return None
        f.write_text(json.dumps(data))
        self.meta[key] = {"ts": time.time(), "date": _today(), "url": url.split("?")[0]}
        self.meta_path.write_text(json.dumps(self.meta, indent=1))
        return data

    def date(self, prefix: str) -> str | None:
        dates = [v["date"] for k, v in self.meta.items() if k.startswith(prefix)]
        return min(dates) if dates else None


def kev_set(c: Cache) -> set[str]:
    data = c.get_json("kev", KEV_URL) or {}
    return {v["cveID"] for v in data.get("vulnerabilities", [])}


def epss_scores(c: Cache, cves: list[str]) -> dict[str, float]:
    out: dict[str, float] = {}
    for i in range(0, len(cves), 50):
        chunk = sorted(cves[i:i + 50])
        key = "epss_" + str(abs(hash(",".join(chunk))) % 10**10)
        data = c.get_json(key, f"{EPSS_URL}?cve={','.join(chunk)}") or {}
        for row in data.get("data", []):
            out[row["cve"]] = float(row["epss"])
    return out


def _cvss(metrics: dict) -> float | None:
    for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in metrics.get(k, []):
            s = m.get("cvssData", {}).get("baseScore")
            if s is not None:
                return float(s)
    return None


def nvd_cves(c: Cache, product: str) -> dict[str, float | None]:
    """CVE -> CVSS for a banner product string like 'openssh 8.2p1'."""
    name, _, version = product.partition(" ")
    cpe = CPE.get(name)
    if not cpe or not version:
        return {}
    upd = "*"
    if name == "openssh" and "p" in version:
        version, upd = version.split("p", 1)[0], "p" + version.split("p", 1)[1]
    match = f"cpe:2.3:a:{cpe}:{version}:{upd}"
    key = "nvd_" + "".join(ch if ch.isalnum() else "_" for ch in match)
    if not c._fresh(key):
        time.sleep(6.5)  # NVD public rate limit: 5 requests / 30 s without API key
    q = urllib.parse.urlencode({"virtualMatchString": match, "resultsPerPage": 200})
    data = c.get_json(key, f"{NVD_URL}?{q}", timeout=90) or {}
    full = product.partition(" ")[2]
    out = {}
    for v in data.get("vulnerabilities", []):
        cve = v.get("cve", {})
        if cve.get("vulnStatus") == "Rejected":
            continue
        if not _affects(cve, cpe, full):
            continue
        out[cve["id"]] = _cvss(cve.get("metrics", {}))
    return out


def _vkey(v: str):
    """Comparable version key: '9.2p1' -> ((1,9),(1,2),(0,'p'),(1,1))."""
    return tuple((1, int(t)) if t.isdigit() else (0, t) for t in re.findall(r"\d+|[a-z]+", v.lower()))


def _affects(cve: dict, cpe: str, version: str) -> bool:
    """True only if an NVD vulnerable cpeMatch for this product covers `version`.

    NVD's virtualMatchString also returns CVEs whose ranges do not include the
    version (e.g. nginx 0.x CVEs for 1.26.3); filter them out here.
    """
    vk = _vkey(version)
    base = _vkey(re.sub(r"p\d+$", "", version))
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                parts = m.get("criteria", "").split(":")
                if not m.get("vulnerable") or len(parts) < 7 or ":".join(parts[3:5]) != cpe:
                    continue
                cv, upd = parts[5], parts[6]
                if cv not in ("*", "-"):
                    full = cv + (upd if upd not in ("*", "-") else "")
                    if _vkey(full) == vk or (upd == "*" and _vkey(cv) == base):
                        return True
                    # NVD often lists only the feature release (OpenSSH "6.6") for a
                    # bugfix release ("6.6.1p1"); accept a dotted-prefix match.
                    cn = _vkey(cv)
                    if len(cn) >= 2 and len(cn) < len(base) and base[: len(cn)] == cn:
                        return True
                    continue
                lo_i, lo_e = m.get("versionStartIncluding"), m.get("versionStartExcluding")
                hi_i, hi_e = m.get("versionEndIncluding"), m.get("versionEndExcluding")
                if not any((lo_i, lo_e, hi_i, hi_e)):
                    continue  # "all versions" entries are too vague for a report claim
                if lo_i and vk < _vkey(lo_i):
                    continue
                if lo_e and vk <= _vkey(lo_e):
                    continue
                if hi_i and vk > _vkey(hi_i):
                    continue
                if hi_e and vk >= _vkey(hi_e):
                    continue
                return True
    return False


def enrich(cfg: Config, run: dict) -> dict:
    c = Cache(cfg)
    kev = kev_set(c)
    findings = [Finding(**f) if isinstance(f, dict) else f for f in run["findings"]]
    products: dict[str, list[dict]] = {}
    for s in run.get("services", []):
        if s.get("product"):
            products.setdefault(s["product"], []).append(s)

    for prod, svcs in products.items():
        cves = nvd_cves(c, prod)
        if not cves:
            continue
        epss = epss_scores(c, list(cves))
        ranked = sorted(cves, key=lambda x: (x in kev, epss.get(x, 0), cves[x] or 0), reverse=True)
        top = ranked[:MAX_CVES_SHOWN]
        in_kev = [x for x in ranked if x in kev]
        max_epss = max((epss.get(x, 0) for x in cves), default=0) or None
        max_cvss = max((v for v in cves.values() if v is not None), default=None)
        for s in {(s["host"], s["port"]): s for s in svcs}.values():
            asset = f"{s['host']}:{s['port']}"
            listed = ", ".join(f"{x} (CVSS {cves[x] or '–'}, EPSS {epss.get(x, 0):.2f}{', KEV' if x in kev else ''})" for x in top)
            why = ("Für mindestens eine dieser Schwachstellen sind laut CISA aktive Angriffe bekannt."
                   if in_kev else "Für diese Version sind öffentlich bekannte Schwachstellen dokumentiert.")
            findings.append(Finding(
                check="vuln.banner_cve", area="vulnerabilities",
                severity="high" if in_kev or (max_cvss or 0) >= 7 else "medium",
                title=f"Wahrscheinlich verwundbare Version: {prod}", asset=asset,
                evidence=(f"Versionskennung des Dienstes: {s.get('banner') or prod!r}. NVD listet {len(cves)} CVE(s) für "
                          f"diese Version, u. a.: {listed}. Nur aus der Versionsangabe abgeleitet – Distributionen "
                          "spielen Sicherheitskorrekturen oft ohne Versionswechsel ein."),
                confidence=LIKELY, why=why,
                fix_summary=f"{prod.split()[0]} auf die aktuelle, vom Hersteller unterstützte Version aktualisieren.",
                fix_steps=[f"Auf {s['host']} die installierte Paketversion prüfen (z. B. `apt list --installed | grep -i {prod.split()[0]}`).",
                           "Verfügbare Sicherheitsupdates einspielen bzw. auf eine aktuelle Version wechseln.",
                           "Falls der Dienst nicht öffentlich gebraucht wird: Zugriff zusätzlich per Firewall einschränken.",
                           "Versionsanzeige im Banner abschalten, wo möglich."],
                owner_hint=svcs[0].get("owner_hint") or "Server-Admin",
                verify=f"Erneuter Scan: Banner von {asset} zeigt eine aktuelle Version, oder `nightwatch run` meldet den Fund als geschlossen.",
                exploited_in_wild=bool(in_kev), epss=max_epss, cvss=max_cvss, cves=ranked[:20], product=prod,
                i18n={"en": dict(
                    title=f"Likely vulnerable version: {prod}",
                    evidence=(f"Service version string: {s.get('banner') or prod!r}. NVD lists {len(cves)} CVE(s) for "
                              f"this version, including: {listed}. Derived from the version string only – Linux "
                              "distributions often ship security fixes without changing the version number."),
                    why=("CISA reports active attacks for at least one of these vulnerabilities."
                         if in_kev else "Publicly known vulnerabilities are documented for this version."),
                    fix_summary=f"Update {prod.split()[0]} to the current version supported by the vendor.",
                    fix_steps=[f"On {s['host']}, check the installed package version (e.g. `apt list --installed | grep -i {prod.split()[0]}`).",
                               "Install the available security updates or move to a current version.",
                               "If the service is not needed publicly: also restrict access in the firewall.",
                               "Turn off the version display in the banner where possible."],
                    owner_hint=svcs[0].get("owner_hint_en") or "Server admin",
                    verify=f"Rescan: the banner of {asset} shows a current version, or `nightwatch run` reports the finding as closed.")}))

    # A banner CVE finding already says "update this version"; the generic
    # ssh-audit "outdated OpenSSH" finding for the same port adds nothing then.
    cve_assets = {f.asset for f in findings if f.check == "vuln.banner_cve"}
    folded = {f.asset for f in findings if f.check == "ssh.outdated" and f.asset in cve_assets}
    findings = [f for f in findings if not (f.check == "ssh.outdated" and f.asset in folded)]
    for st in (run.get("coverage") or {}).get("ssh-audit", []):
        if st.get("target") in folded and st.get("findings"):
            st["findings"] -= 1  # coverage counts what the report shows
    run["findings"] = findings
    run.setdefault("data_sources", {}).update({
        "kev": {"date": c.date("kev"), "entries": len(kev)},
        "epss": {"date": c.date("epss")},
        "nvd": {"date": c.date("nvd")},
    })
    return run
