"""Stage 3 – enrich with vulnerability data (NVD, CISA KEV, FIRST EPSS).

Data is downloaded once and cached under cache_dir together with the download
date, which the report states. Version matches come from banners only, so
every CVE finding created here is labelled LIKELY, never confirmed.
"""
from __future__ import annotations

import json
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
    out = {}
    for v in data.get("vulnerabilities", []):
        cve = v.get("cve", {})
        if cve.get("vulnStatus") == "Rejected":
            continue
        out[cve["id"]] = _cvss(cve.get("metrics", {}))
    return out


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
                exploited_in_wild=bool(in_kev), epss=max_epss, cvss=max_cvss, cves=ranked[:20], product=prod))

    run["findings"] = findings
    run.setdefault("data_sources", {}).update({
        "kev": {"date": c.date("kev"), "entries": len(kev)},
        "epss": {"date": c.date("epss")},
        "nvd": {"date": c.date("nvd")},
    })
    return run
