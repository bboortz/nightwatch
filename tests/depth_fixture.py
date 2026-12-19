"""Builds a run JSON by driving the real scan() + enrich-shaped data through stubbed network calls.

    python3 tests/depth_fixture.py      # rewrite tests/fixtures/run_v1_example.json

Used by tests/test_depth.py both as a committed fixture and live (scan output must validate
against schema/nightwatch-run-v1.json).
"""
from __future__ import annotations

import sys
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from nightwatch import scan as scan_mod  # noqa: E402
from nightwatch.config import load_config, require_allowed  # noqa: E402
from nightwatch.model import Finding, save_run  # noqa: E402
from nightwatch.net import Prober  # noqa: E402

DOMAIN = "benni.tech"  # the allowlisted domain of the shipped config; all answers below are synthetic
IP = "9.9.9.9"  # must be a public address to pass the IP gate; never contacted (TCP/TLS/HTTP are stubbed)
LANDING = (b"<html><head><script src='http://cdn.example.com/a.js'></script></head>"
           b"<body><img src='http://cdn.example.com/x.png'></body></html>")


def _answer(url: str, headers: dict | None):
    def r(status, hdr=None, body=b"", cookies=None):
        return {"url": url, "status": status, "headers": {k.lower(): v for k, v in (hdr or {}).items()},
                "set_cookies": cookies or [], "body": body}
    if headers and "Origin" in headers:
        return r(200, {"Access-Control-Allow-Origin": headers["Origin"], "Access-Control-Allow-Credentials": "true"})
    if url == f"https://{DOMAIN}/":
        return r(200, {"Strict-Transport-Security": "max-age=31536000", "Content-Type": "text/html",
                       "Server": "nginx"}, LANDING, ["PHPSESSID=supersecret; path=/"])
    if url == f"http://{DOMAIN}/":
        return r(301, {"Location": f"https://{DOMAIN}/"})
    if url.endswith("/.well-known/security.txt"):
        return r(200, {"Content-Type": "text/plain"}, b"Expires: 2020-01-01T00:00:00Z\n")
    return r(404, {"Content-Type": "text/html"}, b"not found")


class _Resolver:
    REC = {(DOMAIN, "CAA"): [], (f"_mta-sts.{DOMAIN}", "TXT"): [], (f"_smtp._tls.{DOMAIN}", "TXT"): []}

    def lookup(self, name, rtype):
        return list(self.REC.get((name, rtype), []))

    def rcode(self, name):
        return 0


def build_run() -> dict:
    cfg = load_config()
    cfg.rate["requests_per_second"] = 1000
    consent = require_allowed(cfg, DOMAIN)
    disc = {"domain": DOMAIN, "dns": {"mx": ["10 mx.example.net"], "txt": ["v=spf1 -all"], "caa": [],
                                     "dmarc": ["v=DMARC1; p=reject"]},
            "hosts": [{"host": DOMAIN, "a": [IP], "aaaa": []}], "cname_only": [], "hosts_truncated": 0,
            "sources": {}, "coverage": {}, "not_scanned": []}

    def http_send(self, method, url, max_bytes, extra):
        return _answer(url, extra)

    with mock.patch.object(scan_mod, "scan_ports", return_value=[{"port": 80, "banner": ""}, {"port": 443, "banner": ""}]), \
            mock.patch.object(Prober, "_http_send", http_send), \
            mock.patch.object(Prober, "_tls_cert", lambda self, h, port, ip: {"host": h, "port": port, "valid": True}), \
            mock.patch.object(scan_mod, "run_testssl",
                              lambda p, c, h, ip, port: ([], {"target": f"{h}:{port}", "tool": "testssl.sh",
                                                              "error": "not_installed"})), \
            mock.patch("nightwatch.checks.hsts_preload.load_list", return_value=({"dev": True}, None)):
        sc = scan_mod.scan(cfg, consent, disc, resolver=_Resolver())
    findings = sc["findings"]
    findings.append(Finding(
        check="vuln.banner_cve", area="vulnerabilities", title="Wahrscheinlich verwundbare Version: nginx 1.0",
        asset=f"{DOMAIN}:443", evidence="Server: nginx/1.0", confidence="likely", severity="high", why="w",
        fix_summary="s", fix_steps=["a"], owner_hint="o", verify="v", cves=["CVE-2021-23017"], epss=0.12345,
        cvss=7.5, product="nginx 1.0",
        i18n={"en": dict(title="Likely vulnerable version: nginx 1.0", evidence="Server: nginx/1.0", why="w",
                         fix_summary="s", fix_steps=["a"], owner_hint="o", verify="v")}))
    return {"version": "0.1.0", "domain": DOMAIN, "scan_date": "2026-12-18T12:00:00Z",
            "consent_reference": "Benni (Inhaber), 2026-12-12: synthetic test fixture",
            "discovery": disc, "services": sc["services"], "findings": findings, "probes": sc["probes"],
            "skipped_private": [], "coverage": sc["coverage"], "not_scanned": [],
            "tools": {**sc["tools"], "subfinder": None}, "inventory": {"hosts": 1, "services": len(sc["services"])},
            "data_sources": {"kev": {"date": "2026-12-18"}}, "requests_log": sc["requests_log"]}


if __name__ == "__main__":
    out = ROOT / "tests" / "fixtures" / "run_v1_example.json"
    save_run(build_run(), out)
    print(out)
