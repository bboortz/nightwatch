"""BEN-57 depth + trust wave: the seven nw.* checks, standards mapping, CSV, diff badges,
request log / redaction, --dry-run and JSON schema v1."""
import base64
import csv
import io
import json
import re
import socket
import sys
import tempfile
import unittest
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from unittest import mock

from nightwatch import standards
from nightwatch.checks import caa, cookies, cors, hsts_preload, mixed_content, mta_sts, security_txt
from nightwatch.cli import _previous, main
from nightwatch.config import NotAllowed, load_config, require_allowed
from nightwatch.csvout import COLUMNS, to_csv
from nightwatch.dryrun import format_plan, plan_requests
from nightwatch.model import TEXT_FIELDS, Finding, save_run
from nightwatch.net import DnsLookupError, Prober
from nightwatch.rank import rank
from nightwatch.redact import REDACTED, preview_body, redact_headers, redact_set_cookie, redact_text, redact_url
from nightwatch.render import L, render

sys.path.insert(0, str(Path(__file__).parent))
from jsonschema_lite import validate  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
FIX = Path(__file__).parent / "fixtures"
SCHEMA = json.loads((ROOT / "schema" / "nightwatch-run-v1.json").read_text())


def resp(status=200, headers=None, body=b"", cookies_=None):
    return {"status": status, "headers": {k.lower(): v for k, v in (headers or {}).items()}, "body": body,
            "set_cookies": cookies_ or []}


class FakeProber:
    """Answers by URL; records (url, headers) of every request."""

    def __init__(self, answers=None, default=None):
        self.answers = answers or {}
        self.default = default
        self.sent = []

    def http_get(self, url, max_bytes=4096, headers=None):
        self.sent.append((url, headers or {}))
        return self.answers.get(url, self.default)


class Resolver:
    def __init__(self, records=None, fail=()):
        self.records = records or {}
        self.fail = set(fail)

    def lookup(self, name, rtype):
        if (name, rtype) in self.fail:
            raise DnsLookupError(f"{rtype} {name}", "servfail")
        return list(self.records.get((name, rtype), []))


def checks_of(findings):
    return sorted(f.check for f in findings)


def assert_bilingual(tc, findings):
    for f in findings:
        en = f.i18n.get("en", {})
        tc.assertEqual(set(TEXT_FIELDS) - set(en), set(), f.check)
        tc.assertEqual(len(en["fix_steps"]), len(f.fix_steps), f.check)
        tc.assertTrue(f.check.startswith("nw."), f.check)


# ------------------------------------------------------------------ 1. security.txt

GOOD_SECTXT = b"""# our policy
Contact: mailto:security@example.de
Expires: 2099-01-01T00:00:00Z
Preferred-Languages: de, en
Canonical: https://example.de/.well-known/security.txt
"""


class SecurityTxtTest(unittest.TestCase):
    NOW = datetime(2026, 12, 18, tzinfo=UTC)

    def test_parse_fields_ignores_comments_and_pgp(self):
        f = security_txt.parse_security_txt("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n"
                                            "# c\nContact: mailto:a@b\nContact: https://b/report\n- Expires: x\n")
        self.assertEqual(f["contact"], ["mailto:a@b", "https://b/report"])
        self.assertEqual(f["expires"], ["x"])

    def test_valid_file_no_findings(self):
        p = FakeProber({"https://example.de/.well-known/security.txt": resp(200, {"Content-Type": "text/plain"}, GOOD_SECTXT)},
                       resp(404))
        out, rows = security_txt.run_security_txt(p, "example.de", {"example.de": "https://example.de"})
        self.assertEqual(out, [])
        self.assertEqual(rows[0]["findings"], 0)
        self.assertTrue(rows[0]["present"])
        self.assertEqual(len(p.sent), 1)  # legacy path not asked when the first answered

    def test_soft_404_html_counts_as_missing_and_legacy_path_tried(self):
        p = FakeProber(default=resp(200, {"Content-Type": "text/html"}, b"<html>home</html>"))
        out, rows = security_txt.run_security_txt(p, "example.de", {"example.de": "https://example.de"})
        self.assertEqual(checks_of(out), ["nw.security_txt_missing"])
        self.assertEqual(out[0].severity, "medium")
        self.assertEqual([u for u, _ in p.sent], ["https://example.de/.well-known/security.txt",
                                                  "https://example.de/security.txt"])
        self.assertEqual(rows[0]["findings"], 1)

    def test_legacy_location_accepted(self):
        p = FakeProber({"https://example.de/security.txt": resp(200, {"Content-Type": "text/plain; charset=utf-8"}, GOOD_SECTXT)},
                       resp(404))
        out, _ = security_txt.run_security_txt(p, "example.de", {"example.de": "https://example.de"})
        self.assertEqual(out, [])

    def test_expired_and_no_contact(self):
        fields = security_txt.parse_security_txt("Expires: 2020-01-01T00:00:00Z\nPreferred-Languages: de\n")
        out = security_txt.evaluate("example.de", {"example.de": fields}, {}, now=self.NOW)
        self.assertEqual(checks_of(out), ["nw.security_txt_expired", "nw.security_txt_no_contact"])
        self.assertTrue(all(f.severity == "medium" for f in out))

    def test_no_canonical_only_when_served_on_several_hosts(self):
        f = security_txt.parse_security_txt("Contact: mailto:a@b\nExpires: 2099-01-01T00:00:00Z\n")
        self.assertEqual(security_txt.evaluate("example.de", {"example.de": f}, {}, now=self.NOW), [])
        out = security_txt.evaluate("example.de", {"example.de": f, "www.example.de": f}, {}, now=self.NOW)
        self.assertEqual(checks_of(out), ["nw.security_txt_no_canonical"] * 2)
        self.assertTrue(all(x.severity == "low" for x in out))

    def test_missing_finding_names_the_host_that_lacks_the_file(self):
        p = FakeProber({"https://example.de/.well-known/security.txt": resp(200, {"Content-Type": "text/plain"}, GOOD_SECTXT)},
                       resp(404))
        out, rows = security_txt.run_security_txt(p, "example.de", {"example.de": "https://example.de",
                                                                    "www.example.de": "https://www.example.de",
                                                                    "trx.example.de": "https://trx.example.de"})
        self.assertEqual(sorted(f.asset for f in out), ["trx.example.de", "www.example.de"])
        self.assertEqual({r["target"]: r["findings"] for r in rows},
                         {"example.de": 0, "www.example.de": 1, "trx.example.de": 1})

    def test_redirect_is_delegation_not_missing(self):
        p = FakeProber(default=resp(301, {"Location": "https://example.de/.well-known/security.txt"}))
        out, rows = security_txt.run_security_txt(p, "example.de", {"www.example.de": "https://www.example.de"})
        self.assertEqual(out, [])
        self.assertEqual((rows[0]["present"], rows[0]["redirect"]), ("redirect", "https://example.de/.well-known/security.txt"))
        self.assertEqual(len(p.sent), 1)  # redirect target not followed

    def test_broken_upstream_is_not_evidence_of_absence(self):
        out, rows = security_txt.run_security_txt(FakeProber(default=resp(502)), "example.de",
                                                  {"trx.example.de": "http://trx.example.de"})
        self.assertEqual(out, [])
        self.assertEqual((rows[0]["error"], rows[0]["http_status"]), ("http_5xx", 502))
        # one usable "not found" answer is enough
        p = FakeProber({"https://h.example.de/.well-known/security.txt": resp(404)}, resp(503))
        out, _ = security_txt.run_security_txt(p, "example.de", {"h.example.de": "https://h.example.de"})
        self.assertEqual(checks_of(out), ["nw.security_txt_missing"])

    def test_unreachable_is_a_status_not_a_pass(self):
        out, rows = security_txt.run_security_txt(FakeProber(), "example.de", {"example.de": "https://example.de"})
        self.assertEqual(out, [])
        self.assertEqual(rows[0]["error"], "unreachable")
        self.assertNotIn("findings", rows[0])

    def test_bilingual(self):
        f = security_txt.parse_security_txt("Expires: 2020-01-01T00:00:00Z\n")
        out = security_txt.evaluate("example.de", {"example.de": f, "a.example.de": None, "b.example.de": f}, {},
                                    now=self.NOW)
        self.assertEqual(len(set(checks_of(out))), 4)
        self.assertEqual([x.asset for x in out if x.check == "nw.security_txt_missing"], ["a.example.de"])
        assert_bilingual(self, out)


# ------------------------------------------------------------------ 2. HSTS preload

CHROMIUM = """// Copyright
// comment with "entries": [ inside
{
  "entries": [
    // a comment line
    { "name": "dev", "policy": "public-suffix", "mode": "force-https", "include_subdomains": true },
    { "name": "preloaded.de", "policy": "custom", "mode": "force-https", "include_subdomains": false },
    { "name": "pinsonly.de", "policy": "custom", "include_subdomains": true }
  ]
}
"""


class HstsPreloadTest(unittest.TestCase):
    def test_parse_and_lookup(self):
        e = hsts_preload.parse_chromium_list(CHROMIUM)
        self.assertEqual(e, {"dev": True, "preloaded.de": False})
        self.assertEqual(hsts_preload.preloaded(e, "shop.dev"), "dev")
        self.assertEqual(hsts_preload.preloaded(e, "preloaded.de"), "preloaded.de")
        self.assertIsNone(hsts_preload.preloaded(e, "www.preloaded.de"))  # no include_subdomains
        self.assertIsNone(hsts_preload.preloaded(e, "pinsonly.de"))

    def test_findings(self):
        self.assertEqual(checks_of(hsts_preload.hsts_preload_findings("x.de", "max-age=31536000", None)),
                         ["nw.hsts_not_preloaded"])
        self.assertEqual(hsts_preload.hsts_preload_findings("x.de", None, None), [])  # no HSTS: headers check covers it
        self.assertEqual(hsts_preload.hsts_preload_findings("x.dev", "max-age=1", "dev"), [])
        assert_bilingual(self, hsts_preload.hsts_preload_findings("x.de", "max-age=1", None))

    def test_cache_ttl_and_fallbacks(self):
        payload = base64.b64encode(CHROMIUM.encode())
        calls = []

        def fetch(url, ua, timeout=0):
            calls.append(url)
            return payload

        with tempfile.TemporaryDirectory() as d:
            e, err = hsts_preload.load_list(d, "ua", fetch, now=1_000_000)
            self.assertIsNone(err)
            self.assertIn("preloaded.de", e)
            self.assertTrue((Path(d) / "hsts_preload.json").exists())
            hsts_preload.load_list(d, "ua", fetch, now=1_000_000 + 29 * 86400)
            self.assertEqual(len(calls), 1)  # fresh cache: no second download

            def broken(*a, **kw):
                raise OSError("down")
            e2, err2 = hsts_preload.load_list(d, "ua", broken, now=1_000_000 + 31 * 86400)
            self.assertIsNone(err2)
            self.assertEqual(e2, e)  # stale cache beats no answer
        with tempfile.TemporaryDirectory() as d:
            out, st = hsts_preload.run_hsts_preload(d, "ua", "x.de", "max-age=1", fetch=broken)
            self.assertEqual((out, st["error"]), ([], "unreachable"))

    def test_good_state_is_a_coverage_line(self):
        payload = base64.b64encode(CHROMIUM.encode())
        with tempfile.TemporaryDirectory() as d:
            out, st = hsts_preload.run_hsts_preload(d, "ua", "preloaded.de", "max-age=63072000; preload",
                                                    fetch=lambda *a, **k: payload)
        self.assertEqual(out, [])
        self.assertTrue(st["preloaded"])


# ------------------------------------------------------------------ 3. CAA

class CaaTest(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(caa.parse_caa('0 issue "letsencrypt.org"'), (0, "issue", "letsencrypt.org"))
        self.assertEqual(caa.parse_caa('128 issuewild ";"'), (128, "issuewild", ";"))
        raw = bytes([0, 5]) + b"issue" + b"pki.goog"
        self.assertEqual(caa.parse_caa(f"\\# {len(raw)} {raw.hex(' ')}"), (0, "issue", "pki.goog"))
        self.assertIsNone(caa.parse_caa("garbage"))

    def test_states(self):
        self.assertEqual(caa.evaluate_caa([]), "missing")
        self.assertEqual(caa.evaluate_caa(['0 issue ";"']), "no_issuance")
        self.assertEqual(caa.evaluate_caa(['0 issue "letsencrypt.org"']), "ok")
        self.assertEqual(caa.evaluate_caa(['0 iodef "mailto:a@b"']), "ok")

    def test_run(self):
        out, st = caa.run_caa(Resolver({}), "example.de")
        self.assertEqual(checks_of(out), ["nw.caa_missing"])
        self.assertEqual(out[0].severity, "low")
        self.assertEqual(st["findings"], 1)
        out, _ = caa.run_caa(Resolver({("example.de", "CAA"): ['0 issue ";"']}), "example.de")
        self.assertEqual((checks_of(out), out[0].severity), (["nw.caa_no_issuance"], "info"))
        out, _ = caa.run_caa(Resolver({("example.de", "CAA"): ['0 issue "letsencrypt.org"']}), "example.de")
        self.assertEqual(out, [])
        assert_bilingual(self, caa.caa_findings("x.de", []) + caa.caa_findings("x.de", ['0 issue ";"']))

    def test_failed_lookup_is_not_missing(self):
        out, st = caa.run_caa(Resolver(fail={("example.de", "CAA")}), "example.de")
        self.assertEqual(out, [])
        self.assertEqual(st["error"], "dns_lookup_failed")


# ------------------------------------------------------------------ 4. cookies

class CookieTest(unittest.TestCase):
    def test_classes(self):
        sc = ["PHPSESSID=abc; path=/",                              # no Secure, no HttpOnly (session), no SameSite
              "theme=dark; Secure; SameSite=Lax",                   # fine
              "tracker=1; SameSite=None",                           # None without Secure (+ no Secure)
              "auth_token=x; Secure; HttpOnly; SameSite=Strict"]    # fine
        p = cookies.evaluate_cookies(sc, https=True)
        self.assertEqual(p["no_secure"], ["PHPSESSID", "tracker"])
        self.assertEqual(p["no_httponly"], ["PHPSESSID"])
        self.assertEqual(p["no_samesite"], ["PHPSESSID"])
        self.assertEqual(p["samesite_none_insecure"], ["tracker"])
        out = cookies.cookie_findings("h.example.de", 443, "https://h.example.de/", sc)
        self.assertEqual({f.check: f.severity for f in out},
                         {"nw.cookie_no_secure": "medium", "nw.cookie_no_httponly": "medium",
                          "nw.cookie_no_samesite": "low", "nw.cookie_samesite_none_insecure": "medium"})
        assert_bilingual(self, out)

    def test_values_never_in_findings(self):
        out = cookies.cookie_findings("h", 443, "https://h/", ["sid=SECRETVALUE123"])
        blob = json.dumps([f.__dict__ for f in out])
        self.assertNotIn("SECRETVALUE123", blob)

    def test_non_session_cookie_needs_no_httponly(self):
        self.assertNotIn("no_httponly", cookies.evaluate_cookies(["lang=de; Secure; SameSite=Lax"], True))
        self.assertEqual(cookies.evaluate_cookies([], True), {})


# ------------------------------------------------------------------ 5. CORS

class CorsTest(unittest.TestCase):
    def test_reflected_with_credentials_is_high(self):
        p = FakeProber(default=resp(200, {"Access-Control-Allow-Origin": cors.PROBE_ORIGIN,
                                          "Access-Control-Allow-Credentials": "true"}))
        out, st = cors.run_cors(p, "h.example.de", 443, "https://h.example.de/")
        self.assertEqual((checks_of(out), out[0].severity), (["nw.cors_reflected_credentials"], "high"))
        self.assertEqual(p.sent, [("https://h.example.de/", {"Origin": cors.PROBE_ORIGIN})])  # exactly one request
        self.assertEqual(st["requests"], 1)
        assert_bilingual(self, out)

    def test_not_flagged(self):
        for hdr in ({"Access-Control-Allow-Origin": cors.PROBE_ORIGIN},          # no credentials
                    {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"},
                    {"Access-Control-Allow-Origin": "https://example.de", "Access-Control-Allow-Credentials": "true"},
                    {}):
            out, st = cors.run_cors(FakeProber(default=resp(200, hdr)), "h", 443, "https://h/")
            self.assertEqual(out, [], hdr)
            self.assertEqual(st["findings"], 0)

    def test_no_answer_is_status(self):
        out, st = cors.run_cors(FakeProber(), "h", 443, "https://h/")
        self.assertEqual((out, st["error"]), ([], "unreachable"))


# ------------------------------------------------------------------ 6. mixed content

PAGE = b"""<!doctype html><html><head>
<link rel="stylesheet" href="http://cdn.example.com/a.css">
<link rel="icon" href="http://cdn.example.com/favicon.ico">
<script src="http://cdn.example.com/a.js"></script>
<script src="https://cdn.example.com/ok.js"></script>
<script src="/relative.js"></script>
</head><body>
<a href="http://other.example.com/">plain link, not mixed content</a>
<img src="http://img.example.com/x.png"><img src="HTTP://img.example.com/x.png">
<video src="http://v.example.com/v.mp4" poster="http://v.example.com/p.jpg"></video>
<form action="http://example.de/login"><input></form>
<iframe src="http://frame.example.com/"></iframe>
</body></html>"""


class MixedContentTest(unittest.TestCase):
    def test_classification(self):
        active, passive = mixed_content.find_mixed(PAGE)
        self.assertEqual(active, ["http://cdn.example.com/a.css", "http://cdn.example.com/a.js",
                                  "http://example.de/login", "http://frame.example.com/"])
        self.assertEqual(passive, ["http://cdn.example.com/favicon.ico", "http://img.example.com/x.png",
                                   "HTTP://img.example.com/x.png", "http://v.example.com/v.mp4", "http://v.example.com/p.jpg"])

    def test_findings(self):
        out = mixed_content.mixed_content_findings("h", 443, "https://h/", PAGE)
        self.assertEqual({f.check: f.severity for f in out},
                         {"nw.mixed_content_active": "high", "nw.mixed_content_passive": "medium"})
        assert_bilingual(self, out)
        self.assertEqual(mixed_content.mixed_content_findings("h", 443, "https://h/", b"<img src='https://x/y'>"), [])

    def test_malformed_html_does_not_crash(self):
        self.assertEqual(mixed_content.find_mixed(b"<script src='http://a/b.js'><<<>\x00\xff</")[0], ["http://a/b.js"])


# ------------------------------------------------------------------ 7. MTA-STS / TLS-RPT

POLICY_URL = "https://mta-sts.example.de/.well-known/mta-sts.txt"


class MtaStsTest(unittest.TestCase):
    MX = ["10 mx.example.de"]

    def test_no_mx_not_applicable(self):
        out, st = mta_sts.run_mta_sts(FakeProber(), Resolver(), "example.de", [])
        self.assertEqual((out, st["skipped_reason"]), ([], "no_mx"))

    def test_nothing_published(self):
        p = FakeProber()
        out, st = mta_sts.run_mta_sts(p, Resolver(), "example.de", self.MX)
        self.assertEqual({f.check: f.severity for f in out}, {"nw.mta_sts_missing": "low", "nw.tls_rpt_missing": "low"})
        self.assertEqual(p.sent, [])  # no TXT -> policy host never contacted
        assert_bilingual(self, out)

    def test_testing_mode_is_info_and_rpt_present(self):
        r = Resolver({("_mta-sts.example.de", "TXT"): ["v=STSv1; id=1"],
                      ("_smtp._tls.example.de", "TXT"): ["v=TLSRPTv1; rua=mailto:r@example.de"]})
        p = FakeProber({POLICY_URL: resp(200, {}, b"version: STSv1\nmode: testing\nmx: mx.example.de\nmax_age: 86400\n")})
        out, st = mta_sts.run_mta_sts(p, r, "example.de", self.MX)
        self.assertEqual({f.check: f.severity for f in out}, {"nw.mta_sts_not_enforced": "info"})
        self.assertEqual(st["mode"], "testing")
        p2 = FakeProber({POLICY_URL: resp(200, {}, b"version: STSv1\nmode: enforce\n")})
        self.assertEqual(mta_sts.run_mta_sts(p2, r, "example.de", self.MX)[0], [])

    def test_txt_but_policy_unreachable(self):
        r = Resolver({("_mta-sts.example.de", "TXT"): ["v=STSv1; id=1"]})
        out, _ = mta_sts.run_mta_sts(FakeProber(default=resp(404)), r, "example.de", self.MX)
        miss = [f for f in out if f.check == "nw.mta_sts_missing"][0]
        self.assertIn("HTTP 404", miss.evidence)
        self.assertIn("HTTP 404", miss.i18n["en"]["evidence"])

    def test_dns_failure_and_excluded_policy_host(self):
        out, st = mta_sts.run_mta_sts(FakeProber(), Resolver(fail={("_mta-sts.example.de", "TXT")}), "example.de", self.MX)
        self.assertEqual((out, st["error"]), ([], "dns_lookup_failed"))

        class Refusing(FakeProber):
            def http_get(self, url, *a, **kw):
                raise NotAllowed(url)
        r = Resolver({("_mta-sts.example.de", "TXT"): ["v=STSv1; id=1"]})
        out, st = mta_sts.run_mta_sts(Refusing(), r, "example.de", self.MX)
        self.assertEqual((out, st["error"]), ([], "not_allowlisted"))


# ------------------------------------------------------------------ standards mapping

# prefix tests like f.check.startswith("mail.spf") are not finding classes
_ID_RE = re.compile(r'(?<!startswith\()"((?:ports|ssh|tls|vuln|web|mail|dns|nw)\.[a-z_]+)"')


def emitted_check_ids() -> set[str]:
    """Every finding class literal in the package source (the rank stage passes check ids through unchanged)."""
    ids = set()
    for p in (ROOT / "nightwatch").rglob("*.py"):
        ids |= set(_ID_RE.findall(p.read_text(encoding="utf-8")))
    return ids


class StandardsTest(unittest.TestCase):
    def test_every_emitted_check_has_a_mapping(self):
        ids = emitted_check_ids()
        self.assertGreater(len(ids), 30)
        missing = ids - standards.known_checks()
        self.assertEqual(missing, set(), "add these finding classes to nightwatch/standards.json")

    def test_every_rank_output_has_a_mapping(self):
        run = json.loads((FIX / "run_v1_example.json").read_text())
        for f in rank(run)["findings"]:
            self.assertTrue(standards.refs(f.check), f.check)

    def test_entries_are_complete_and_in_catalog(self):
        data = standards.load()
        for check in standards.known_checks():
            m = data[check]
            for fw in standards.FRAMEWORKS:
                self.assertTrue(m.get(fw), f"{check}: {fw} empty")
                for ref in m[fw]:
                    self.assertTrue(standards.title(fw, ref), f"{check}: {ref} not in _catalog.{fw}")

    def test_refs_and_tooltip(self):
        self.assertEqual(standards.refs("nw.caa_missing"), ["BSI CON.1", "ISO A.8.24", "NIST PR.PS-01"])
        self.assertIn("ISO A.8.24: Use of cryptography", standards.tooltip("nw.caa_missing"))
        self.assertEqual(standards.refs("no.such_check"), [])


# ------------------------------------------------------------------ CSV

class CsvTest(unittest.TestCase):
    def test_round_trip(self):
        run = json.loads((FIX / "run_v1_example.json").read_text())
        text = to_csv(run)
        rows = list(csv.reader(io.StringIO(text)))
        self.assertEqual(tuple(rows[0]), COLUMNS)
        self.assertEqual(len(rows) - 1, len(run["findings"]))
        self.assertTrue(all(len(r) == 13 for r in rows))
        by_id = {r["id"]: r for r in csv.DictReader(io.StringIO(text))}
        for f in run["findings"]:
            r = by_id[f["id"]]
            self.assertEqual(r["run_date"], run["scan_date"])
            self.assertEqual(r["domain"], run["domain"])
            self.assertEqual((r["asset"], r["severity"], r["confidence"]), (f["asset"], f["severity"], f["confidence"]))
            self.assertEqual(r["title_de"], f["title"])
            self.assertEqual(r["title_en"], f["i18n"]["en"]["title"])
            self.assertEqual(r["cve"], "|".join(f.get("cves", [])))
            self.assertEqual(r["kev"], "true" if f.get("exploited_in_wild") else "false")
            self.assertEqual(r["standards"], "|".join(standards.refs(f["check"])))
        cve = [r for r in by_id.values() if r["cve"]][0]
        self.assertEqual((cve["epss"], cve["cvss"]), ("0.12345", "7.5"))

    def test_cli_render_writes_csv(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "x.csv"
            with mock.patch("sys.stdout", io.StringIO()):
                rc = main(["render", str(FIX / "run_v1_example.json"), "--out", str(Path(d) / "r.html"),
                           "--csv", str(out)])
            self.assertEqual(rc, 0)
            self.assertTrue(out.read_text().startswith(",".join(COLUMNS)))


# ------------------------------------------------------------------ diff badges

def F(check, asset, title, severity="medium", evidence="e", **kw):
    return Finding(check=check, area="web", title=title, asset=asset, evidence=evidence, confidence="confirmed",
                   severity=severity, why="w", fix_summary="s", fix_steps=["a"], owner_hint="o", verify="v", **kw)


def as_run(findings, date):
    return {"domain": "example.de", "scan_date": date, "findings": [f.__dict__.copy() for f in findings]}


class DiffTest(unittest.TestCase):
    def test_all_four_states(self):
        prev = as_run([
            F("web.headers", "a:443", "Header fehlen"),                                   # unchanged
            F("ports.remote_access", "a:22", "SSH offen", evidence="2026-12-11 09:00 UTC: TCP ok"),  # unchanged (ts only)
            F("web.headers_weak", "a:443", "Header schwach", severity="low"),           # changed (severity)
            F("tls.expiring", "a:443", "läuft in 20 Tagen ab"),                          # changed (title -> fallback)
            F("web.admin_login", "a:443", "Admin offen"),                                 # fixed
        ], "2026-12-11T09:00:00Z")
        cur = as_run([
            F("web.headers", "a:443", "Header fehlen"),
            F("ports.remote_access", "a:22", "SSH offen", evidence="2026-12-18 15:00 UTC: TCP ok"),
            F("web.headers_weak", "a:443", "Header schwach", severity="medium"),
            F("tls.expiring", "a:443", "läuft in 13 Tagen ab"),
            F("nw.caa_missing", "example.de", "Kein CAA"),                                # new
        ], "2026-12-18T15:00:00Z")
        out = rank(cur, prev)
        st = {f.check: f.diff for f in out["findings"]}
        self.assertEqual(st, {"web.headers": "UNCHANGED", "ports.remote_access": "UNCHANGED",
                              "web.headers_weak": "CHANGED", "tls.expiring": "CHANGED", "nw.caa_missing": "NEW"})
        self.assertEqual([(c["title"], c["diff"]) for c in out["closed"]], [("Admin offen", "FIXED")])
        self.assertEqual(out["diff"]["counts"], {"NEW": 1, "CHANGED": 2, "UNCHANGED": 2, "FIXED": 1})
        html = render(load_config(), out, "en")
        for cls in ("d-NEW", "d-CHANGED", "d-UNCHANGED", "d-FIXED"):
            self.assertIn(f'class="tag {cls}"', html)
        self.assertIn("Compared with the scan of 2026-12-11", html)
        de = render(load_config(), out, "de")
        self.assertIn("BEHOBEN", de)
        self.assertIn("NEU", de)

    def test_two_findings_same_check_asset_one_gone_is_fixed(self):
        prev = as_run([F("web.exposed_path", "a:443", ".git"), F("web.exposed_path", "a:443", ".env")], "2026-12-11T09:00:00Z")
        cur = as_run([F("web.exposed_path", "a:443", ".git", severity="high")], "2026-12-18T09:00:00Z")
        out = rank(cur, prev)
        self.assertEqual(out["findings"][0].diff, "CHANGED")
        self.assertEqual([c["title"] for c in out["closed"]], [".env"])

    def test_first_run_has_no_badges(self):
        out = rank(as_run([F("web.headers", "a:443", "x")], "2026-12-18T09:00:00Z"))
        self.assertEqual(out["findings"][0].diff, "")
        self.assertNotIn("diff", out)

    def test_previous_picks_latest_run_file(self):
        cfg = load_config()
        with tempfile.TemporaryDirectory() as d:
            cfg.paths = {**cfg.paths, "data_dir": d}
            for ts in ("2026-12-11T090000Z", "2026-12-18T150000Z", "2026-12-13T120000Z"):
                save_run({"scan_date": ts, "findings": []}, Path(d) / "example.de" / f"{ts}.json")
            (Path(d) / "example.de" / "2026-12-19T000000Z.json.tmp").write_text("{broken")
            (Path(d) / "example.de" / "2026-12-19T000000Z.en.html").write_text("<html>")
            self.assertEqual(_previous(cfg, "example.de")["scan_date"], "2026-12-18T150000Z")


# ------------------------------------------------------------------ request log, redaction, dry run

class RedactTest(unittest.TestCase):
    def test_url(self):
        u = redact_url("https://h/p?a=1&token=abc&access_token=x&api_key=k&sig=s&q=ok")
        self.assertNotIn("abc", u)
        self.assertEqual(u.count(REDACTED.replace("[", "%5B")) + u.count(REDACTED), 4)
        self.assertIn("q=ok", u)
        self.assertIn("a=1", u)
        self.assertEqual(redact_url("https://crt.sh/?q=%25.x.de&output=json"), "https://crt.sh/?q=%25.x.de&output=json")
        self.assertNotIn("pw", redact_url("https://user:pw@h/"))

    def test_headers_and_text(self):
        h = redact_headers({"Authorization": "Bearer abc", "Cookie": "sid=1", "Origin": "https://o",
                            "Set-Cookie": "sid=supersecret; Path=/; Secure"})
        self.assertEqual((h["Authorization"], h["Cookie"], h["Origin"]), (REDACTED, REDACTED, "https://o"))
        self.assertTrue(h["Set-Cookie"].startswith("sid=sha256:"))
        self.assertNotIn("supersecret", h["Set-Cookie"])
        self.assertIn("Path=/; Secure", h["Set-Cookie"])
        self.assertEqual(redact_set_cookie("a=1"), redact_set_cookie("a=1"))  # stable hash
        self.assertNotIn("xyz", redact_text("GET / HTTP/1.1\nAuthorization: Basic xyz\nHost: h"))
        self.assertNotIn("eyJ", redact_text("token: Bearer eyJhbGciOi.payload.sig"))

    def test_body_preview_truncates_at_256(self):
        self.assertEqual(preview_body(None), "(none)")
        p = preview_body(b"x" * 300)
        self.assertTrue(p.startswith("x" * 256))
        self.assertIn("44 more bytes truncated", p)


def cfg_for_tests():
    cfg = load_config()
    cfg.rate["requests_per_second"] = 1000
    return cfg


class RequestLogTest(unittest.TestCase):
    def test_http_is_logged_redacted(self):
        cfg = cfg_for_tests()
        p = Prober(cfg, require_allowed(cfg, "benni.tech"))
        canned = {"url": "u", "status": 200, "headers": {}, "set_cookies": [], "body": b"12345"}
        with mock.patch.object(Prober, "_http_send", return_value=canned):
            p.http_get("https://benni.tech/x?token=abc", headers={"Origin": "https://nightwatch-probe.invalid"})
        with mock.patch.object(Prober, "_http_send", return_value=None):
            p.http_head("https://www.benni.tech/.env")
        self.assertEqual(len(p.log), 2)
        e = p.log[0]
        self.assertEqual((e["method"], e["status"], e["bytes"]), ("GET", 200, 5))
        self.assertNotIn("abc", e["url"])
        self.assertEqual(e["headers"], {"Origin": "https://nightwatch-probe.invalid"})
        self.assertIsInstance(e["ms"], int)
        self.assertEqual((p.log[1]["method"], p.log[1]["status"]), ("HEAD", None))
        for entry in p.log:
            self.assertEqual(validate(entry, SCHEMA["$defs"]["request"], SCHEMA), [])

    def test_refused_request_is_not_logged_or_sent(self):
        cfg = cfg_for_tests()
        p = Prober(cfg, require_allowed(cfg, "benni.tech"))
        with mock.patch.object(Prober, "_http_send") as send, self.assertRaises(NotAllowed):
            p.http_get("https://evil.example/", headers={"Origin": "x"})
        send.assert_not_called()
        self.assertEqual(p.log, [])

    def test_report_appendix(self):
        run = json.loads((FIX / "run_v1_example.json").read_text())
        for lang, head in (("en", "What was sent?"), ("de", "Was wurde gesendet?")):
            html = render(load_config(), rank(dict(run)), lang)
            self.assertIn(f"<details class='sent'><summary>{head} ({len(run['requests_log'])})", html)
            self.assertNotIn("supersecret", html)


class DryRunTest(unittest.TestCase):
    def test_zero_network_calls(self):
        def boom(*a, **kw):
            raise AssertionError("network used in --dry-run")
        out = io.StringIO()
        with mock.patch.object(socket, "socket", boom), mock.patch.object(socket, "create_connection", boom), \
                mock.patch.object(urllib.request, "urlopen", boom), \
                mock.patch("nightwatch.net.Prober._http_send", boom), mock.patch("subprocess.run", boom), \
                mock.patch("sys.stdout", out):
            rc = main(["run", "benni.tech", "--dry-run"])
        self.assertEqual(rc, 0)
        text = out.getvalue()
        self.assertIn("nothing was sent", text)
        self.assertIn("Origin: https://nightwatch-probe.invalid", text)
        self.assertIn("https://benni.tech/.well-known/security.txt", text)
        self.assertIn("https://mta-sts.benni.tech/.well-known/mta-sts.txt", text)
        self.assertIn("benni.tech:22", text)

    def test_every_client_request_is_in_scope_and_refused_domain_plans_nothing(self):
        cfg = load_config()
        consent = require_allowed(cfg, "benni.tech")
        plan = plan_requests(cfg, consent)
        from urllib.parse import urlsplit

        from nightwatch.config import host_in_scope
        for r in plan:
            if r["to_client"] and r["method"] in ("GET", "HEAD"):
                self.assertTrue(host_in_scope(consent, urlsplit(r["url"]).hostname), r["url"])
        self.assertIn("body: (none)", format_plan(plan, "benni.tech"))
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            self.assertEqual(main(["run", "evil.example", "--dry-run"]), 2)
        self.assertIn("REFUSED", err.getvalue())


# ------------------------------------------------------------------ report + schema

class ReportTest(unittest.TestCase):
    def test_standard_column_tooltip_and_appendix(self):
        run = rank(json.loads((FIX / "run_v1_example.json").read_text()))
        for lang in ("en", "de"):
            html = render(load_config(), run, lang)
            self.assertIn("<th>Standard</th>", html)
            self.assertIn('<abbr class="std" title="BSI CON.1: Kryptokonzept', html)
            self.assertIn(L[lang]["std_h"], html)
            for fw in standards.FRAMEWORKS:
                self.assertIn(L[lang]["std_text"][fw][0], html)
            for label in ("security.txt", "hsts-preload", "caa", "cookies", "cors", "mixed-content", "mta-sts"):
                self.assertIn(L[lang]["cov"][label], html)
        self.assertIn("domain is not on the preload list", render(load_config(), run, "en"))

    def test_language_parity_of_new_strings(self):
        self.assertEqual(set(L["en"]["cov"]), set(L["de"]["cov"]))
        self.assertEqual(set(L["en"]["err"]), set(L["de"]["err"]))
        self.assertEqual(len(L["en"]["checks"]), len(L["de"]["checks"]))


class SchemaTest(unittest.TestCase):
    def test_fixture_runs_validate(self):
        runs = [p for p in FIX.glob("*.json") if "scan_date" in json.loads(p.read_text())]
        self.assertTrue(runs)
        for p in runs:
            self.assertEqual(validate(json.loads(p.read_text()), SCHEMA), [], p.name)

    def test_live_scan_output_validates(self):
        """scan() (stubbed network) -> rank -> save: the run file a real `nightwatch run` writes."""
        from depth_fixture import build_run
        run = build_run()
        want = {"nw.security_txt_expired", "nw.hsts_not_preloaded", "nw.caa_missing", "nw.cookie_no_secure",
                "nw.cors_reflected_credentials", "nw.mixed_content_active", "nw.mta_sts_missing"}
        self.assertEqual(want - {f.check for f in run["findings"]}, set())
        with tempfile.TemporaryDirectory() as d:
            save_run(rank(run), Path(d) / "r.json")
            data = json.loads((Path(d) / "r.json").read_text())
        self.assertEqual(validate(data, SCHEMA), [])
        self.assertTrue(data["requests_log"])
        self.assertNotIn("supersecret", json.dumps(data))

    def test_ranked_and_saved_run_validates(self):
        run = rank(json.loads((FIX / "run_v1_example.json").read_text()),
                   json.loads((FIX / "run_v1_example.json").read_text()))
        with tempfile.TemporaryDirectory() as d:
            save_run(run, Path(d) / "r.json")
            data = json.loads((Path(d) / "r.json").read_text())
        self.assertEqual(validate(data, SCHEMA), [])
        self.assertEqual(data["diff"]["counts"]["UNCHANGED"], len(data["findings"]))

    def test_schema_rejects_bad_finding(self):
        run = json.loads((FIX / "run_v1_example.json").read_text())
        run["findings"][0]["severity"] = "critical"
        run["findings"][0]["surprise"] = 1
        errs = validate(run, SCHEMA)
        self.assertTrue(any("critical" in e for e in errs))
        self.assertTrue(any("surprise" in e for e in errs))


if __name__ == "__main__":
    unittest.main()
