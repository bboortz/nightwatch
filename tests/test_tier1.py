"""Tier 1 tools: canned tool output -> findings, allowlist gate, rank + render integration."""
import json
import unittest
from pathlib import Path
from unittest import mock

from nightwatch.checks import dns_hygiene, headers, ssh, tls
from nightwatch.config import Consent, NotAllowed, load_config
from nightwatch.model import CONFIRMED, LIKELY, TEXT_FIELDS
from nightwatch.rank import rank
from nightwatch.render import render

FIX = Path(__file__).parent / "fixtures"
CONSENT = Consent(domain="example.de", granted_by="o", granted_on="2026-12-13", contact="o@example.de", reference="test")


def load(name):
    return json.loads((FIX / name).read_text())


def checks(findings):
    return {f.check for f in findings}


class EnglishMixin:
    def assert_english(self, findings):
        self.assertTrue(findings)
        for f in findings:
            en = f.i18n.get("en", {})
            self.assertEqual(set(TEXT_FIELDS) - set(en), set(), f.check)
            self.assertEqual(len(en["fix_steps"]), len(f.fix_steps), f.check)


# ------------------------------------------------------------------ testssl.sh

class TestsslTest(unittest.TestCase, EnglishMixin):
    def rows(self, **override):
        rows = load("testssl_clean.json")
        for r in rows:
            if r["id"] in override:
                r["finding"], r["severity"] = override[r["id"]]
        return rows

    def test_clean_endpoint_has_no_findings(self):  # real benni.tech output, 2026-12-13
        f, err = tls.parse_testssl(self.rows(), "host.example", 443)
        self.assertEqual((f, err), ([], None))

    def test_port_without_tls_is_an_error_not_clean(self):  # real trx.benni.tech:443 behaviour
        rows = self.rows(TLS1_2=("not offered", "MEDIUM"), TLS1_3=("not offered", "LOW"))
        rows.append({"id": "optimal_proto", "severity": "WARN",
                     "finding": "192.0.2.20:443 doesn't seem to be a TLS/SSL enabled server."})
        f, err = tls.parse_testssl(rows, "h.example", 443)
        self.assertEqual(f, [])
        self.assertEqual(err, "no_tls")
        f, err = tls.parse_testssl([r for r in rows if r["id"] != "optimal_proto"], "h.example", 443)
        self.assertEqual(err, "no_tls")  # all six protocol rows present and "not offered"

    def test_deprecated_protocols(self):
        f, _ = tls.parse_testssl(self.rows(TLS1=("offered", "LOW"), TLS1_1=("offered (deprecated)", "LOW")), "h.example", 443)
        self.assertEqual(checks(f), {"tls.old_protocols"})
        self.assertIn("TLS 1.0, TLS 1.1", f[0].evidence)
        self.assertEqual(f[0].severity, "medium")
        self.assertEqual(f[0].asset, "h.example:443")

    def test_sslv3_is_high(self):
        f, _ = tls.parse_testssl(self.rows(SSLv3=("offered", "HIGH")), "h.example", 443)
        self.assertEqual(f[0].severity, "high")

    def test_weak_ciphers_take_worst_severity(self):
        f, _ = tls.parse_testssl(self.rows(cipherlist_3DES_IDEA=("offered", "MEDIUM"),
                                           cipherlist_EXPORT=("offered", "CRITICAL")), "h.example", 8443)
        self.assertEqual(checks(f), {"tls.weak_ciphers"})
        self.assertEqual(f[0].severity, "high")
        self.assertIn("EXPORT", f[0].evidence)

    def test_cert_quality_but_not_validity_or_expiry(self):
        f, _ = tls.parse_testssl(self.rows(cert_signatureAlgorithm=("SHA1 with RSA", "MEDIUM"),
                                           cert_chain_of_trust=("failed (chain incomplete)", "CRITICAL"),
                                           cert_expirationStatus=("expired", "CRITICAL")), "h.example", 443)
        self.assertEqual(checks(f), {"tls.cert_quality"})
        self.assertIn("cert_signatureAlgorithm", f[0].evidence)
        self.assertNotIn("chain", f[0].evidence)  # owned by scan.scan_tls

    def test_fatal_scan_problem_is_an_error_not_a_clean_result(self):
        rows = [{"id": "scanProblem", "severity": "FATAL", "finding": "Neither 'dig', 'host', 'drill' nor 'nslookup' is present"}]
        f, err = tls.parse_testssl(rows, "h.example", 443)
        self.assertEqual(f, [])
        self.assertEqual(err, "tool_fatal")  # raw tool text never reaches the report

    def test_english_text(self):
        f, _ = tls.parse_testssl(self.rows(TLS1=("offered", "LOW"), cipherlist_LOW=("offered", "HIGH"),
                                           cert_keySize=("RSA 1024 bits", "HIGH")), "h.example", 443)
        self.assertEqual(len(f), 3)
        self.assert_english(f)


# ------------------------------------------------------------------ ssh-audit

class SshAuditTest(unittest.TestCase, EnglishMixin):
    def test_openssh_66_weak_algorithms_and_age(self):  # real trx.benni.tech output, 2026-12-13
        f = ssh.parse_ssh_audit(load("ssh_audit_openssh66.json"), "trx.example.de", 22)
        self.assertEqual(checks(f), {"ssh.weak_algorithms", "ssh.outdated"})
        weak = next(x for x in f if x.check == "ssh.weak_algorithms")
        for alg in ("ssh-dss", "diffie-hellman-group1-sha1", "hmac-sha1"):
            self.assertIn(alg, weak.evidence)
        self.assertNotIn("chacha20", weak.evidence)  # "warning" level is not reported
        self.assertEqual(weak.confidence, CONFIRMED)
        old = next(x for x in f if x.check == "ssh.outdated")
        self.assertEqual(old.confidence, LIKELY)  # banner-based: distributions backport fixes
        self.assert_english(f)

    def test_modern_server_is_clean(self):
        data = {"banner": {"software": "OpenSSH_9.6", "raw": "SSH-2.0-OpenSSH_9.6"},
                "recommendations": {"warning": {"del": {"kex": [{"name": "x", "notes": ""}]}}}, "cves": []}
        self.assertEqual(ssh.parse_ssh_audit(data, "h.example", 22), [])

    def test_never_runs_rate_test_or_logs_in(self):
        self.assertIn("--skip-rate-test", ssh.ARGS)


# ------------------------------------------------------------------ security headers

GOOD = {"strict-transport-security": "max-age=63072000", "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
        "x-frame-options": "DENY", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer"}


class HeadersTest(unittest.TestCase, EnglishMixin):
    def test_all_good(self):
        self.assertEqual(headers.evaluate_headers(GOOD), ([], []))

    def test_all_missing(self):
        missing, weak = headers.evaluate_headers({})
        self.assertEqual(set(missing), set(headers.HEADERS))

    def test_misconfigurations(self):
        h = dict(GOOD, **{"strict-transport-security": "max-age=300",
                          "content-security-policy": "script-src 'self' 'unsafe-inline'",
                          "x-frame-options": "ALLOW-FROM https://a.example", "x-content-type-options": "yes",
                          "referrer-policy": "unsafe-url"})
        missing, weak = headers.evaluate_headers(h)
        self.assertEqual(missing, [])
        self.assertEqual({w[0] for w in weak}, set(headers.HEADERS))

    def test_nonce_neutralises_unsafe_inline_and_frame_ancestors_replaces_xfo(self):
        h = {k: v for k, v in GOOD.items() if k != "x-frame-options"}
        h["content-security-policy"] = "script-src 'nonce-abc' 'unsafe-inline'; frame-ancestors 'self'"
        self.assertEqual(headers.evaluate_headers(h), ([], []))

    def test_only_2xx_is_judged(self):
        self.assertEqual(headers.header_findings("h.example", 443, "https://h.example/", 301, {}), [])

    def test_findings_and_english(self):
        f = headers.header_findings("h.example", 443, "https://h.example/", 200,
                                    {"strict-transport-security": "max-age=60"})
        self.assertEqual(checks(f), {"web.headers", "web.headers_weak"})
        self.assert_english(f)


# ------------------------------------------------------------------ DNS hygiene

class FakeResolver:
    def __init__(self, records=None, rcodes=None):
        self.records, self.rcodes, self.asked = records or {}, rcodes or {}, []

    def lookup(self, name, rtype):
        self.asked.append((name, rtype))
        return self.records.get((name, rtype), [])

    def rcode(self, name):
        return self.rcodes.get(name, 3)


def disc(**dns):
    base = {"mx": ["10 mx.example.de"], "txt": ["v=spf1 mx -all"],
            "dmarc": ["v=DMARC1; p=reject"]}
    base.update(dns)
    return {"domain": "example.de", "dns": base, "cname_only": []}


DKIM = {("selector1._domainkey.example.de", "TXT"): ["v=DKIM1; k=rsa; p=MIIB"]}


class DnsHygieneTest(unittest.TestCase, EnglishMixin):
    def run_dns(self, d, records=None, rcodes=None):
        return dns_hygiene.check_dns(CONSENT, d, FakeResolver({**DKIM, **(records or {})}, rcodes))

    def test_clean_domain(self):
        f, st = self.run_dns(disc())
        self.assertEqual(f, [])
        self.assertEqual(st["dkim_selectors"], ["selector1"])

    def test_spf_variants(self):
        self.assertIn("mail.spf_missing", checks(self.run_dns(disc(txt=[]))[0]))
        self.assertIn("mail.spf_multiple", checks(self.run_dns(disc(txt=["v=spf1 -all", "v=spf1 mx ~all"]))[0]))
        self.assertIn("mail.spf_weak", checks(self.run_dns(disc(txt=["v=spf1 mx ?all"]))[0]))
        self.assertIn("mail.spf_weak", checks(self.run_dns(disc(txt=["v=spf1 mx"]))[0]))
        self.assertNotIn("mail.spf_weak", checks(self.run_dns(disc(txt=["v=spf1 include:_spf.example.net ~all"]))[0]))

    def test_spf_lookup_limit_counts_nested_includes(self):
        nested = {(f"i{n}.example.net", "TXT"): ["v=spf1 a mx include:deep.example.net -all"] for n in range(4)}
        nested[("deep.example.net", "TXT")] = ["v=spf1 a mx -all"]
        rec = "v=spf1 " + " ".join(f"include:i{n}.example.net" for n in range(4)) + " -all"
        f, _ = self.run_dns(disc(txt=[rec]), nested)
        over = [x for x in f if x.check == "mail.spf_too_many_lookups"]
        self.assertTrue(over)
        self.assertIn("lookups", over[0].i18n["en"]["evidence"])

    def test_dmarc_policy_strength(self):
        self.assertIn("mail.dmarc_missing", checks(self.run_dns(disc(dmarc=[]))[0]))
        self.assertIn("mail.dmarc_none", checks(self.run_dns(disc(dmarc=["v=DMARC1; p=none"]))[0]))
        self.assertIn("mail.dmarc_partial", checks(self.run_dns(disc(dmarc=["v=DMARC1; p=reject; pct=20"]))[0]))

    def test_dkim_not_found_is_likely_and_only_for_mail_domains(self):
        f, _ = dns_hygiene.check_dns(CONSENT, disc(), FakeResolver())
        dk = [x for x in f if x.check == "mail.dkim_not_found"]
        self.assertEqual(len(dk), 1)
        self.assertEqual(dk[0].confidence, LIKELY)
        f, _ = dns_hygiene.check_dns(CONSENT, disc(mx=[]), FakeResolver())
        self.assertNotIn("mail.dkim_not_found", checks(f))

    def test_dangling_cname(self):
        d = disc()
        d["cname_only"] = [{"host": "old.example.de", "cname": ["gone-app.azurewebsites.net"]},
                           {"host": "live.example.de", "cname": ["cdn.example.net"]},
                           {"host": "flaky.example.de", "cname": ["timeout.example.net"]}]
        f, _ = self.run_dns(d, {("cdn.example.net", "A"): ["192.0.2.1"]}, {"timeout.example.net": None})
        dang = [x for x in f if x.check == "dns.dangling_cname"]
        self.assertEqual([x.asset for x in dang], ["old.example.de"])  # resolver errors are not claims
        self.assertEqual((dang[0].severity, dang[0].confidence, dang[0].area), ("high", LIKELY, "dns"))

    def test_english_text(self):
        d = disc(txt=["v=spf1 +all", "v=spf1 a"], dmarc=["v=DMARC1; p=none"])
        d["cname_only"] = [{"host": "old.example.de", "cname": ["x.example.net"]}]
        f, _ = dns_hygiene.check_dns(CONSENT, d, FakeResolver())
        self.assert_english(f)
        self.assert_english(self.run_dns(disc(txt=[], dmarc=[]))[0])
        self.assert_english(self.run_dns(disc(dmarc=["v=DMARC1; p=quarantine; pct=50"]))[0])


# ------------------------------------------------------------------ allowlist gate

class GateTest(unittest.TestCase):
    def test_dns_hygiene_refuses_out_of_scope_before_any_lookup(self):
        r = FakeResolver()
        d = {"domain": "other.example", "dns": {"mx": ["x"]}, "cname_only": []}
        with self.assertRaises(NotAllowed):
            dns_hygiene.check_dns(CONSENT, d, r)
        self.assertEqual(r.asked, [])
        d = disc()
        d["cname_only"] = [{"host": "evil.example", "cname": ["x.example.net"]}]
        with self.assertRaises(NotAllowed):
            dns_hygiene.check_dns(CONSENT, d, r)
        self.assertEqual(r.asked, [])

    def _prober(self):
        from nightwatch.net import Prober
        cfg = load_config()
        cfg.rate["requests_per_second"] = 1000
        return Prober(cfg, CONSENT), cfg

    def test_external_tools_gated_before_subprocess(self):
        p, cfg = self._prober()
        with mock.patch("subprocess.run") as run, \
                mock.patch.object(tls, "testssl_bin", return_value="/x/testssl.sh"), \
                mock.patch.object(tls, "missing_binaries", return_value=[]), \
                mock.patch("shutil.which", return_value="/usr/bin/dig"), \
                mock.patch.object(ssh, "ssh_audit_cmd", return_value=["ssh-audit"]):
            for host, ip in (("evil.example", "198.51.100.1"), ("www.example.de", "10.0.0.5"),
                             ("www.example.de", "100.64.1.1")):
                with self.assertRaises(NotAllowed):
                    tls.run_testssl(p, cfg, host, ip, 443)
                with self.assertRaises(NotAllowed):
                    ssh.run_ssh_audit(p, host, ip, 22)
            run.assert_not_called()

    def test_every_prober_primitive_is_gated(self):
        p, _ = self._prober()
        calls = (lambda: p.tcp_open("evil.example", 22), lambda: p.banner("evil.example", 22),
                 lambda: p.http_get("https://evil.example/"), lambda: p.tls_cert("evil.example"),
                 lambda: p.authorize("evil.example"), lambda: p.tcp_open("www.example.de", 22, "192.168.1.3"))
        with mock.patch("socket.create_connection") as conn, mock.patch("urllib.request.OpenerDirector.open") as op:
            for c in calls:
                with self.assertRaises(NotAllowed):
                    c()
            conn.assert_not_called()
            op.assert_not_called()

    def test_testssl_args_are_non_intrusive(self):
        self.assertNotIn("-U", tls.ARGS)
        self.assertNotIn("-e", tls.ARGS)
        self.assertTrue({"-p", "-s", "-S"} <= set(tls.ARGS))


# ------------------------------------------------------------------ rank + render integration

class IntegrationTest(unittest.TestCase):
    def setUp(self):
        self.cfg = load_config()
        self.cfg.llm["enabled"] = False

    def findings(self):
        f = ssh.parse_ssh_audit(load("ssh_audit_openssh66.json"), "trx.example.de", 22)
        rows = load("testssl_clean.json")
        next(r for r in rows if r["id"] == "TLS1").update(finding="offered", severity="LOW")
        f += tls.parse_testssl(rows, "example.de", 443)[0]
        f += headers.header_findings("example.de", 443, "https://example.de/", 200, {})
        d = disc(dmarc=[])
        d["cname_only"] = [{"host": "old.example.de", "cname": ["gone.herokuapp.com"]}]
        f += dns_hygiene.check_dns(CONSENT, d, FakeResolver(DKIM))[0]
        return f

    def test_ranked_alongside_existing_findings(self):
        run = rank({"domain": "example.de", "scan_date": "2026-12-13", "findings": self.findings()})
        self.assertEqual(run["traffic_light"], "yellow")  # dangling CNAME is high but only "likely"
        order = [f.check for f in run["findings"]]
        self.assertEqual(order[0], "dns.dangling_cname")
        self.assertLess(order.index("ssh.weak_algorithms"), order.index("web.headers"))

    def test_rendered_in_both_languages_with_coverage(self):
        run = rank({"domain": "example.de", "scan_date": "2026-12-13", "findings": self.findings()})
        run["coverage"] = {"testssl.sh": [{"target": "example.de:443", "findings": 1}],
                           "ssh-audit": [{"target": "trx.example.de:22", "findings": 2}],
                           "headers": [{"target": "example.de:443", "findings": 1}],
                           "dns": [{"target": "example.de", "findings": 2, "dkim_selectors": ["selector1"]}]}
        en, de = render(self.cfg, run, "en"), render(self.cfg, run, "de")
        for s in ("SSH server offers insecure algorithms", "Dangling DNS record", "Outdated encryption protocols",
                  "Website security headers are missing", "No DMARC record", "TLS deep check (testssl.sh)",
                  "DKIM selectors found: selector1"):
            self.assertIn(s, en)
        for s in ("SSH-Server bietet unsichere Algorithmen an", "Verwaister DNS-Eintrag", "SSH-Konfiguration (ssh-audit)",
                  "1 Ziel geprüft, 1 Fund", "2 Funde"):
            self.assertIn(s, de)

    def test_clean_tool_is_stated_and_errors_are_visible(self):
        run = rank({"domain": "example.de", "scan_date": "2026-12-13", "findings": []})
        run["coverage"] = {"testssl.sh": [{"target": "example.de:443", "error": "missing_deps", "detail": "hexdump"}],
                           "ssh-audit": [], "headers": [{"target": "example.de:443", "findings": 0}]}
        en = render(self.cfg, run, "en")
        self.assertIn("not fully checked on example.de:443: required programs missing (hexdump)", en)
        self.assertIn("SSH configuration (ssh-audit): no matching target found", en)
        self.assertIn("1 target checked, 0 findings", en)


if __name__ == "__main__":
    unittest.main()
