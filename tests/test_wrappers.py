"""Wrapper-level tests: real subprocesses with fake tool binaries, DoH outages, scan() wiring.

Reviewer iteration 1 (PR #1): parser tests alone let tool failures through as clean
results. These tests go through run_testssl / run_ssh_audit / check_dns / scan / render.
"""
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from nightwatch import net, scan as scan_mod
from nightwatch.checks import dns_hygiene, ssh, tls
from nightwatch.config import Consent, load_config
from nightwatch.net import Prober
from nightwatch.rank import rank
from nightwatch.render import L, render

FIX = Path(__file__).parent / "fixtures"
CONSENT = Consent(domain="example.de", granted_by="o", granted_on="2026-12-13", contact="o@example.de", reference="test")
HOST, IP = "www.example.de", "93.184.215.14"  # public IP: passes the gate; the fake tools never connect

FAKE_TESTSSL = r'''#!/usr/bin/env bash
# fake testssl.sh: copy $FAKE_JSON to the --jsonfile path (if set), then exit $FAKE_RC
while [ $# -gt 0 ]; do
  if [ "$1" = "--jsonfile" ]; then out="$2"; shift; fi
  shift
done
if [ -n "$FAKE_JSON" ] && [ -n "$out" ]; then cat "$FAKE_JSON" > "$out"; fi
exit "${FAKE_RC:-0}"
'''

FAKE_SSH_AUDIT = r'''import os, sys
p = os.environ.get("FAKE_OUT")
if p:
    sys.stdout.write(open(p).read())
sys.exit(int(os.environ.get("FAKE_RC", "0")))
'''


def clean_rows():
    return json.loads((FIX / "testssl_clean.json").read_text())


class ToolCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.cfg = load_config()
        self.cfg.rate["requests_per_second"] = 1000
        self.cfg.scanner["use_testssl"] = True
        self.prober = Prober(self.cfg, CONSENT)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, text, exe=False):
        p = self.dir / name
        p.write_text(text)
        if exe:
            p.chmod(p.stat().st_mode | stat.S_IEXEC)
        return p


class RunTestsslTest(ToolCase):
    def run_fake(self, payload, rc=0):
        exe = self.write("testssl.sh", FAKE_TESTSSL, exe=True)
        env = {"FAKE_RC": str(rc)}
        if payload is not None:
            out = self.write("out.json", payload if isinstance(payload, str) else json.dumps(payload))
            env["FAKE_JSON"] = str(out)
        with mock.patch.object(tls, "testssl_bin", return_value=str(exe)), \
                mock.patch.object(tls, "missing_binaries", return_value=[]), \
                mock.patch.object(tls.shutil, "which", return_value="/usr/bin/dig"), \
                mock.patch.dict(os.environ, env):
            return tls.run_testssl(self.prober, self.cfg, HOST, IP, 443)

    def test_clean_full_output_is_a_checked_target(self):
        f, st = self.run_fake(clean_rows())
        self.assertEqual((f, st.get("findings"), "error" in st), ([], 0, False))

    def test_protocol_rows_only_and_exit_1_is_incomplete(self):  # Reviewer finding 1 repro
        rows = [r for r in clean_rows() if r["id"] in tls.PROTOCOLS]
        f, st = self.run_fake(rows, rc=1)
        self.assertEqual(f, [])
        self.assertEqual((st["error"], st["exit_code"]), ("incomplete_output", 1))
        self.assertNotIn("findings", st)

    def test_missing_cert_section_is_incomplete(self):
        rows = [r for r in clean_rows() if not r["id"].startswith("cert_")]
        self.assertEqual(self.run_fake(rows)[1]["error"], "incomplete_output")

    def test_missing_cipher_section_is_incomplete(self):
        rows = [r for r in clean_rows() if not r["id"].startswith("cipherlist_")]
        self.assertEqual(self.run_fake(rows)[1]["error"], "incomplete_output")

    def test_empty_array_is_incomplete_not_no_tls(self):  # Reviewer finding 2
        self.assertEqual(self.run_fake([])[1]["error"], "incomplete_output")

    def test_only_warn_row_is_incomplete_not_no_tls(self):  # Reviewer finding 2
        rows = [{"id": "scanProblem", "severity": "WARN", "finding": "some dependency failed"}]
        self.assertEqual(self.run_fake(rows, rc=1)[1]["error"], "incomplete_output")

    def test_explicit_no_tls_message(self):
        rows = [{"id": "optimal_proto", "severity": "WARN",
                 "finding": "192.0.2.20:443 doesn't seem to be a TLS/SSL enabled server."}]
        self.assertEqual(self.run_fake(rows)[1]["error"], "no_tls")

    def test_no_json_file_and_nonzero_exit(self):
        f, st = self.run_fake(None, rc=245)
        self.assertEqual((f, st["error"], st["exit_code"]), ([], "no_output", 245))

    def test_truncated_json(self):
        self.assertEqual(self.run_fake(json.dumps(clean_rows())[:500])[1]["error"], "invalid_output")

    def test_fatal_row(self):
        rows = [{"id": "scanProblem", "severity": "FATAL", "finding": "x" * 400}]
        st = self.run_fake(rows, rc=1)[1]
        self.assertEqual(st["error"], "tool_fatal")
        self.assertNotIn("xxx", json.dumps(st))

    def test_timeout(self):
        with mock.patch.object(tls, "testssl_bin", return_value="/x/testssl.sh"), \
                mock.patch.object(tls, "missing_binaries", return_value=[]), \
                mock.patch.object(tls.shutil, "which", return_value="/usr/bin/dig"), \
                mock.patch.object(tls.subprocess, "run", side_effect=subprocess.TimeoutExpired("x", 300)):
            self.assertEqual(tls.run_testssl(self.prober, self.cfg, HOST, IP, 443)[1]["error"], "timeout")

    def test_disabled_is_not_reported_as_not_installed(self):
        self.cfg.scanner["use_testssl"] = False
        self.assertEqual(tls.run_testssl(self.prober, self.cfg, HOST, IP, 443)[1]["error"], "disabled")

    def test_missing_dependencies_are_a_code_plus_detail(self):
        with mock.patch.object(tls, "testssl_bin", return_value="/x/testssl.sh"), \
                mock.patch.object(tls, "missing_binaries", return_value=["hexdump"]), \
                mock.patch.object(tls.shutil, "which", return_value="/usr/bin/dig"):
            st = tls.run_testssl(self.prober, self.cfg, HOST, IP, 443)[1]
        self.assertEqual((st["error"], st["detail"]), ("missing_deps", "hexdump"))


class RunSshAuditTest(ToolCase):
    def run_fake(self, stdout, rc=0):
        script = self.write("fake_ssh_audit.py", FAKE_SSH_AUDIT)
        env = {"FAKE_RC": str(rc), "FAKE_OUT": ""}
        if stdout is not None:
            env["FAKE_OUT"] = str(self.write("out.txt", stdout))
        with mock.patch.object(ssh, "ssh_audit_cmd", return_value=["python3-fake", str(script)]), \
                mock.patch.dict(os.environ, env):
            # run the fake through the real subprocess path (the interpreter is not sys.executable's -m form)
            real = subprocess.run
            with mock.patch.object(ssh.subprocess, "run",
                                   side_effect=lambda cmd, **kw: real([sys.executable, *cmd[1:]], **kw)):
                return ssh.run_ssh_audit(self.prober, HOST, IP, 22)

    def test_real_output_with_fail_exit_code(self):  # ssh-audit exits 3 when it has [fail] entries
        f, st = self.run_fake((FIX / "ssh_audit_openssh66.json").read_text(), rc=3)
        self.assertEqual(st["findings"], 2)
        self.assertNotIn("exit_code", st)

    def test_empty_output_with_nonzero_exit(self):
        f, st = self.run_fake(None, rc=1)
        self.assertEqual((f, st["error"]), ([], "no_output"))

    def test_partial_json(self):
        st = self.run_fake((FIX / "ssh_audit_openssh66.json").read_text()[:300], rc=1)[1]
        self.assertEqual(st["error"], "invalid_output")

    def test_no_banner_is_no_ssh(self):
        self.assertEqual(self.run_fake("{}")[1]["error"], "no_ssh")

    def test_crash_exit_code_is_kept(self):
        st = self.run_fake("", rc=70)[1]
        self.assertEqual((st["error"], st["exit_code"]), ("no_output", 70))

    def test_timeout(self):
        with mock.patch.object(ssh, "ssh_audit_cmd", return_value=["ssh-audit"]), \
                mock.patch.object(ssh.subprocess, "run", side_effect=subprocess.TimeoutExpired("x", 90)):
            self.assertEqual(ssh.run_ssh_audit(self.prober, HOST, IP, 22)[1]["error"], "timeout")


# ------------------------------------------------------------------ DNS: lookup failed vs. no record

def doh_answers(table):
    """Fake net._doh: table maps (name, rtype) -> DoH JSON, None = resolver unreachable. Default: NXDOMAIN."""
    return lambda name, rtype, ua: table.get((name, rtype), {"Status": 3}) if table is not None else None


def disc(mx=(), txt=(), dmarc=()):
    return {"domain": "example.de", "dns": {"mx": list(mx), "txt": list(txt), "dmarc": list(dmarc)}, "cname_only": []}


class DnsFailureTest(unittest.TestCase):
    def run_dns(self, d, table):
        with mock.patch.object(net, "_doh", side_effect=doh_answers(table)):
            return dns_hygiene.check_dns(CONSENT, d, dns_hygiene.DohResolver("ua"))

    def test_whole_run_outage_yields_error_and_no_findings(self):  # Reviewer finding 3, case 2
        f, st = self.run_dns(disc(), None)  # discovery saw nothing; resolver unreachable
        self.assertEqual(f, [])
        self.assertEqual(st["error"], "dns_lookup_failed")
        self.assertNotIn("findings", st)

    def test_outage_after_discovery_drops_dkim_finding(self):  # Reviewer finding 3, case 1
        f, st = self.run_dns(disc(mx=["10 mx.example.de"], txt=["v=spf1 mx -all"], dmarc=["v=DMARC1; p=reject"]), None)
        self.assertNotIn("mail.dkim_not_found", {x.check for x in f})
        self.assertEqual(st["error"], "dns_lookup_failed")

    def test_servfail_is_a_failure_not_an_empty_answer(self):
        table = {("example.de", "MX"): {"Status": 2}}
        f, st = self.run_dns(disc(), table)
        self.assertEqual((f, st["error"]), ([], "dns_lookup_failed"))

    def test_real_nxdomain_still_reports_missing_records(self):
        table = {("example.de", "MX"): {"Status": 0, "Answer": [{"type": 15, "data": "10 mx.example.de."}]},
                 ("example.de", "TXT"): {"Status": 0}}
        f, st = self.run_dns(disc(), table)  # _dmarc and DKIM selectors: NXDOMAIN
        self.assertEqual({x.check for x in f}, {"mail.spf_missing", "mail.dmarc_missing", "mail.dkim_not_found"})
        self.assertEqual(st["findings"], 3)
        self.assertNotIn("error", st)

    def test_failed_dmarc_lookup_keeps_spf_verdict(self):
        table = {("example.de", "MX"): {"Status": 0, "Answer": [{"type": 15, "data": "10 mx.example.de."}]},
                 ("example.de", "TXT"): {"Status": 0}, ("_dmarc.example.de", "TXT"): None}
        with mock.patch.object(net, "_doh", side_effect=lambda n, t, ua: table.get((n, t), {"Status": 3})):
            f, st = dns_hygiene.check_dns(CONSENT, disc(), dns_hygiene.DohResolver("ua"))
        self.assertIn("mail.spf_missing", {x.check for x in f})
        self.assertNotIn("mail.dmarc_missing", {x.check for x in f})
        self.assertEqual(st["error"], "dns_lookup_failed")

    def test_dangling_cname_not_claimed_when_lookup_fails(self):
        d = disc(mx=["10 mx.example.de"], txt=["v=spf1 mx -all"], dmarc=["v=DMARC1; p=reject"])
        d["cname_only"] = [{"host": "old.example.de", "cname": ["gone.herokuapp.com"]}]
        f, st = self.run_dns(d, None)
        self.assertNotIn("dns.dangling_cname", {x.check for x in f})

    def test_loose_dns_helper_still_returns_empty_on_failure(self):  # discovery keeps its behaviour
        with mock.patch.object(net, "_doh", return_value=None):
            self.assertEqual(net.dns("example.de", "A", "ua"), [])
            with self.assertRaises(net.DnsLookupError):
                net.dns_strict("example.de", "A", "ua")


# ------------------------------------------------------------------ scan() wiring

class ScanWiringTest(unittest.TestCase):
    def test_ports_route_to_the_right_tools_and_coverage_is_filled(self):
        cfg = load_config()
        cfg.rate["requests_per_second"] = 1000
        d = disc()
        d["hosts"] = [{"host": HOST, "a": [IP], "aaaa": []}]
        ports = [{"port": 22, "banner": "SSH-2.0-OpenSSH_9.6"}, {"port": 443, "banner": ""},
                 {"port": 8443, "banner": ""}, {"port": 2222, "banner": "SSH-2.0-dropbear"}]
        ssl_st = lambda p, c, h, ip, port: ([], {"target": f"{h}:{port}", "tool": "testssl.sh", "error": "incomplete_output"})
        ssh_st = lambda p, h, ip, port: ([], {"target": f"{h}:{port}", "tool": "ssh-audit", "findings": 0})
        with mock.patch.object(scan_mod, "scan_ports", return_value=ports), \
                mock.patch.object(scan_mod, "scan_web", return_value=([], {})), \
                mock.patch.object(scan_mod, "scan_tls", return_value=([], {})), \
                mock.patch.object(scan_mod, "run_testssl", side_effect=ssl_st) as rt, \
                mock.patch.object(scan_mod, "run_ssh_audit", side_effect=ssh_st) as rs, \
                mock.patch.object(scan_mod, "check_dns",
                                  return_value=([], {"target": "example.de", "tool": "dns", "error": "dns_lookup_failed"})):
            out = scan_mod.scan(cfg, CONSENT, d, resolver=object())
        self.assertEqual(sorted(c.args[-1] for c in rt.call_args_list), [443, 8443])
        self.assertEqual(sorted(c.args[-1] for c in rs.call_args_list), [22, 2222])
        cov = out["coverage"]
        self.assertEqual([c["target"] for c in cov["testssl.sh"]], [f"{HOST}:443", f"{HOST}:8443"])
        self.assertEqual(len(cov["ssh-audit"]), 2)
        self.assertEqual(cov["dns"][0]["error"], "dns_lookup_failed")
        self.assertEqual({c["target"] for c in cov["headers"]}, {f"{HOST}:443", f"{HOST}:8443"})
        # every testssl run failed -> no version claimed (nit)
        self.assertIsNone(out["tools"]["testssl.sh"])
        self.assertEqual(out["tools"]["ssh-audit"], ssh.PINNED)


# ------------------------------------------------------------------ localized error reasons

CODES = ("not_installed", "disabled", "missing_deps", "timeout", "tool_failed", "no_output", "invalid_output",
         "incomplete_output", "tool_fatal", "no_tls", "no_ssh", "dns_lookup_failed")
ENGLISH_LEAKS = ("no TLS", "no SSH", "not installed", "missing", "incomplete", "timed out", "lookup",
                 "TimeoutExpired", "JSONDecodeError", "OSError", "ValueError", "exit code", "target(s)",
                 "finding(s)", "best effort")
EXC_NAMES = ("TimeoutExpired", "JSONDecodeError", "OSError", "ValueError", "FileNotFoundError", "DnsLookupError")


class LocalizedErrorTest(unittest.TestCase):
    def test_every_code_is_translated_in_both_languages(self):
        for lg in ("de", "en"):
            self.assertEqual(set(L[lg]["err"]), set(CODES), lg)

    def test_reports_carry_no_english_or_exception_names(self):
        cfg = load_config()
        cfg.llm["enabled"] = False
        run = rank({"domain": "example.de", "scan_date": "2026-12-14", "findings": []})
        run["coverage"] = {
            "testssl.sh": [{"target": f"h{i}.example.de:443", "error": c, "exit_code": 1, "detail": "hexdump"
                            if c == "missing_deps" else None} for i, c in enumerate(CODES)],
            "ssh-audit": [{"target": "h.example.de:22", "error": "no_ssh"}],
            "dns": [{"target": "example.de", "error": "dns_lookup_failed"}],
            "headers": [{"target": "a.example.de:443", "findings": 1}, {"target": "b.example.de:443", "findings": 1}]}
        de, en = render(cfg, run, "de"), render(cfg, run, "en")
        for s in ENGLISH_LEAKS:
            self.assertNotIn(s, de, s)
        for s in EXC_NAMES:
            self.assertNotIn(s, en, s)
        self.assertIn("nicht durchgeführt bei h9.example.de:443: kein TLS-Handshake auf diesem Port (Exit-Code 1)", de)
        self.assertIn("benötigte Programme fehlen (hexdump, Exit-Code 1)", de)
        self.assertIn("2 Ziele geprüft, 2 Funde", de)
        self.assertIn("not run on h7.example.de:443: incomplete output (check stopped partway) (exit code 1)", en)
        self.assertIn("2 targets checked, 2 findings", en)


if __name__ == "__main__":
    unittest.main()
