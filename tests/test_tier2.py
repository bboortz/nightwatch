"""Tier 2: crt.sh discovery feed, exposed-path probe, allowlist gate, graceful failures.

The exposed-path tests run the real Prober (scope gate, rate limiter, urllib)
against a local fixture HTTP server, so content-type handling is exercised
end to end, not just status codes.
"""
import http.client
import io
import json
import re
import socket
import tempfile
import textwrap
import threading
import time
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from nightwatch import ctlog
from nightwatch.checks import exposed_paths as ep
from nightwatch.config import NotAllowed, host_in_scope, load_config, require_allowed
from nightwatch.discover import discover
from nightwatch.model import CONFIRMED, LIKELY, TEXT_FIELDS
from nightwatch.net import Prober, fetch_public
from nightwatch.rank import rank
from nightwatch.render import render
from nightwatch.scan import scan


def make_cfg(extra_entry: str = "", rate: str = "") -> object:
    d = tempfile.mkdtemp()
    p = Path(d) / "c.toml"
    p.write_text(textwrap.dedent(f"""
        [scanner]
        contact = "scan@example.org"
        user_agent = "nightwatch-test (contact: scan@example.org)"
        [rate]
        requests_per_second = 1000
        max_hosts = 25
        http_timeout = 2
        {rate}
        [[allowlist]]
        domain = "example.de"
        granted_by = "Owner"
        granted_on = "2026-12-14"
        contact = "o@example.de"
        reference = "test"
        ip_ranges = ["127.0.0.1/32"]
        {extra_entry}
        """))
    return load_config(p)


# ------------------------------------------------------------------ crt.sh client

CRT_ROWS = [
    {"name_value": "example.de\nwww.example.de", "common_name": "example.de"},
    {"name_value": "*.example.de", "common_name": "*.example.de"},
    {"name_value": "WWW.Example.DE.\nmail.example.de", "common_name": "mail.example.de"},
    {"name_value": "hostmaster@example.de", "common_name": "hostmaster@example.de"},
    {"name_value": "shop.other-company.com\nexample.de.evil.com", "common_name": "shop.other-company.com"},
    {"name_value": "*.*.dev.example.de\nnot a host", "common_name": ""},
]


def fetch_returning(payload: bytes):
    calls = []

    def fetch(url, ua, timeout=30):
        calls.append(url)
        return payload
    return fetch, calls


def fetch_raising(*excs):
    seq = list(excs)
    calls = []

    def fetch(url, ua, timeout=30):
        calls.append(url)
        e = seq.pop(0)
        if isinstance(e, bytes):
            return e
        raise e
    return fetch, calls


def http_error(code):
    return urllib.error.HTTPError("https://crt.sh/", code, "err", {}, io.BytesIO(b""))


class CrtshClientTest(unittest.TestCase):
    def test_happy_path_dedups_strips_wildcards_and_filters_to_domain(self):
        fetch, calls = fetch_returning(json.dumps(CRT_ROWS).encode())
        names, st = ctlog.query("example.de", "ua", fetch=fetch)
        self.assertEqual(names, {"example.de", "www.example.de", "mail.example.de", "dev.example.de"})
        self.assertEqual(calls, ["https://crt.sh/?q=%25.example.de&output=json"])
        self.assertEqual(st["names"], 4)
        self.assertEqual(st["other_domains"], 2)  # counted, never stored
        self.assertNotIn("error", st)
        self.assertNotIn("shop.other-company.com", json.dumps(st))

    def test_empty_result_is_a_clean_run_not_an_error(self):
        fetch, _ = fetch_returning(b"[]")
        names, st = ctlog.query("example.de", "ua", fetch=fetch)
        self.assertEqual((names, st["names"], "error" in st), (set(), 0, False))

    def test_5xx_is_retried_then_reported_as_not_run(self):
        fetch, calls = fetch_raising(http_error(502), http_error(503))
        names, st = ctlog.query("example.de", "ua", fetch=fetch, sleep=lambda s: None)
        self.assertEqual(names, set())
        self.assertEqual((st["error"], st["http_status"]), ("http_5xx", 503))
        self.assertEqual(len(calls), 2)

    def test_5xx_then_success(self):
        fetch, calls = fetch_raising(http_error(502), json.dumps(CRT_ROWS).encode())
        names, st = ctlog.query("example.de", "ua", fetch=fetch, sleep=lambda s: None)
        self.assertEqual(st["names"], 4)
        self.assertEqual(len(calls), 2)

    def test_404_is_retried(self):  # crt.sh overload symptom; "no results" is []
        fetch, calls = fetch_raising(http_error(404), b"[]")
        _, st = ctlog.query("example.de", "ua", fetch=fetch, sleep=lambda s: None)
        self.assertEqual((st["names"], len(calls)), (0, 2))

    def test_429_not_retried(self):
        fetch, calls = fetch_raising(http_error(429))
        _, st = ctlog.query("example.de", "ua", fetch=fetch, sleep=lambda s: None)
        self.assertEqual((st["error"], st["http_status"], len(calls)), ("http_4xx", 429, 1))

    def test_garbage_response(self):
        fetch, _ = fetch_returning(b"<html>crt.sh is overloaded</html>")
        _, st = ctlog.query("example.de", "ua", fetch=fetch)
        self.assertEqual(st["error"], "invalid_response_not_json")

    def test_slow_crtsh_times_out(self):
        """Real socket timeout through net.fetch_public against a local server that stalls."""
        class Slow(BaseHTTPRequestHandler):
            def do_GET(self):
                time.sleep(1.5)
                try:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"[]")
                except OSError:
                    pass

            def log_message(self, *a):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Slow)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            local = f"http://127.0.0.1:{srv.server_address[1]}/"
            t0 = time.monotonic()
            names, st = ctlog.query("example.de", "ua", timeout=0.3,
                                    fetch=lambda url, ua, timeout: fetch_public(local, ua, timeout=timeout))
            self.assertLess(time.monotonic() - t0, 1.4)
            self.assertEqual(names, set())
            self.assertEqual((st["error"], st["timeout_s"]), ("timeout", 0.3))
        finally:
            srv.shutdown()
            srv.server_close()


# ------------------------------------------------------------------ discovery + allowlist gate

def fake_resolve(table):
    def resolve(name, rtype):
        return table.get((name, rtype), [])
    return resolve


class DiscoveryGateTest(unittest.TestCase):
    RES = staticmethod(fake_resolve({("example.de", "A"): ["192.0.2.1"], ("www.example.de", "A"): ["192.0.2.1"],
                        ("shop.example.de", "A"): ["192.0.2.9"], ("a.legacy.example.de", "A"): ["192.0.2.7"]}))

    def run_discover(self, cfg, crt_names, crt_status=None):
        consent = require_allowed(cfg, "example.de")
        st = crt_status or {"target": "example.de", "tool": "crt.sh", "names": len(crt_names),
                            "other_domains": 0, "findings": 0}
        return consent, discover(cfg, consent, crtsh=lambda d: (set(crt_names), st),
                                 subfinder=lambda d: (set(), None, {}), resolve=self.RES, rcode=lambda h: 3)

    def test_ct_names_feed_the_pipeline(self):
        consent, disc = self.run_discover(make_cfg(), {"www.example.de", "stale.example.de"})
        hosts = {h["host"]: h["source"] for h in disc["hosts"]}
        self.assertEqual(hosts["www.example.de"], "ct")
        self.assertEqual(disc["coverage"]["crt.sh"][0]["stale"], 1)  # CT name without DNS
        self.assertEqual(disc["not_scanned"], [])

    def test_excluded_subdomain_is_discovered_but_not_scanned(self):
        cfg = make_cfg('exclude_hosts = ["shop.example.de", "*.legacy.example.de"]')
        consent, disc = self.run_discover(cfg, {"shop.example.de", "a.legacy.example.de", "www.example.de"})
        hosts = {h["host"] for h in disc["hosts"]}
        self.assertNotIn("shop.example.de", hosts)
        self.assertNotIn("a.legacy.example.de", hosts)
        self.assertEqual({(x["host"], x["reason"]) for x in disc["not_scanned"]},
                         {("shop.example.de", "not_allowlisted"), ("a.legacy.example.de", "not_allowlisted")})
        # and the gate itself refuses it, so nothing downstream can bypass discovery
        self.assertFalse(host_in_scope(consent, "shop.example.de"))
        p = Prober(cfg, consent)
        with self.assertRaises(NotAllowed):
            p.http_head("https://shop.example.de/.env")
        with self.assertRaises(NotAllowed):
            p.tcp_open("a.legacy.example.de", 443, "192.0.2.7")
        self.assertEqual(p.count, 0)

    def test_scan_never_touches_not_scanned_hosts(self):
        cfg = make_cfg('exclude_hosts = ["shop.example.de"]')
        consent = require_allowed(cfg, "example.de")
        # a hand-built discovery result that wrongly lists the excluded host must still be refused
        # by the gate before the first packet (public IP so the private-IP skip does not kick in first)
        disc = {"domain": "example.de", "dns": {}, "cname_only": [],
                "hosts": [{"host": "shop.example.de", "a": ["9.9.9.9"], "aaaa": []}]}
        with self.assertRaises(NotAllowed):
            scan(cfg, consent, disc, resolver=None)

    def test_host_cap_is_reported(self):
        cfg = make_cfg(rate="")
        cfg.rate["max_hosts"] = 1
        _, disc = self.run_discover(cfg, {"www.example.de"})
        self.assertEqual(len(disc["hosts"]), 1)
        self.assertIn({"host": "www.example.de", "source": "ct", "reason": "host_cap"}, disc["not_scanned"])

    def test_crtsh_failure_does_not_fail_discovery(self):
        st = {"target": "example.de", "tool": "crt.sh", "error": "http_5xx", "http_status": 502}
        _, disc = self.run_discover(make_cfg(), set(), st)
        self.assertIn("example.de", {h["host"] for h in disc["hosts"]})
        self.assertEqual(disc["coverage"]["crt.sh"][0]["error"], "http_5xx")


# ------------------------------------------------------------------ exposed-path probe (local fixture server)

ENV = b"APP_KEY=base64:abc\nDB_PASSWORD=hunter2\n"
DS = b"\x00\x00\x00\x01Bud1" + b"\x00" * 40

ROUTES = {
    "/.env": (200, "text/plain", ENV),
    "/.git/config": (403, "text/html", b"Forbidden"),
    "/backup.zip": (200, "application/octet-stream", b"\x1f\x8b not a zip but binary"),
    "/phpinfo.php": (200, "text/html; charset=utf-8", b"<html>Welcome to our shop</html>"),
    "/.DS_Store": (200, "application/octet-stream", DS),
    "/server-status": (401, "text/html", b"auth"),
    "/admin/": (200, "text/html", b"<html><title>Login</title><input type=password></html>"),
}


def handler(routes, default=(404, "text/html", b"not found")):
    class H(BaseHTTPRequestHandler):
        seen: list = []

        def _answer(self, body: bool):
            H.seen.append((self.command, self.path))
            code, ct, data = routes.get(self.path, default)
            self.send_response(code)
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if body:
                self.wfile.write(data)

        def do_GET(self):
            self._answer(True)

        def do_HEAD(self):
            self._answer(False)

        def log_message(self, *a):
            pass
    return H


class Fixture:
    def __init__(self, h):
        self.h = h
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), h)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class ExposedPathProbeTest(unittest.TestCase):
    def probe(self, routes, default=(404, "text/html", b"not found"), cap=ep.DEFAULT_MAX_REQUESTS):
        h = handler(routes, default)
        h.seen = []
        fx = Fixture(h)
        try:
            cfg = make_cfg()
            p = Prober(cfg, require_allowed(cfg, "example.de"))
            f, st = ep.probe_exposed_paths(p, "127.0.0.1", "http", fx.port, cap)
            return f, st, h.seen, p
        finally:
            fx.close()

    def by_path(self, findings):
        out = {}
        for f in findings:
            if f.check == "web.exposed_path":
                out[f.evidence.split(" -> ")[0].split(str(f.asset.split(":")[1]))[-1]] = f
        return out

    def test_content_type_and_signature_classification(self):
        f, st, seen, p = self.probe(ROUTES)
        paths = self.by_path(f)
        self.assertEqual(set(paths), {"/.env", "/backup.zip", "/.DS_Store"})
        self.assertEqual((paths["/.env"].severity, paths["/.env"].confidence), ("high", CONFIRMED))
        # octet-stream for a .zip path, but not a zip signature -> likely, not confirmed
        self.assertEqual((paths["/backup.zip"].severity, paths["/backup.zip"].confidence), ("high", LIKELY))
        self.assertEqual((paths["/.DS_Store"].severity, paths["/.DS_Store"].confidence), ("low", CONFIRMED))
        # HTML 200 for phpinfo.php without phpinfo content is not a finding; /admin/ login is a different check
        ev = paths["/.env"].evidence
        for part in ("HTTP 200", f"{len(ENV)} B", "Content-Type: text/plain"):
            self.assertIn(part, ev)
        self.assertNotIn("hunter2", json.dumps([x.evidence for x in f]))  # content never stored
        prot = [x for x in f if x.check == "web.exposed_path_protected"]
        self.assertEqual(len(prot), 1)
        self.assertEqual((prot[0].severity, prot[0].confidence), ("low", LIKELY))
        self.assertIn("/.git/config (403)", prot[0].evidence)
        self.assertIn("/server-status (401)", prot[0].evidence)
        self.assertEqual(st["findings"], 4)

    def test_request_budget(self):
        f, st, seen, p = self.probe(ROUTES)
        heads = [x for x in seen if x[0] == "HEAD"]
        gets = [x for x in seen if x[0] == "GET"]
        self.assertEqual(len(heads), len(ep.PATHS))  # one per path
        # GET: the two baselines (plain + dotfile, 2 KiB) and the paths whose HEAD said 200
        gets = [g for g in gets if "nightwatch-" not in g[1]]
        self.assertEqual({g[1] for g in gets}, {"/.env", "/backup.zip", "/phpinfo.php", "/.DS_Store", "/admin/"})
        for path in {s[1] for s in seen}:
            self.assertLessEqual(sum(1 for s in seen if s == ("HEAD", path)), 1)
            self.assertLessEqual(sum(1 for s in seen if s == ("GET", path)), 1)
        self.assertEqual(st["requests"], len(seen))
        self.assertEqual(p.count, len(seen))  # every request passed the gate
        self.assertLessEqual(len(seen), ep.DEFAULT_MAX_REQUESTS)

    def test_request_cap_stops_and_is_reported(self):
        f, st, seen, _ = self.probe(ROUTES, cap=5)
        self.assertLessEqual(len(seen), 5)
        self.assertEqual(st["capped"], 5)

    def test_catch_all_html_site_has_no_findings(self):
        f, st, seen, _ = self.probe({}, default=(200, "text/html", b"<html>SPA shell</html>"))
        self.assertEqual(f, [])
        self.assertEqual(st["findings"], 0)

    def test_catch_all_octet_stream_is_not_likely(self):
        f, _, _, _ = self.probe({"/.DS_Store": (200, "application/octet-stream", DS)},
                                default=(200, "application/octet-stream", b"\x00blob"))
        self.assertEqual({x.check for x in f}, {"web.exposed_path"})
        self.assertEqual(len(f), 1)  # only the signature match survives

    def test_site_that_403s_everything_is_not_present_but_protected(self):
        f, _, _, _ = self.probe({}, default=(403, "text/html", b"denied"))
        self.assertEqual(f, [])

    def test_git_config_with_plain_text(self):
        f, _, _, _ = self.probe({"/.git/config": (200, "text/plain", b"[core]\n\trepositoryformatversion = 0\n")})
        self.assertEqual([(x.severity, x.confidence) for x in f], [("high", CONFIRMED)])

    def test_target_refusing_tcp(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()  # nothing listens here now -> connection refused
        cfg = make_cfg()
        p = Prober(cfg, require_allowed(cfg, "example.de"))
        f, st = ep.probe_exposed_paths(p, "127.0.0.1", "http", port)
        self.assertEqual(f, [])
        self.assertEqual(st["error"], "connect_failed")
        self.assertNotIn("findings", st)  # an error, not a clean pass

    def test_out_of_scope_host_refused_before_any_request(self):
        cfg = make_cfg()
        p = Prober(cfg, require_allowed(cfg, "example.de"))
        with self.assertRaises(NotAllowed):
            ep.probe_exposed_paths(p, "other.example", "https", 443)
        self.assertEqual(p.count, 0)


class ClassifyTest(unittest.TestCase):
    SPEC = {s.path: s for s in ep.PATHS}

    def r(self, status, ct="text/html", body=b""):
        return {"status": status, "headers": {"content-type": ct}, "body": body}

    def test_rules(self):
        env = self.SPEC["/.env"]
        self.assertEqual(ep.classify(env, self.r(404), None, self.r(404)), ("absent", None))
        self.assertEqual(ep.classify(env, self.r(301), None, self.r(404)), ("absent", None))
        self.assertEqual(ep.classify(env, None, None, None), ("absent", None))
        self.assertEqual(ep.classify(env, self.r(403), None, self.r(404)), ("protected", LIKELY))
        self.assertEqual(ep.classify(env, self.r(200), self.r(200, "text/plain", b"X_Y=1"), self.r(404)),
                         ("exposed", CONFIRMED))
        self.assertEqual(ep.classify(env, self.r(200), self.r(200, "text/plain", b"hello"), self.r(404)),
                         ("exposed", LIKELY))
        self.assertEqual(ep.classify(env, self.r(200), self.r(200, "text/plain", b""), self.r(404)),
                         ("absent", None))  # empty body is nothing
        sql = self.SPEC["/dump.sql"]
        self.assertEqual(ep.classify(sql, self.r(200), self.r(200, OCT, b"-- MySQL dump 10.13\n"), self.r(404)),
                         ("exposed", CONFIRMED))


    def test_git_head_kept_from_old_check(self):
        head = self.SPEC["/.git/HEAD"]
        self.assertEqual(ep.classify(head, self.r(200), self.r(200, "text/plain", b"ref: refs/heads/main\n"), self.r(404)),
                         ("exposed", CONFIRMED))
        self.assertEqual(ep.classify(head, self.r(200), self.r(200, "text/html", b"<html>home</html>"), self.r(200)),
                         ("absent", None))


OCT = "application/octet-stream"


class SupersededCheckTest(unittest.TestCase):
    """The old web.sensitive_file finding must not show up as "closed" while web.exposed_path still sees it."""

    def finding(self, check, asset, path="/.env"):
        from nightwatch.model import Finding
        host, port = asset.split(":")
        url = f"{'https' if port == '443' else 'http'}://{host}{path}"
        return Finding(check=check, area="web", title=f"{check} {path}", asset=asset,
                       evidence=f"GET {url} -> HTTP 200, …", confidence=CONFIRMED,
                       severity="high", why="w", fix_summary="f", fix_steps=["s"], owner_hint="o", verify="v")

    def closed(self, old, new):
        from dataclasses import asdict
        return [c["asset"] for c in rank({"findings": new}, {"findings": [asdict(o) for o in old]})["closed"]]

    def test_successor_on_same_host_and_path_hides_closed(self):
        self.assertEqual(self.closed([self.finding("web.sensitive_file", "benni.tech:443")],
                                     [self.finding("web.exposed_path", "benni.tech:443")]), [])

    def test_really_fixed_is_still_closed(self):
        self.assertEqual(self.closed([self.finding("web.sensitive_file", "benni.tech:443")],
                                     [self.finding("web.exposed_path", "www.benni.tech:443")]), ["benni.tech:443"])

    def test_fixed_path_is_closed_even_if_another_path_is_found(self):
        # iteration-1 finding 9: old .env fixed, new unrelated .git/config on the same asset
        self.assertEqual(self.closed([self.finding("web.sensitive_file", "h.example.de:443", "/.env")],
                                     [self.finding("web.exposed_path", "h.example.de:443", "/.git/config")]),
                         ["h.example.de:443"])

    def test_old_port_80_finding_matched_by_host(self):
        # old check ran on every web port; the new probe only on one port per host (HTTPS first)
        self.assertEqual(self.closed([self.finding("web.sensitive_file", "h.example.de:80", "/.git/HEAD")],
                                     [self.finding("web.exposed_path", "h.example.de:443", "/.git/HEAD")]), [])

    def test_protected_id_does_not_depend_on_wording(self):
        # rewording the title (iteration-1 finding 7) must not turn the same 403 into a "closed" finding
        a = ep._protected_finding([("/.git/", 403)], "https://h.example.de", "h.example.de", 443)
        b = ep._protected_finding([("/.git/", 403), ("/.env", 403)], "https://h.example.de", "h.example.de", 443)
        self.assertEqual(a.id, b.id)
        from dataclasses import asdict, replace
        old = asdict(replace(a, title="Sensible Pfade vorhanden, aber zugriffsgeschützt"))
        self.assertEqual(rank({"findings": [b]}, {"findings": [old]})["closed"], [])


# ------------------------------------------------------------------ report (EN + DE parity)

class Tier2RenderTest(unittest.TestCase):
    def run_doc(self):
        h = handler(ROUTES)
        fx = Fixture(h)
        try:
            cfg = make_cfg()
            p = Prober(cfg, require_allowed(cfg, "example.de"))
            f, st = ep.probe_exposed_paths(p, "127.0.0.1", "http", fx.port)
        finally:
            fx.close()
        run = {"domain": "example.de", "scan_date": "2026-12-14T00:00:00Z", "findings": f, "probes": st["requests"],
               "inventory": {"hosts": 1, "services": 1},
               "not_scanned": [{"host": "shop.example.de", "source": "ct", "reason": "not_allowlisted"}],
               "coverage": {"crt.sh": [{"target": "example.de", "tool": "crt.sh", "error": "timeout", "timeout_s": 45}],
                            "exposed-paths": [st, {"target": "x.example.de:443", "tool": "exposed-paths",
                                                   "requests": 2, "error": "connect_failed"}]}}
        return cfg, rank(run), f

    def test_every_new_finding_has_english_text(self):
        _, _, f = self.run_doc()
        self.assertTrue(f)
        for x in f:
            en = x.i18n["en"]
            self.assertEqual(set(TEXT_FIELDS) - set(en), set(), x.check)
            self.assertEqual(len(en["fix_steps"]), len(x.fix_steps))

    def test_en_and_de_show_the_same_facts(self):
        cfg, run, f = self.run_doc()
        en, de = render(cfg, run, "en"), render(cfg, run, "de")
        self.assertIn("Discovered but not scanned: shop.example.de (excluded by the consent)", en)
        self.assertIn("Gefunden, aber nicht geprüft: shop.example.de (laut Einwilligung ausgenommen)", de)
        self.assertIn("Certificate transparency (crt.sh): not fully checked on example.de: timed out (45 s)", en)
        self.assertIn("Zertifikatstransparenz (crt.sh): nicht vollständig geprüft bei example.de: "
                      "Zeitüberschreitung (45 s)", de)
        self.assertIn("not fully checked on x.example.de:443: no connection (refused or timed out)", en)
        self.assertIn("nicht vollständig geprüft bei x.example.de:443: keine Verbindung (abgelehnt oder Zeitüberschreitung)", de)
        assert_no_english(self, de)
        for x in f:
            self.assertIn(x.asset, en)
            self.assertIn(x.asset, de)
        self.assertEqual(en.count("<tr>"), de.count("<tr>"))
        self.assertEqual(en.count('class="ticket"'), de.count('class="ticket"'))


# ------------------------------------------------------------------ Reviewer iteration 1 (BEN-37) regressions

# English words / Python class names that must never appear in a German report. Tool and
# protocol names (crt.sh, HTTP, JSON, HEAD/GET) are not English prose and are allowed.
ENGLISH_IN_DE = re.compile(
    r"\b(timeout|timed out|not run|unreachable|no response|no answer|invalid response|invalid answer|"
    r"connection|refused|partially|without|error|after \d+ s)\b|"
    r"RemoteDisconnected|IncompleteRead|HTTPException|BadStatusLine|URLError|OSError|Exception",
    re.IGNORECASE)


def assert_no_english(tc, html):
    # drop the <style> block (CSS keywords) before checking the prose
    body = re.sub(r"(?s)<style>.*?</style>", "", html)
    tc.assertEqual(ENGLISH_IN_DE.findall(body), [], "English in the German report")


class CrtshFailureTest(unittest.TestCase):
    """Iteration-1 findings 4 and 5: a broken crt.sh answer is "not run", never a crash or an empty result."""

    def test_truncated_response_is_an_error_not_a_crash(self):
        fetch, _ = fetch_raising(http.client.IncompleteRead(b'[{"name_value": "a.exa'))
        names, st = ctlog.query("example.de", "ua", fetch=fetch, sleep=lambda s: None)
        self.assertEqual((names, st["error"]), (set(), "invalid_response_truncated"))
        self.assertNotIn("names", st)

    def test_other_http_client_failures_are_unreachable(self):
        # RuntimeError used to be listed here; since N3 an unexpected exception is a code bug
        # (internal_error, see CtlogInternalErrorTest), not an outage
        for exc in (http.client.RemoteDisconnected("x"), http.client.BadStatusLine("x")):
            fetch, _ = fetch_raising(exc)
            names, st = ctlog.query("example.de", "ua", fetch=fetch, sleep=lambda s: None)
            self.assertEqual((names, st["error"]), (set(), "unreachable"), type(exc).__name__)

    def test_empty_body_is_not_an_empty_result(self):
        fetch, calls = fetch_raising(b"", b"  \n")
        names, st = ctlog.query("example.de", "ua", fetch=fetch, sleep=lambda s: None)
        self.assertEqual((names, st["error"], len(calls)), (set(), "invalid_response_empty", 2))
        self.assertNotIn("names", st)

    def test_empty_body_then_success(self):
        fetch, calls = fetch_raising(b"", json.dumps(CRT_ROWS).encode())
        _, st = ctlog.query("example.de", "ua", fetch=fetch, sleep=lambda s: None)
        self.assertEqual((st["names"], len(calls)), (4, 2))

    def test_truncated_body_through_real_urllib(self):
        """A server that announces more bytes than it sends -> IncompleteRead inside fetch_public."""
        class Short(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "5000")
                self.end_headers()
                self.wfile.write(b'[{"name_value": "www.exa')
                self.wfile.flush()
                self.connection.shutdown(socket.SHUT_RDWR)

            def log_message(self, *a):
                pass

        fx = Fixture(Short)
        try:
            local = f"http://127.0.0.1:{fx.port}/"
            names, st = ctlog.query("example.de", "ua", timeout=2,
                                    fetch=lambda url, ua, timeout: fetch_public(local, ua, timeout=timeout))
        finally:
            fx.close()
        self.assertEqual((names, st["error"]), (set(), "invalid_response_truncated"))

    def test_discovery_survives_truncated_crtsh(self):
        """End to end: the real ctlog.query inside discover(), crt.sh cut off mid-body."""
        cfg = make_cfg()
        consent = require_allowed(cfg, "example.de")
        fetch, _ = fetch_raising(http.client.IncompleteRead(b"[{"))
        disc = discover(cfg, consent,
                        crtsh=lambda d: ctlog.query(d, "ua", fetch=fetch, sleep=lambda s: None),
                        subfinder=lambda d: (set(), None, {}), resolve=DiscoveryGateTest.RES, rcode=lambda h: 3)
        self.assertIn("example.de", {h["host"] for h in disc["hosts"]})
        self.assertEqual(disc["coverage"]["crt.sh"][0]["error"], "invalid_response_truncated")
        self.assertNotIn("stale", disc["coverage"]["crt.sh"][0])


class ResolverFailureTest(unittest.TestCase):
    """Iteration-1 finding 6: a failed DNS lookup is "not scanned (dns_error)", never "stale"."""

    def run_discover(self, rcode):
        cfg = make_cfg()
        consent = require_allowed(cfg, "example.de")
        st = {"target": "example.de", "tool": "crt.sh", "names": 3, "other_domains": 0, "findings": 0}
        crt = {"example.de", "app.example.de", "old.example.de"}
        return discover(cfg, consent, crtsh=lambda d: (crt, st), subfinder=lambda d: (set(), None, {}),
                        resolve=lambda name, rtype: [], rcode=rcode)

    def test_doh_down_lists_ct_names_as_dns_error(self):
        disc = self.run_discover(lambda h: None)  # DoH unreachable: every lookup failed
        ns = {x["host"]: x for x in disc["not_scanned"]}
        for h in ("example.de", "app.example.de", "old.example.de"):
            self.assertEqual((ns[h]["reason"], ns[h]["source"]), ("dns_error", "ct"))
        self.assertEqual(disc["coverage"]["crt.sh"][0]["stale"], 0)
        self.assertEqual(disc["hosts"][:0], [])

    def test_servfail_is_dns_error(self):
        disc = self.run_discover(lambda h: 2)
        self.assertIn("app.example.de", {x["host"] for x in disc["not_scanned"] if x["reason"] == "dns_error"})

    def test_nxdomain_and_nodata_are_stale(self):
        disc = self.run_discover(lambda h: 3 if h.startswith("old") else 0)
        self.assertEqual(disc["coverage"]["crt.sh"][0]["stale"], 3)
        self.assertEqual([x for x in disc["not_scanned"] if x["reason"] == "dns_error"], [])

    def test_dns_error_is_rendered_in_both_languages(self):
        disc = self.run_discover(lambda h: None)
        cfg = make_cfg()
        run = rank({"domain": "example.de", "scan_date": "2026-12-14T00:00:00Z", "findings": [],
                    "inventory": {"hosts": 0, "services": 0}, "not_scanned": disc["not_scanned"],
                    "coverage": disc["coverage"]})
        self.assertIn("app.example.de (DNS lookup failed)", render(cfg, run, "en"))
        de = render(cfg, run, "de")
        self.assertIn("app.example.de (DNS-Abfrage fehlgeschlagen)", de)
        assert_no_english(self, de)


def baseline_only_then_drop(code=None):
    """Answers the two baseline probes with 404, then drops (code None) or answers `code` for every listed path."""
    class H(BaseHTTPRequestHandler):
        seen: list = []

        def _answer(self, body):
            H.seen.append((self.command, self.path))
            if "nightwatch-" in self.path:
                st = 404
            elif code is None:
                self.close_connection = True
                return  # no status line at all
            else:
                st = code
            self.send_response(st)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", "2")
            self.end_headers()
            if body:
                self.wfile.write(b"no")

        def do_GET(self):
            self._answer(True)

        def do_HEAD(self):
            self._answer(False)

        def log_message(self, *a):
            pass
    return H


SPA = b"<!doctype html><html><head><script>\n  API_BASE = '/api';\n</script></head><body></body></html>"
SQL_TUTORIAL = (b"<html><title>Seite nicht gefunden</title><body>404 - but here is how to insert into a table: "
                b"CREATE TABLE t (id int); INSERT INTO t VALUES (1);</body></html>")


class ExposedPathRegressionTest(unittest.TestCase):
    """Iteration-1 findings 2, 3, 7, 8 against the real Prober and a local fixture server."""

    probe = ExposedPathProbeTest.probe

    def probe_handler(self, h, cap=ep.DEFAULT_MAX_REQUESTS):
        fx = Fixture(h)
        try:
            cfg = make_cfg()
            p = Prober(cfg, require_allowed(cfg, "example.de"))
            return ep.probe_exposed_paths(p, "127.0.0.1", "http", fx.port, cap)
        finally:
            fx.close()

    # finding 2 -------------------------------------------------------------
    def test_catch_all_spa_page_is_not_an_env_file(self):
        f, st, _, _ = self.probe({}, default=(200, "text/html", SPA))
        self.assertEqual(f, [])
        self.assertEqual(st["findings"], 0)

    def test_catch_all_sql_tutorial_page_is_not_a_dump(self):
        f, _, _, _ = self.probe({}, default=(200, "text/html; charset=utf-8", SQL_TUTORIAL))
        self.assertEqual(f, [])

    def test_html_never_counts_as_file_signature(self):
        spec = ClassifyTest.SPEC
        r = ClassifyTest().r
        for path, body in (("/.env", SPA), ("/backup.sql", SQL_TUTORIAL), ("/dump.sql", SQL_TUTORIAL),
                           ("/.git/config", b"<pre>[core]\n</pre>"), ("/web.config.bak", b"<configuration>")):
            self.assertEqual(ep.classify(spec[path], r(200), r(200, "text/html", body), r(404)), ("absent", None), path)

    def test_directory_listing_and_status_pages_still_match_as_html(self):
        spec = ClassifyTest.SPEC
        r = ClassifyTest().r
        listing = b"<html><head><title>Index of /.git</title></head><a href=\"HEAD\">HEAD</a>"
        self.assertEqual(ep.classify(spec["/.git/"], r(200), r(200, "text/html", listing), r(404)), ("exposed", CONFIRMED))
        status = b"<html><body><h1>Apache Server Status for example.de</h1>"
        self.assertEqual(ep.classify(spec["/server-status"], r(200), r(200, "text/html", status), r(404)),
                         ("exposed", CONFIRMED))
        php = b"<html><head><title>PHP 8.2.1 - phpinfo()</title>"
        self.assertEqual(ep.classify(spec["/phpinfo.php"], r(200), r(200, "text/html", php), r(404)), ("exposed", CONFIRMED))

    def test_status_page_words_in_a_normal_page_do_not_match(self):  # nit: signature anchoring
        page = b"<html><p>Our Scoreboard shows Server uptime and PHP Version 8 under the PHP License.</p></html>"
        f, _, _, _ = self.probe({"/server-status": (200, "text/html", page), "/phpinfo.php": (200, "text/html", page)})
        self.assertEqual(f, [])

    # finding 3 -------------------------------------------------------------
    def test_connections_dropped_after_baseline_is_an_error(self):
        f, st = self.probe_handler(baseline_only_then_drop(None))
        self.assertEqual(f, [])
        self.assertEqual((st["error"], st["unanswered"]), ("paths_unanswered", len(ep.PATHS)))
        self.assertNotIn("findings", st)

    def test_waf_429_everywhere_is_an_error(self):
        f, st, _, _ = self.probe({}, default=(429, "text/html", b"slow down"))
        self.assertEqual(f, [])
        self.assertEqual(st["error"], "paths_unanswered")
        self.assertNotIn("findings", st)

    def test_5xx_after_baseline_is_an_error(self):
        f, st = self.probe_handler(baseline_only_then_drop(503))
        self.assertEqual(st["error"], "paths_unanswered")

    def test_some_paths_429_is_partially_checked(self):
        routes = {**ROUTES, "/backup.sql": (429, "text/html", b"x"), "/dump.sql": (502, "text/html", b"x"),
                  "/.hg/": (429, "text/html", b"x")}
        f, st, _, _ = self.probe(routes)
        self.assertEqual((st["unanswered"], st["paths"]), (3, len(ep.PATHS) - 3))
        self.assertEqual(st["findings"], 4)  # the answered paths are still evaluated

    def test_partial_coverage_is_rendered_without_english_in_de(self):
        routes = {**ROUTES, "/backup.sql": (429, "text/html", b"x")}
        f, st, _, _ = self.probe(routes)
        _, crt = ctlog.query("example.de", "ua", fetch=fetch_raising(http.client.IncompleteRead(b""))[0])
        _, drop = self.probe_handler(baseline_only_then_drop(None))
        cfg = make_cfg()
        run = rank({"domain": "example.de", "scan_date": "2026-12-14T00:00:00Z", "findings": f,
                    "inventory": {"hosts": 1, "services": 1},
                    "coverage": {"crt.sh": [crt], "exposed-paths": [st, {**drop, "target": "x.example.de:443"}]}})
        en, de = render(cfg, run, "en"), render(cfg, run, "de")
        n = len(ep.PATHS)
        self.assertIn(f"partially checked on 127.0.0.1:{st['target'].split(':')[1]}: 1 of {n} paths without a usable answer", en)
        self.assertIn(f"teilweise geprüft bei 127.0.0.1:{st['target'].split(':')[1]}: 1 von {n} Pfaden ohne verwertbare Antwort", de)
        self.assertIn(f"nicht vollständig geprüft bei x.example.de:443: kein Pfad verwertbar beantwortet ({n} ohne Antwort", de)
        self.assertIn("nicht vollständig geprüft bei example.de: Antwort unvollständig übertragen", de)
        assert_no_english(self, de)

    # finding 7 -------------------------------------------------------------
    def test_server_denying_every_dotfile_is_not_present_but_protected(self):
        class DenyDots(BaseHTTPRequestHandler):
            def _answer(self, body):
                st = 403 if self.path.startswith("/.") else 404
                self.send_response(st)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", "1")
                self.end_headers()
                if body:
                    self.wfile.write(b"x")

            def do_GET(self):
                self._answer(True)

            def do_HEAD(self):
                self._answer(False)

            def log_message(self, *a):
                pass
        f, st = self.probe_handler(DenyDots)
        self.assertEqual(f, [])
        self.assertEqual(st["findings"], 0)

    def test_targeted_403_is_blocked_existence_not_confirmed(self):
        f, _, _, _ = self.probe({"/.git/config": (403, "text/html", b"no")})
        self.assertEqual(len(f), 1)
        self.assertIn("Existenz nicht bestätigt", f[0].title)
        self.assertIn("existence not confirmed", f[0].i18n["en"]["title"])
        self.assertNotIn("liegen auf dem Server", f[0].why)
        self.assertNotIn("are on the server", f[0].i18n["en"]["why"])

    # finding 8 -------------------------------------------------------------
    def test_request_cap_cannot_be_raised(self):
        _, st, seen, _ = self.probe({}, default=(200, "application/octet-stream", b"\x00blob"), cap=500)
        self.assertLessEqual(len(seen), ep.DEFAULT_MAX_REQUESTS)
        self.assertEqual(ep.DEFAULT_MAX_REQUESTS, 34)

    def test_scan_clamps_configured_cap(self):
        from nightwatch.scan import path_cap
        self.assertEqual(path_cap(make_cfg(rate="exposed_paths_max_requests = 500")), 34)
        self.assertEqual(path_cap(make_cfg(rate="exposed_paths_max_requests = 10")), 10)
        self.assertEqual(path_cap(make_cfg()), 34)

    # robustness found while fixing 3 ----------------------------------------
    def test_malformed_status_line_is_no_answer_not_a_crash(self):
        class Garbage(BaseHTTPRequestHandler):
            def handle(self):
                self.rfile.readline()
                self.wfile.write(b"GARBAGE\r\n\r\n")

        f, st = self.probe_handler(Garbage)
        self.assertEqual((f, st["error"]), ([], "connect_failed"))



# ------------------------------------------------------------------ Reviewer iteration 2 (N1–N4)

LISTING_SPECS = ("/.git/", "/.svn/", "/.hg/")


def shop_page(path: str = "") -> bytes:
    """An ordinary shop/blog page whose links share names with VCS metadata files."""
    return (b"<!doctype html><html><head><title>Mein Shop</title></head><body><nav>"
            b'<a href="store">Shop</a> <a href="storefront/">Storefront</a> <a href="entries">Blog</a> '
            b'<a href="HEAD">Kopf</a> <a href="requires/">Anforderungen</a> <a href=format>Format</a> '
            b'<a href="hgrc-guide">Guide</a> <a href=\'logs\'>Protokolle</a>'
            b"</nav><p>Seite " + path.encode() + b"</p></body></html>")


class CatchAllListingTest(unittest.TestCase):
    """N1: a catch-all site (200 text/html for every path) never yields a .git/.svn/.hg listing finding."""

    SPEC = {s.path: s for s in ep.PATHS}

    def r(self, status, ct="text/html", body=b""):
        return {"status": status, "headers": {"content-type": ct}, "body": body}

    def vcs(self, findings):
        return [f for f in findings if f.check == "web.exposed_path"
                and any(f"{s} " in f.evidence for s in LISTING_SPECS)]

    def test_catch_all_identical_body_has_no_directory_findings(self):
        f, st, _, _ = ExposedPathProbeTest.probe(self, {}, default=(200, "text/html", shop_page()))
        self.assertEqual(self.vcs(f), [])
        self.assertEqual(f, [])
        self.assertEqual(st["findings"], 0)

    def test_catch_all_echoing_the_path_has_no_directory_findings(self):
        """Body differs per path (so the baseline hash does not help): the signatures alone must hold."""
        class Echo(BaseHTTPRequestHandler):
            def _answer(self, body):
                data = shop_page(self.path)
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if body:
                    self.wfile.write(data)

            def do_GET(self):
                self._answer(True)

            def do_HEAD(self):
                self._answer(False)

            def log_message(self, *a):
                pass
        f, st = ExposedPathRegressionTest.probe_handler(self, Echo)
        self.assertEqual(self.vcs(f), [])
        self.assertEqual(st["findings"], 0)

    def test_loose_or_prefix_hrefs_do_not_match(self):
        for path in LISTING_SPECS:
            for body in (b'<a href="store">Shop</a>', b'<a href="storefront/">x</a>', b'<a href=HEAD>x</a>',
                         b'<a href="HEADER">x</a>', b'<a href="entries.html">x</a>', b'<a href="wc.dbx">x</a>',
                         b'<a href="hgrc">x</a>', b'<a href="HEAD">x</a>', b'<a href="entries">x</a>',
                         b"<title>Index of /.gitignore-docs</title>", b"<title>Index of /.git-tutorial</title>",
                         b"<h1>Index of /.git/</h1>"):
                self.assertEqual(ep.classify(self.SPEC[path], self.r(200), self.r(200, "text/html", body), self.r(404)),
                                 ("absent", None), (path, body))

    def test_real_listings_still_match(self):
        cases = {
            "/.git/": [b"<html><head><title>Index of /.git</title></head>",
                       b"<HTML><TITLE>index of /repo/.git/</TITLE>",
                       b'<pre><a href="HEAD">HEAD</a>\n<a href="objects/">objects/</a>\n<a href="refs/">refs/</a>'],
            "/.svn/": [b"<title>Index of /.svn/</title>",
                       b'<a href="entries">entries</a> <a href="wc.db">wc.db</a> <a href="pristine/">pristine/</a>'],
            "/.hg/": [b"<title>Index of /app/.hg</title>",
                      b'<a href="requires">requires</a> <a href="store/">store/</a> <a href="00changelog.i">x</a>'],
        }
        for path, bodies in cases.items():
            for body in bodies:
                self.assertEqual(ep.classify(self.SPEC[path], self.r(200), self.r(200, "text/html", body), self.r(404)),
                                 ("exposed", CONFIRMED), (path, body))

    def test_body_identical_to_baseline_is_rejected(self):
        listing = b"<html><title>Index of /.git</title><a href=\"HEAD\">HEAD</a><a href=\"refs/\">refs/</a>"
        for path in LISTING_SPECS + ("/admin/", "/server-status", "/phpinfo.php"):
            base = self.r(200, "text/html", listing)
            self.assertEqual(ep.classify(self.SPEC[path], self.r(200), self.r(200, "text/html", listing), base),
                             ("absent", None), path)
        # a different baseline body does not suppress a real listing
        self.assertEqual(ep.classify(self.SPEC["/.git/"], self.r(200), self.r(200, "text/html", listing),
                                     self.r(200, "text/html", shop_page())), ("exposed", CONFIRMED))

    def test_baselines_are_bounded_gets_within_the_same_budget(self):
        f, st, seen, p = ExposedPathProbeTest.probe(self, ROUTES)
        base = [x for x in seen if "nightwatch-" in x[1]]
        self.assertEqual(len(base), 2)
        self.assertEqual({x[0] for x in base}, {"GET"})
        self.assertEqual(len([x for x in seen if x[0] == "HEAD"]), len(ep.PATHS))
        self.assertEqual(ep.DEFAULT_MAX_REQUESTS, 34)
        self.assertLessEqual(len(seen), ep.DEFAULT_MAX_REQUESTS)


class NoerrorWithDataTest(unittest.TestCase):
    """N2: NOERROR with A/AAAA/CNAME records is not "stale"."""

    def doh(self, table):
        from unittest import mock

        from nightwatch import net
        return mock.patch.object(net, "_doh", side_effect=lambda n, t, ua: table.get((n, t), {"Status": 3}))

    def test_rcode_is_only_reported_for_an_empty_answer(self):
        from nightwatch import net
        A = {"Status": 0, "Answer": [{"name": "x.example.de.", "type": 1, "data": "192.0.2.1"}]}
        CN = {"Status": 0, "Answer": [{"name": "x.example.de.", "type": 5, "data": "y.example.net."}]}
        NXCN = {"Status": 3, "Answer": [{"name": "x.example.de.", "type": 5, "data": "gone.example.net."}]}
        cases = [({"Status": 0}, net.RCODE_NOERROR), ({"Status": 0, "Answer": []}, net.RCODE_NOERROR),
                 ({"Status": 3}, net.RCODE_NXDOMAIN), (A, None), (CN, None), (NXCN, None),
                 ({"Status": 2}, 2), ({"error": "unreachable"}, None)]
        for reply, want in cases:
            with self.doh({("x.example.de", "A"): reply}):
                self.assertEqual(net.dns_rcode("x.example.de", "ua"), want, reply)

    def test_resolve_failed_but_rcode_has_a_record_is_dns_error(self):
        cfg = make_cfg()
        consent = require_allowed(cfg, "example.de")
        st = {"target": "example.de", "tool": "crt.sh", "names": 2, "other_domains": 0, "findings": 0}
        crt = {"live.example.de", "old.example.de"}
        A = {"Status": 0, "Answer": [{"name": "live.example.de.", "type": 1, "data": "192.0.2.1"}]}
        with self.doh({("live.example.de", "A"): A, ("old.example.de", "A"): {"Status": 3}}):
            # resolve() saw nothing (intermittent DoH failure); the rcode query then gets the A record
            disc = discover(cfg, consent, crtsh=lambda d: (crt, st), subfinder=lambda d: (set(), None, {}),
                            resolve=lambda name, rtype: [])
        ns = {x["host"]: x["reason"] for x in disc["not_scanned"]}
        self.assertEqual(ns.get("live.example.de"), "dns_error")
        self.assertNotIn("old.example.de", ns)  # NXDOMAIN: really stale
        self.assertEqual(disc["coverage"]["crt.sh"][0]["stale"], 1)


class CtlogInternalErrorTest(unittest.TestCase):
    """N3: a bug in the fetch path is `internal_error` with a traceback, not "crt.sh unreachable"."""

    def run_q(self, exc):
        import contextlib
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            names, st = ctlog.query("example.de", "ua", fetch=fetch_raising(exc, exc)[0], sleep=lambda s: None)
        return names, st, err.getvalue()

    def test_attribute_error_is_internal_error_with_traceback(self):
        names, st, err = self.run_q(AttributeError("'NoneType' object has no attribute 'read'"))
        self.assertEqual((names, st["error"]), (set(), "internal_error"))
        self.assertIn("Traceback", err)
        self.assertIn("AttributeError", err)
        self.assertNotIn("AttributeError", json.dumps(st))  # the row carries a code, not the class name

    def test_expected_failures_keep_their_codes_without_traceback(self):
        for exc, code in ((urllib.error.URLError(ConnectionRefusedError()), "unreachable"),
                          (ConnectionResetError(), "unreachable"), (OSError("x"), "unreachable"),
                          (TimeoutError(), "timeout"), (http.client.IncompleteRead(b""), "invalid_response_truncated"),
                          (http.client.RemoteDisconnected(), "unreachable"),
                          (http.client.BadStatusLine("x"), "unreachable")):
            _, st, err = self.run_q(exc)
            self.assertEqual(st["error"], code, exc)
            self.assertEqual(err, "", exc)

    def test_internal_error_is_translated(self):
        _, st, _ = self.run_q(KeyError("x"))
        cfg = make_cfg()
        run = rank({"domain": "example.de", "scan_date": "2026-12-18T00:00:00Z", "findings": [],
                    "inventory": {"hosts": 0, "services": 0}, "coverage": {"crt.sh": [st]}})
        en, de = render(cfg, run, "en"), render(cfg, run, "de")
        self.assertIn("not fully checked on example.de: internal error in the scanner", en)
        self.assertIn("nicht vollständig geprüft bei example.de: interner Fehler im Prüfprogramm", de)
        for s in ("KeyError", "internal_error"):
            self.assertNotIn(s, de)
            self.assertNotIn(s, en)
        assert_no_english(self, de)


class DohTruncatedTest(unittest.TestCase):
    """N4: an IncompleteRead while reading a DoH answer is a classified lookup failure, not a crash."""

    def test_incomplete_read_in_json_load(self):
        from unittest import mock

        from nightwatch import net

        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, *a):
                raise http.client.IncompleteRead(b'{"Stat', 120)
        with mock.patch.object(net.urllib.request, "urlopen", return_value=Resp()):
            self.assertEqual(net._doh("x.example.de", "A", "ua"), {"error": "invalid_response_truncated"})
            with self.assertRaises(net.DnsLookupError) as cm:
                net.dns_strict("x.example.de", "A", "ua")
            self.assertEqual(cm.exception.code, "invalid_response_truncated")
            self.assertEqual(net.dns("x.example.de", "A", "ua"), [])
            self.assertIsNone(net.dns_rcode("x.example.de", "ua"))

    def test_other_http_exception_is_classified(self):
        from unittest import mock

        from nightwatch import net
        with mock.patch.object(net.urllib.request, "urlopen", side_effect=http.client.RemoteDisconnected("x")):
            self.assertEqual(net._doh("x.example.de", "A", "ua"), {"error": "invalid_response_truncated"})

    def test_truncated_doh_from_a_real_socket_does_not_take_discovery_down(self):
        """Local server announces 200 bytes of JSON and closes after 12: urllib raises IncompleteRead in json.load."""
        from unittest import mock

        from nightwatch import net

        class Short(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/dns-json")
                self.send_header("Content-Length", "200")
                self.end_headers()
                self.wfile.write(b'{"Status": 0')
                self.wfile.flush()
                self.close_connection = True

            def log_message(self, *a):
                pass
        fx = Fixture(Short)
        try:
            cfg = make_cfg()
            consent = require_allowed(cfg, "example.de")
            st = {"target": "example.de", "tool": "crt.sh", "names": 1, "other_domains": 0, "findings": 0}
            with mock.patch.object(net, "_DOH", f"http://127.0.0.1:{fx.port}/dns-query"):
                self.assertEqual(net._doh("app.example.de", "A", "ua"), {"error": "invalid_response_truncated"})
                disc = discover(cfg, consent, crtsh=lambda d: ({"app.example.de"}, st),
                                subfinder=lambda d: (set(), None, {}))
        finally:
            fx.close()
        ns = {x["host"]: x["reason"] for x in disc["not_scanned"]}
        self.assertEqual(ns.get("app.example.de"), "dns_error")
        self.assertEqual(disc["coverage"]["crt.sh"][0]["stale"], 0)


if __name__ == "__main__":
    unittest.main()
