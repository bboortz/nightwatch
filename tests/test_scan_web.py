import unittest

from nightwatch.model import TEXT_FIELDS
from nightwatch.scan import _remote_finding, scan_mail, scan_web


class FakeProber:
    def __init__(self, status, headers=None):
        self.resp = {"status": status, "headers": headers or {}, "body": b""}

    def http_get(self, url, *a, **kw):
        return dict(self.resp, status=self.resp["status"] if url.endswith("/") else 404)


def checks(status, scheme, headers=None):
    findings, _ = scan_web(FakeProber(status, headers), "h.example", scheme, 80 if scheme == "http" else 443)
    return {f.check for f in findings}


class ScanWebTest(unittest.TestCase):
    def test_plain_http_page_flagged(self):
        self.assertIn("web.no_https_redirect", checks(200, "http"))

    def test_http_error_page_not_flagged(self):  # 502 from a dead upstream serves nothing
        self.assertNotIn("web.no_https_redirect", checks(502, "http"))

    def test_https_redirect_not_flagged(self):
        self.assertNotIn("web.no_https_redirect", checks(301, "http", {"location": "https://h.example/"}))

    def test_headers_only_on_content(self):
        self.assertIn("web.headers", checks(200, "https"))
        self.assertNotIn("web.headers", checks(301, "https", {"location": "https://other.example/"}))



class EnglishTextTest(unittest.TestCase):
    """Every report is built in English and German, so each finding must carry English text."""

    def assert_english(self, findings):
        self.assertTrue(findings)
        for f in findings:
            en = f.i18n.get("en", {})
            self.assertEqual(set(TEXT_FIELDS) - set(en), set(), f.check)
            self.assertEqual(len(en["fix_steps"]), len(f.fix_steps), f.check)

    def test_web_findings(self):
        self.assert_english(scan_web(FakeProber(200), "h.example", "http", 80)[0]
                            + scan_web(FakeProber(200), "h.example", "https", 443)[0])

    def test_remote_and_mail_findings(self):
        self.assert_english([_remote_finding("h.example", 22, "SSH", "Server-Admin", "SSH-2.0-OpenSSH_9.2", None)])
        disc = {"domain": "example.de", "dns": {"mx": ["mx.example.de"], "txt": [], "dmarc": []}}
        self.assert_english(scan_mail(None, disc))


if __name__ == "__main__":
    unittest.main()
