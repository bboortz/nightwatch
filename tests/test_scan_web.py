import unittest

from nightwatch.scan import scan_web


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


if __name__ == "__main__":
    unittest.main()
