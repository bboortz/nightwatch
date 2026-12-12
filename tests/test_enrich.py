import unittest

from nightwatch.enrich import _affects


def cve(*matches):
    return {"configurations": [{"nodes": [{"cpeMatch": list(matches)}]}]}


def m(criteria, **kw):
    return {"vulnerable": True, "criteria": criteria, **kw}


SSH = "openbsd:openssh"


class AffectsTest(unittest.TestCase):
    def test_range_includes(self):
        c = cve(m("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                  versionStartIncluding="8.5", versionEndExcluding="9.8"))
        self.assertTrue(_affects(c, SSH, "9.2p1"))
        self.assertFalse(_affects(c, SSH, "6.6.1p1"))
        self.assertFalse(_affects(c, SSH, "9.8p1"))

    def test_old_range_excluded(self):
        c = cve(m("cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", versionEndExcluding="0.8.0"))
        self.assertFalse(_affects(c, "f5:nginx", "1.26.3"))

    def test_exact_and_prefix(self):
        c = cve(m("cpe:2.3:a:openbsd:openssh:6.6:p1:*:*:*:*:*:*"))
        self.assertTrue(_affects(c, SSH, "6.6p1"))
        self.assertTrue(_affects(c, SSH, "6.6.1p1"))  # bugfix release of 6.6
        self.assertFalse(_affects(c, SSH, "6.7p1"))
        self.assertFalse(_affects(cve(m("cpe:2.3:a:f5:nginx:1.2:*:*:*:*:*:*:*")), "f5:nginx", "1.26.3"))

    def test_unbounded_wildcard_and_other_product_ignored(self):
        self.assertFalse(_affects(cve(m("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*")), SSH, "9.2p1"))
        self.assertFalse(_affects(cve(m("cpe:2.3:a:debian:debian_linux:*:*:*:*:*:*:*:*",
                                        versionEndExcluding="99")), SSH, "9.2p1"))
        nv = m("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", versionEndExcluding="99")
        nv["vulnerable"] = False
        self.assertFalse(_affects(cve(nv), SSH, "9.2p1"))


if __name__ == "__main__":
    unittest.main()
