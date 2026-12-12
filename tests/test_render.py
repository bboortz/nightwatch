import unittest

from nightwatch.config import load_config
from nightwatch.model import CONFIRMED, LIKELY, Finding
from nightwatch.rank import rank
from nightwatch.render import render


def mk(title, **kw):
    base = dict(check="t", area="web", title=title, asset="h:1", evidence="e", confidence=CONFIRMED,
                severity="low", why="w", fix_summary="s", fix_steps=["a"], owner_hint="o", verify="v")
    base.update(kw)
    return Finding(**base)


class RenderTest(unittest.TestCase):
    def setUp(self):
        self.cfg = load_config()
        self.cfg.llm["enabled"] = False  # template-only path

    def test_template_only_report_has_all_sections(self):
        run = rank({"domain": "example.de", "scan_date": "2026-12-12T10:00:00Z", "findings": [
            mk("RDP offen", severity="high", remote_access=True, area="services"),
            mk("Alte Version", severity="medium", confidence=LIKELY, exploited_in_wild=True,
               area="vulnerabilities", epss=0.4, cves=["CVE-2024-0001"]),
            mk("HSTS fehlt"), mk("SPF fehlt", area="mail"),
        ]})
        html = render(self.cfg, run)
        for section in ("Diese Woche", "Ticket-fertige Details", "Alle weiteren Funde",
                        "Was geprüft wurde", "Scan-Datum", "Prüfung nach dem Fix"):
            self.assertIn(section, html)
        self.assertIn("wahrscheinlich", html)
        # exploited-in-the-wild finding is listed first
        self.assertLess(html.index("Alte Version"), html.index("RDP offen"))

    def test_evidence_is_escaped(self):
        run = rank({"domain": "example.de", "scan_date": "2026-12-12", "findings": [
            mk("x", evidence="<script>alert(1)</script>", severity="high")]})
        html = render(self.cfg, run)
        self.assertNotIn("<script>alert", html)

    def test_closed_findings_shown(self):
        run = rank({"domain": "example.de", "scan_date": "2026-12-12", "findings": [mk("a")]})
        run["closed"] = [{"id": "x", "title": "Telnet offen", "asset": "h:23", "since": "2026-12-01"}]
        self.assertIn("Seit dem letzten Scan geschlossen", render(self.cfg, run))


if __name__ == "__main__":
    unittest.main()
