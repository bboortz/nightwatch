import tempfile
import unittest
from pathlib import Path

from nightwatch.config import load_config
from nightwatch.model import CONFIRMED, LIKELY, Finding
from nightwatch.rank import rank
from nightwatch.render import render, write_reports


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
        html = render(self.cfg, run, "de")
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
        self.assertIn("Seit dem letzten Scan geschlossen", render(self.cfg, run, "de"))
        self.assertIn("Closed since last scan", render(self.cfg, run, "en"))

    def test_default_language_is_english_and_both_are_configured(self):
        self.assertEqual(self.cfg.report["languages"], ["en", "de"])
        run = rank({"domain": "example.de", "scan_date": "2026-12-12", "findings": [mk("a", severity="high")]})
        html = render(self.cfg, run)
        self.assertIn('<html lang="en">', html)
        for section in ("This week", "Ticket-ready detail", "All other findings", "What was checked", "Scan date"):
            self.assertIn(section, html)

    def test_finding_text_is_localized_with_german_fallback(self):
        en = dict(title="Admin login is public", why="Why EN", fix_summary="Fix EN", fix_steps=["Step EN"],
                  owner_hint="Web host", verify="Verify EN", evidence="Evidence EN")
        f = mk("Admin-Login ist öffentlich", severity="high", i18n={"en": en})
        g = mk("Nur deutsch", severity="medium")
        run = rank({"domain": "example.de", "scan_date": "2026-12-12", "findings": [f, g]})
        html_en, html_de = render(self.cfg, run, "en"), render(self.cfg, run, "de")
        for v in ("Admin login is public", "Why EN", "Step EN", "Verify EN", "Evidence EN"):
            self.assertIn(v, html_en)
            self.assertNotIn(v, html_de)
        self.assertIn("Admin-Login ist öffentlich", html_de)
        self.assertNotIn("Admin-Login ist öffentlich", html_en)
        self.assertIn("Nur deutsch", html_en)  # no translation -> base text, never dropped

    def test_write_reports_creates_one_file_per_language_with_links(self):
        run = rank({"domain": "example.de", "scan_date": "2026-12-12", "findings": [mk("a")]})
        with tempfile.TemporaryDirectory() as d:
            paths = write_reports(self.cfg, run, Path(d) / "example.de.html")
            self.assertEqual([p.name for p in paths], ["example.de.en.html", "example.de.de.html"])
            en = paths[0].read_text(encoding="utf-8")
            self.assertIn('href="example.de.de.html"', en)
            self.assertIn('lang="de"', paths[1].read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
