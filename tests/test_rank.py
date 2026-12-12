import unittest

from nightwatch.model import CONFIRMED, LIKELY, Finding
from nightwatch.rank import rank


def mk(title, **kw):
    base = dict(check="t", area="web", title=title, asset="h:1", evidence="e", confidence=CONFIRMED,
                severity="low", why="w", fix_summary="s", fix_steps=["a"], owner_hint="o", verify="v")
    base.update(kw)
    return Finding(**base)


class RankTest(unittest.TestCase):
    def test_kev_first_then_remote_then_epss(self):
        fs = [mk("low"), mk("epss", severity="medium", epss=0.5),
              mk("rdp", severity="high", remote_access=True),
              mk("kev", severity="medium", confidence=LIKELY, exploited_in_wild=True)]
        r = rank({"findings": fs})
        self.assertEqual([f.title for f in r["findings"]], ["kev", "rdp", "epss", "low"])
        self.assertEqual(r["traffic_light"], "red")

    def test_closed_after_fix(self):
        a, b = mk("a"), mk("b")
        prev = rank({"findings": [a, b], "scan_date": "2026-12-01"})
        prev_json = {"scan_date": "2026-12-01", "findings": [vars(f) for f in prev["findings"]]}
        now = rank({"findings": [mk("a")]}, previous=prev_json)
        self.assertEqual([c["title"] for c in now["closed"]], ["b"])

    def test_green_without_findings(self):
        self.assertEqual(rank({"findings": []})["traffic_light"], "green")


if __name__ == "__main__":
    unittest.main()
