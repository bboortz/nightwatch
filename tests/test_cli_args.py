"""CLI surface: --help, --version, --sarif, config lookup, allowlist refusal (no network)."""
import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from nightwatch import __version__, cli
from nightwatch.model import CONFIRMED, Finding

REPO = Path(__file__).resolve().parent.parent
CONFIG = REPO / "config" / "nightwatch.toml"


def call(argv):
    out, err = io.StringIO(), io.StringIO()
    code = None
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(argv)
        except SystemExit as e:
            code = e.code
    return code, out.getvalue(), err.getvalue()


class CliArgsTest(unittest.TestCase):
    def test_help(self):
        code, out, _ = call(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("run", out)
        code, out, _ = call(["run", "--help"])
        self.assertEqual(code, 0)
        self.assertIn("--sarif", out)
        self.assertIn("--sarif-anchor", out)

    def test_version(self):
        code, out, _ = call(["--version"])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), f"nightwatch {__version__}")

    def test_unlisted_domain_refused_before_network(self):
        with mock.patch("nightwatch.discover.discover", side_effect=AssertionError("network touched")):
            code, _, err = call(["--config", str(CONFIG), "run", "not-in-allowlist.example", "--sarif", "x.sarif"])
        self.assertEqual(code, 2)
        self.assertIn("REFUSED", err)

    def test_missing_config_is_clear_error(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {}, clear=False), \
                mock.patch("nightwatch.config.DEFAULT_CONFIG", Path(d) / "nope.toml"):
            os.environ.pop("NIGHTWATCH_CONFIG", None)
            cwd = os.getcwd()
            os.chdir(d)
            try:
                code, _, err = call(["run", "example.de"])
            finally:
                os.chdir(cwd)
        self.assertEqual(code, 2)
        self.assertIn("no config file found", err)

    def test_local_toml_in_cwd_is_picked_up(self):
        from nightwatch.config import config_path
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("NIGHTWATCH_CONFIG", None)
            (Path(d) / "config").mkdir()
            shutil.copy(CONFIG, Path(d) / "config" / "local.toml")
            cwd = os.getcwd()
            os.chdir(d)
            try:
                self.assertEqual(config_path(), Path("config/local.toml"))
            finally:
                os.chdir(cwd)

    def test_render_with_sarif(self):
        f = Finding(check="web.exposed_path", area="web", title="t", asset="benni.tech:443", evidence="e",
                    confidence=CONFIRMED, severity="high", why="w", fix_summary="s", fix_steps=["a"],
                    owner_hint="o", verify="v")
        run = {"version": __version__, "domain": "benni.tech", "scan_date": "2026-12-18T00:00:00Z",
               "consent_reference": "test", "findings": [vars(f)], "services": [], "probes": [],
               "discovery": {"hosts": [], "sources": {}}, "coverage": {}, "tools": {},
               "inventory": {"hosts": 0, "services": 0}}
        with tempfile.TemporaryDirectory() as d:
            rf = Path(d) / "run.json"
            rf.write_text(json.dumps(run), encoding="utf-8")
            sarif = Path(d) / "out.sarif"
            code, _, err = call(["--config", str(CONFIG), "render", str(rf), "--out", str(Path(d) / "r.html"),
                                 "--sarif", str(sarif), "--sarif-anchor", "scope.yml"])
            self.assertEqual(code, 0, err)
            doc = json.loads(sarif.read_text(encoding="utf-8"))
        res = doc["runs"][0]["results"]
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "scope.yml")

    def test_delete_stays_inside_data_dir(self):
        with tempfile.TemporaryDirectory() as d:
            data = Path(d) / "data"
            (data / "benni.tech").mkdir(parents=True)
            cfg = mock.Mock(paths={"data_dir": str(data)})
            for bad in ("..", ".", "", "/", "benni.tech/..", "../data"):
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(cli.cmd_delete(cfg, mock.Mock(domain=bad)), 2, bad)
            self.assertTrue((data / "benni.tech").is_dir())
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.cmd_delete(cfg, mock.Mock(domain="Benni.Tech")), 0)
            self.assertFalse((data / "benni.tech").exists())
            self.assertTrue(data.is_dir())


if __name__ == "__main__":
    unittest.main()
