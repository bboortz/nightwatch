"""Packaging smoke tests: version, entry point, stdlib-only runtime, zipapp build."""
import ast
import os
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

import nightwatch
from nightwatch import cli

REPO = Path(__file__).resolve().parent.parent
PYPROJECT = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))


class PackagingTest(unittest.TestCase):
    def test_version_present(self):
        self.assertRegex(nightwatch.__version__, r"^\d+\.\d+\.\d+")

    def test_entry_point(self):
        self.assertTrue(callable(cli.main))
        self.assertEqual(PYPROJECT["project"]["scripts"]["nightwatch"], "nightwatch.cli:main")
        self.assertEqual(PYPROJECT["project"]["name"], "nightwatch-scanner")

    def test_no_runtime_dependencies(self):
        self.assertEqual(PYPROJECT["project"]["dependencies"], [])
        self.assertNotIn("dependencies", PYPROJECT["project"].get("dynamic", []))

    def test_only_stdlib_imports(self):
        """Every absolute import in the package resolves to the standard library."""
        stdlib = set(sys.stdlib_module_names)
        bad = []
        for py in (REPO / "nightwatch").rglob("*.py"):
            for node in ast.walk(ast.parse(py.read_text(encoding="utf-8"))):
                names = []
                if isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0:
                    names = [node.module or ""]
                for n in names:
                    top = n.split(".")[0]
                    if top not in stdlib and top != "nightwatch" and top != "__future__":
                        bad.append(f"{py.relative_to(REPO)}: {n}")
        self.assertEqual(bad, [])

    def test_all_packages_listed(self):
        listed = set(PYPROJECT["tool"]["setuptools"]["packages"])
        found = {str(p.parent.relative_to(REPO)).replace(os.sep, ".")
                 for p in (REPO / "nightwatch").rglob("__init__.py")}
        self.assertEqual(found, listed)

    @unittest.skipUnless(os.name == "posix", "build script is bash")
    def test_zipapp_reproducible_and_runs(self):
        with tempfile.TemporaryDirectory() as d:
            env = {**os.environ, "SOURCE_DATE_EPOCH": "1766016000"}
            outs = []
            for i in (1, 2):
                out = Path(d) / f"nw{i}.pyz"
                subprocess.run(["bash", str(REPO / "scripts" / "build_zipapp.sh"), str(out)], env=env,
                               check=True, capture_output=True, text=True)
                outs.append(out.read_bytes())
            self.assertEqual(outs[0], outs[1])
            p = subprocess.run([sys.executable, str(Path(d) / "nw1.pyz"), "--version"], cwd=d,
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertTrue(re.fullmatch(rf"nightwatch {re.escape(nightwatch.__version__)}\s*", p.stdout))


if __name__ == "__main__":
    unittest.main()
