"""SARIF 2.1.0 output: mapping rules and validation against the bundled OASIS schema.

The schema (tests/fixtures/sarif-2.1.0.json, OASIS errata01) is checked with a small draft-04
validator below so the test suite stays stdlib-only. If `jsonschema` happens to be installed it
is used as a second opinion.
"""
import json
import re
import unittest
from pathlib import Path

from nightwatch.model import CONFIRMED, LIKELY, Finding
from nightwatch.sarif import AUTOMATION_ID, to_sarif

SCHEMA = json.loads((Path(__file__).parent / "fixtures" / "sarif-2.1.0.json").read_text(encoding="utf-8"))

_TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}


def _is_type(v, t):
    if t == "integer":
        return isinstance(v, int) and not isinstance(v, bool)
    if t == "number":
        return isinstance(v, (int, float)) and not isinstance(v, bool)
    return isinstance(v, _TYPES[t])


def validate(inst, schema, root=SCHEMA, path="$"):
    """Errors (list of str) of `inst` against a draft-04 subset: the keywords the SARIF schema uses."""
    if "$ref" in schema:
        node = root
        for part in schema["$ref"].lstrip("#/").split("/"):
            node = node[part]
        return validate(inst, node, root, path)
    errs = []
    t = schema.get("type")
    if t and not any(_is_type(inst, x) for x in ([t] if isinstance(t, str) else t)):
        return [f"{path}: expected {t}, got {type(inst).__name__}"]
    if "enum" in schema and inst not in schema["enum"]:
        errs.append(f"{path}: {inst!r} not in {schema['enum']}")
    if "pattern" in schema and isinstance(inst, str) and not re.search(schema["pattern"], inst):
        errs.append(f"{path}: {inst!r} does not match {schema['pattern']}")
    if "minimum" in schema and _is_type(inst, "number") and inst < schema["minimum"]:
        errs.append(f"{path}: {inst} < {schema['minimum']}")
    if "maximum" in schema and _is_type(inst, "number") and inst > schema["maximum"]:
        errs.append(f"{path}: {inst} > {schema['maximum']}")
    if isinstance(inst, dict):
        for k in schema.get("required", []):
            if k not in inst:
                errs.append(f"{path}: missing {k!r}")
        props = schema.get("properties", {})
        for k, v in inst.items():
            if k in props:
                errs += validate(v, props[k], root, f"{path}.{k}")
            elif schema.get("additionalProperties") is False:
                errs.append(f"{path}: unexpected property {k!r}")
            elif isinstance(schema.get("additionalProperties"), dict):
                errs += validate(v, schema["additionalProperties"], root, f"{path}.{k}")
    if isinstance(inst, list):
        if len(inst) < schema.get("minItems", 0):
            errs.append(f"{path}: fewer than {schema['minItems']} items")
        if schema.get("uniqueItems"):
            seen = [json.dumps(x, sort_keys=True) for x in inst]
            if len(seen) != len(set(seen)):
                errs.append(f"{path}: items not unique")
        if isinstance(schema.get("items"), dict):
            for i, x in enumerate(inst):
                errs += validate(x, schema["items"], root, f"{path}[{i}]")
    for key in ("anyOf", "oneOf"):
        if key in schema:
            ok = sum(not validate(inst, s, root, path) for s in schema[key])
            if (key == "anyOf" and ok == 0) or (key == "oneOf" and ok != 1):
                errs.append(f"{path}: {key} not satisfied")
    return errs


def mk(check, severity, **kw):
    base = dict(check=check, area="web", title=f"DE {check}", asset="benni.tech:443", evidence="e",
                confidence=CONFIRMED, severity=severity, why="warum", fix_summary="beheben", fix_steps=["a"],
                owner_hint="o", verify="v",
                i18n={"en": {"title": f"EN {check}", "why": "why", "fix_summary": "fix it"}})
    base.update(kw)
    return vars(Finding(**base))


RUN = {
    "version": "0.1.0.dev0", "domain": "benni.tech", "scan_date": "2026-12-18T12:00:00Z",
    "traffic_light": "red",
    "findings": [
        mk("web.exposed_path", "high", evidence="/.git/HEAD"),
        mk("web.exposed_path", "high", asset="www.benni.tech:443"),
        mk("web.headers", "medium"),
        mk("tls.cert_quality", "low"),
        mk("dns.info", "info", area="dns"),
        mk("vuln.banner_cve", "medium", confidence=LIKELY, cvss=9.8, cves=["CVE-2016-0777"],
           exploited_in_wild=True, epss=0.42, asset="trx.benni.tech:22"),
    ],
    "coverage": {
        "testssl.sh": [{"target": "benni.tech:443", "tool": "testssl.sh", "findings": 0}],
        "ssh-audit": [{"target": "trx.benni.tech:22", "tool": "ssh-audit", "error": "timeout"}],
        "exposed-paths": [{"target": "trx.benni.tech:80", "tool": "exposed-paths", "findings": 0,
                           "paths": 10, "unanswered": 6}],
    },
}


class SarifSchemaTest(unittest.TestCase):
    def test_validator_rejects_broken_documents(self):
        # guard against a validator that accepts everything
        self.assertTrue(validate({"version": "2.1.0"}, SCHEMA))
        self.assertTrue(validate({"version": "9", "runs": []}, SCHEMA))
        bad = to_sarif(RUN)
        bad["runs"][0]["results"][0]["level"] = "critical"
        self.assertTrue(validate(bad, SCHEMA))

    def test_valid_against_schema(self):
        doc = to_sarif(RUN, anchor="scope.yml")
        self.assertEqual(validate(doc, SCHEMA), [])
        try:
            import jsonschema  # optional second opinion, not a dependency
        except ImportError:
            return
        jsonschema.Draft4Validator(SCHEMA).validate(doc)

    def test_empty_run_is_valid(self):
        doc = to_sarif({"findings": [], "coverage": {}})
        self.assertEqual(validate(doc, SCHEMA), [])
        self.assertEqual(doc["runs"][0]["results"], [])
        self.assertTrue(doc["runs"][0]["invocations"][0]["executionSuccessful"])

    def test_round_trips_through_json(self):
        json.loads(json.dumps(to_sarif(RUN)))


class SarifMappingTest(unittest.TestCase):
    def setUp(self):
        self.doc = to_sarif(RUN, anchor="scope.yml")
        self.run = self.doc["runs"][0]
        self.results = self.run["results"]

    def test_header(self):
        self.assertEqual(self.doc["version"], "2.1.0")
        self.assertEqual(self.run["automationDetails"]["id"], AUTOMATION_ID)
        self.assertEqual(AUTOMATION_ID, "nightwatch/v1")
        self.assertEqual(self.run["tool"]["driver"]["name"], "nightwatch")

    def test_levels_from_severity(self):
        self.assertEqual([r["level"] for r in self.results],
                         ["error", "error", "warning", "note", "note", "warning"])

    def test_rule_ids_and_index(self):
        rules = self.run["tool"]["driver"]["rules"]
        self.assertEqual(len(rules), 5)  # two exposed_path results share a rule
        for r in self.results:
            self.assertTrue(r["ruleId"].startswith("nw."))
            self.assertEqual(rules[r["ruleIndex"]]["id"], r["ruleId"])
        self.assertEqual(self.results[0]["ruleId"], "nw.web.exposed_path")

    def test_security_severity_and_tags(self):
        sev = [r["properties"]["security-severity"] for r in self.results]
        self.assertEqual(sev, ["9.0", "9.0", "6.0", "3.0", "1.0", "9.8"])  # CVSS wins over the mapping
        for r in self.results:
            self.assertIsInstance(r["properties"]["security-severity"], str)
            self.assertEqual(r["properties"]["tags"], ["security"])
        for rule in self.run["tool"]["driver"]["rules"]:
            self.assertEqual(rule["properties"]["tags"], ["security"])
            self.assertIn("security-severity", rule["properties"])

    def test_message_is_english(self):
        m = self.results[0]["message"]["text"]
        self.assertIn("EN web.exposed_path", m)
        self.assertIn("benni.tech:443", m)
        self.assertNotIn("DE ", m)

    def test_likely_label_kept(self):
        r = self.results[5]
        self.assertEqual(r["properties"]["confidence"], "likely")
        self.assertIn("likely", r["message"]["text"])
        self.assertTrue(r["properties"]["kev"])
        self.assertEqual(r["properties"]["cves"], ["CVE-2016-0777"])

    def test_anchor_and_logical_location(self):
        loc = self.results[0]["locations"][0]
        self.assertEqual(loc["physicalLocation"]["artifactLocation"]["uri"], "scope.yml")
        self.assertEqual(loc["logicalLocations"][0]["name"], "benni.tech:443")

    def test_stable_fingerprints(self):
        again = to_sarif(RUN, anchor="scope.yml")["runs"][0]["results"]
        fp = [r["partialFingerprints"][AUTOMATION_ID] for r in self.results]
        self.assertEqual(fp, [r["partialFingerprints"][AUTOMATION_ID] for r in again])
        self.assertEqual(len(set(fp)), len(fp))

    def test_failed_checks_are_not_clean(self):
        inv = self.run["invocations"][0]
        self.assertFalse(inv["executionSuccessful"])
        notes = {(n["level"], n["descriptor"]["id"]) for n in inv["toolExecutionNotifications"]}
        self.assertIn(("error", "nw.coverage.ssh-audit"), notes)
        self.assertIn(("warning", "nw.coverage.exposed-paths"), notes)
        self.assertNotIn(("error", "nw.coverage.testssl.sh"), notes)


if __name__ == "__main__":
    unittest.main()
