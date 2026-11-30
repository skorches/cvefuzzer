import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from cvefuzz.adapters.semgrep import scan_static
from cvefuzz.adapters.static_rules import RULES, RULESET_VERSION
from cvefuzz.inventory import discover
from test_static import response, tool

FIXTURE = Path(__file__).parent / "fixtures" / "static"


class StaticRuleTests(unittest.TestCase):
    def test_rule_specific_remediation_and_evidence(self):
        for rule in RULES:
            with self.subTest(rule=rule["id"]), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                (root / "app.py").write_text("eval(value)\n")
                data = response()
                data["results"][0]["check_id"] = rule["id"]
                with patch("cvefuzz.adapters.semgrep.subprocess.run", side_effect=tool(data)):
                    result = scan_static(root, discover(root), "semgrep", root / ".cvefuzz/artifacts", "now")
                self.assertEqual(result.status, "completed")
                finding = result.findings[0]
                self.assertEqual(finding.remediation, rule["metadata"]["remediation"])
                self.assertEqual(finding.evidence[0]["cwe"], rule["metadata"]["cwe"])
                self.assertEqual(finding.evidence[0]["ruleset_version"], RULESET_VERSION)
                self.assertEqual(finding.evidence_kind, "static-warning")
                self.assertEqual(finding.confidence, "low")

    @unittest.skipUnless(os.environ.get("CVEFUZZ_SEMGREP"), "Set CVEFUZZ_SEMGREP for live fixture validation")
    def test_live_all_patterns_exact_files_lines_and_negative_cases(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for source in FIXTURE.iterdir():
                shutil.copyfile(source, root / source.name)
            result = scan_static(root, discover(root), os.environ["CVEFUZZ_SEMGREP"], root / ".cvefuzz/artifacts", "now")
            self.assertEqual(result.status, "completed", result.issues)
            actual = {(finding.location, finding.evidence[0]["start"]["line"], finding.evidence[0]["rule_id"])
                      for finding in result.findings}
            expected = {("positive.py", 5, "cvefuzz.python.dynamic-eval"),
                        ("positive.js", 2, "cvefuzz.javascript.dynamic-eval"),
                        ("positive.js", 3, "cvefuzz.javascript.innerhtml-assignment"),
                        ("positive.ts", 3, "cvefuzz.javascript.dynamic-eval"),
                        ("positive.ts", 4, "cvefuzz.javascript.innerhtml-assignment")}
            expected.update(("positive.py", line, "cvefuzz.python.subprocess-shell") for line in range(6, 11))
            expected.update(("positive.py", line, "cvefuzz.python.requests-no-verify") for line in range(11, 19))
            self.assertEqual(actual, expected)
            self.assertEqual(len(result.findings), len(expected))
            self.assertEqual(len(result.scanned_files), 6)
