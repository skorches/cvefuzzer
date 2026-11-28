import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cvefuzz.adapters.suppressions import load_suppressions
from cvefuzz.cli import main
from cvefuzz.storage import Store
from test_static import response, tool


class SuppressionTests(unittest.TestCase):
    def test_invalid_suppressions_fail_before_analyzer(self):
        entries = [{}, [None], [{"fingerprint": "*", "reason": "blanket"}],
                   [{"fingerprint": "a" * 64, "reason": " "}],
                   [{"fingerprint": "a" * 64, "reason": "test", "extra": True}],
                   [{"fingerprint": "a" * 64, "reason": "test"}] * 2]
        for entry in entries:
            with self.subTest(entry=entry), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                path = root / "suppressions.json"
                path.write_text(json.dumps(entry))
                with self.assertRaises(ValueError):
                    load_suppressions(path)
                with patch("cvefuzz.adapters.semgrep.subprocess.run") as runner, contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(main(["static", str(root), "--suppressions", str(path)]), 2)
                runner.assert_not_called()

    def test_exact_match_retains_evidence_reason_and_raw_output(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "app.py").write_text("eval(value)\n")
            output = root / ".cvefuzz/report.json"
            html = root / ".cvefuzz/report.html"
            args = ["static", str(root), "--database", str(root / ".cvefuzz/scans.db"),
                    "--output", str(output), "--html", str(html)]
            with patch("cvefuzz.adapters.semgrep.subprocess.run", side_effect=tool()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(args), 1)
                first = json.loads(output.read_text())
                path = root / "suppressions.json"
                path.write_text(json.dumps([{"fingerprint": first["findings"][0]["fingerprint"], "reason": "Reviewed <script>constant fixture</script>"}]))
                self.assertEqual(main(args + ["--suppressions", str(path)]), 0)
                result = json.loads(output.read_text())
                self.assertEqual(result["findings"], [])
                suppressed = result["suppressed_findings"][0]
                self.assertEqual(suppressed["finding"]["evidence"], first["findings"][0]["evidence"])
                self.assertIn("Reviewed", suppressed["reason"])
                self.assertNotIn("<script>", html.read_text())
                raw = next(Path(p) for p in result["artifacts"] if p.endswith("semgrep.json"))
                self.assertEqual(json.loads(raw.read_text()), response())
                store = Store(root / ".cvefuzz/scans.db")
                try:
                    self.assertEqual(store.get(result["scan_id"])["suppressed_findings"], result["suppressed_findings"])
                finally:
                    store.close()
                errors = response()
                errors["errors"] = [{"type": "Parse error elsewhere"}]
                with patch("cvefuzz.adapters.semgrep.subprocess.run", side_effect=tool(errors)):
                    self.assertEqual(main(args + ["--suppressions", str(path), "--fail-on", "never"]), 2)
                self.assertEqual(len(json.loads(output.read_text())["suppressed_findings"]), 1)
                (root / "app.py").write_text("eval(other)\n")
                self.assertEqual(main(args + ["--suppressions", str(path)]), 2)
                changed = json.loads(output.read_text())
                self.assertEqual(len(changed["findings"]), 1)
                self.assertNotEqual(changed["findings"][0]["fingerprint"], first["findings"][0]["fingerprint"])
                stale = [{"fingerprint": "0" * 64, "reason": "old finding"}]
                path.write_text(json.dumps(stale))
                self.assertEqual(main(args + ["--suppressions", str(path), "--fail-on", "never"]), 2)
                self.assertEqual(len(json.loads(output.read_text())["findings"]), 1)
