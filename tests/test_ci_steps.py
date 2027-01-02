"""Offline unit tests for tools/verify.py report, tools/ci_steps.py and foundation.yml IDs (E00-S9)."""

import contextlib
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import ci_steps  # noqa: E402
import common  # noqa: E402
import platform_report as pr  # noqa: E402
import verify  # noqa: E402


class VerifyReportAndCiStepsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ci-steps-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_verify_writes_verify_json_and_marks_unrun_steps_untested(self):
        out_dir = self.tmp / "out"
        out_dir.mkdir()
        stale = out_dir / "verify.json"
        stale.write_text('{"outcome": "passed", "stale": true}\n', encoding="utf-8")

        steps = (
            ("check", lambda _d: True),
            ("lint", lambda _d: False),
            ("test", lambda _d: None),
        )
        buf = io.StringIO()
        with mock.patch.object(verify, "STEPS", steps), contextlib.redirect_stdout(buf):
            rc = verify.main(["--out", str(out_dir)])
        self.assertEqual(rc, 1)
        data = json.loads(stale.read_text(encoding="utf-8"))
        self.assertNotIn("stale", data)
        self.assertEqual(data["check"], "verify")
        self.assertEqual(data["outcome"], "failed")
        by_id = {c["id"]: c["outcome"] for c in data["cases"]}
        self.assertEqual(by_id, {"check": "passed", "lint": "failed", "test": "untested"})

        # Early abort via signal (SystemExit > 128) marks unrun steps untested.
        def abort_step(_d):
            raise SystemExit(143)

        steps_abort = (("check", lambda _d: True), ("lint", abort_step), ("test", lambda _d: True))
        with mock.patch.object(verify, "STEPS", steps_abort), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit):
                verify.main(["--out", str(out_dir)])
        data2 = json.loads(stale.read_text(encoding="utf-8"))
        by_id2 = {c["id"]: c["outcome"] for c in data2["cases"]}
        self.assertEqual(by_id2, {"check": "passed", "lint": "untested", "test": "untested"})

    def test_ci_steps_maps_outcomes_uses_outcome_not_conclusion_and_hides_outputs(self):
        secret = "SUPER_SECRET_STEP_OUTPUT_VALUE_12345"
        steps_payload = {
            sid: {"outcome": "success", "conclusion": "success", "outputs": {"leak": secret}}
            for sid in ci_steps.REQUIRED_STEP_IDS["linux"]
        }
        # outcome=failure with conclusion=success must record failed!
        steps_payload["unit_tests"] = {"outcome": "failure", "conclusion": "success", "outputs": {"x": secret}}
        steps_payload["window_probe"] = {"outcome": "skipped", "conclusion": "skipped"}
        steps_payload["frame_probe"] = {"outcome": "cancelled", "conclusion": "cancelled"}
        del steps_payload["baseline"]

        out_path = self.tmp / "ci_steps.json"
        res = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "ci_steps.py"), "--os", "linux", "--out", str(out_path)],
            env={"PATH": "/usr/bin:/bin", "STEPS_JSON": json.dumps(steps_payload)},
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        raw = out_path.read_text(encoding="utf-8")
        self.assertNotIn(secret, raw)
        self.assertNotIn(secret, res.stdout)
        self.assertNotIn(secret, res.stderr)
        self.assertNotIn("outputs", raw)

        data = json.loads(raw)
        self.assertEqual(data["check"], "ci_steps")
        self.assertEqual(data["outcome"], "failed")
        by_id = {c["id"]: (c["outcome"], c["observed"]) for c in data["cases"]}
        self.assertEqual(by_id["install_toolchain"], ("passed", "success"))
        self.assertEqual(by_id["install_linux_deps"], ("passed", "success"))
        self.assertEqual(by_id["unit_tests"], ("failed", "failure"))
        self.assertEqual(by_id["window_probe"], ("untested", "skipped"))
        self.assertEqual(by_id["frame_probe"], ("untested", "cancelled"))
        self.assertEqual(by_id["baseline"], ("untested", "missing"))

        # macOS omits the two Linux dependency steps (8 cases total).
        mac_steps = {sid: {"outcome": "success", "conclusion": "success"} for sid in ci_steps.REQUIRED_STEP_IDS["macos"]}
        mac_out = self.tmp / "ci_steps_mac.json"
        with mock.patch.object(common, "os_key", return_value="macos"), mock.patch.object(
            common, "platform_info", return_value={"os": "darwin", "arch": "arm64", "os_version": "15.8.3"}
        ):
            outcome, cases = ci_steps.write_ci_steps_report(mac_out, "macos", json.dumps(mac_steps))
        self.assertEqual(outcome, "passed")
        self.assertEqual(len(cases), 8)

    def test_ci_steps_rejects_missing_or_malformed_steps_json(self):
        out_path = self.tmp / "stale_ci_steps.json"
        out_path.write_text('{"outcome": "passed"}\n', encoding="utf-8")
        res = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "ci_steps.py"), "--os", "linux", "--out", str(out_path)],
            env={"PATH": "/usr/bin:/bin", "STEPS_JSON": "{not-json"},
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 1)
        self.assertFalse(out_path.exists())

    def test_foundation_workflow_has_every_required_ci_step_id(self):
        wf_text = (ROOT / ".github" / "workflows" / "foundation.yml").read_text(encoding="utf-8")
        # Extract the toolchain job block (before `  report:`).
        m = re.search(r"(?m)^  toolchain:\n([\s\S]*?)^  report:", wf_text)
        self.assertIsNotNone(m, "foundation.yml missing toolchain/report jobs")
        toolchain_block = m.group(1)
        found_ids = re.findall(r"(?m)^\s+id:\s*([A-Za-z0-9_-]+)\s*$", toolchain_block)

        expected_table = pr.load_expected_cases()
        for os_name in ("linux", "macos"):
            req = ci_steps.REQUIRED_STEP_IDS[os_name]
            self.assertEqual(sorted(req), expected_table[os_name]["ci_steps"]["ids"])
            for sid in req:
                self.assertIn(sid, found_ids, f"foundation.yml toolchain job missing step id {sid!r}")

        # ci_steps step must run after baseline and before scan.
        self.assertIn("ci_steps", found_ids)
        self.assertIn("scan", found_ids)
        self.assertLess(found_ids.index("baseline"), found_ids.index("ci_steps"))
        self.assertLess(found_ids.index("ci_steps"), found_ids.index("scan"))

    def test_foundation_workflow_publishes_summary_only_after_scan(self):
        wf_text = (ROOT / ".github" / "workflows" / "foundation.yml").read_text(encoding="utf-8")
        report_block = wf_text.split("\n  report:\n", 1)[1]
        scan_pos = report_block.index("id: scan_report")
        summary_positions = [m.start() for m in re.finditer(r"GITHUB_STEP_SUMMARY", report_block)]
        self.assertTrue(summary_positions, "report job must write GITHUB_STEP_SUMMARY")
        for pos in summary_positions:
            self.assertGreater(pos, scan_pos, "GITHUB_STEP_SUMMARY must only be written after scan_report")
        self.assertIn("steps.scan_report.outcome", report_block)
        self.assertIn("withheld", report_block.lower())

        # Enforce CI report verdict must run only after scan_report succeeded, and
        # no step before scan_report may print report text (simulate redirects to a file).
        verdict_pos = report_block.index("name: Enforce CI report verdict")
        self.assertGreater(verdict_pos, scan_pos)
        verdict_block = report_block[verdict_pos:]
        self.assertIn("steps.scan_report.outcome == 'success'", verdict_block)
        before_scan = report_block[:scan_pos]
        self.assertIn("> out/report/release_simulation.txt", before_scan)
        self.assertNotIn("cat out/report/", before_scan)
        self.assertNotIn("ci-verdict", before_scan)


if __name__ == "__main__":
    unittest.main()
