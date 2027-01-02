"""Offline unit tests for tools/release_gate.py (E00-S9, E00-REQ-28, E00-REQ-29)."""

import ast
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))

import common  # noqa: E402
import platform_report as pr  # noqa: E402
import release_gate as rg  # noqa: E402
import report_validate as rv  # noqa: E402
from report_fixtures import REV_A, REV_B, make_all_reports, write_report_dir  # noqa: E402


class ReleaseGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="release-gate-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _build_combined(self, linux_reports=None, macos_reports=None, *, revision=REV_A, jobs_result="success"):
        lpath = mpath = None
        if linux_reports is not None:
            ldir = self.tmp / "in_linux"
            write_report_dir(ldir, linux_reports)
            lpath = self.tmp / "linux.json"
            pr.main(["build", "--os", "linux", "--revision", revision, "--in", str(ldir), "--out", str(lpath)])
        if macos_reports is not None:
            mdir = self.tmp / "in_macos"
            write_report_dir(mdir, macos_reports)
            mpath = self.tmp / "macos.json"
            pr.main(["build", "--os", "macos", "--revision", revision, "--in", str(mdir), "--out", str(mpath)])
        cpath = self.tmp / "combined.json"
        cmd = ["combine", "--revision", revision, "--out", str(cpath)]
        if jobs_result is not None:
            cmd += ["--platform-jobs-result", jobs_result]
        if lpath:
            cmd += ["--linux", str(lpath)]
        if mpath:
            cmd += ["--macos", str(mpath)]
        pr.main(cmd)
        return cpath

    def _write_issues(self, payload):
        p = self.tmp / "issues.json"
        if isinstance(payload, str):
            p.write_text(payload, encoding="utf-8")
        else:
            p.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return p

    def _run_gate(self, *args, jobs_result="success"):
        cmd = [sys.executable, str(ROOT / "tools" / "release_gate.py"), *args]
        if jobs_result is not None and "--platform-jobs-result" not in args:
            cmd += ["--platform-jobs-result", jobs_result]
        return subprocess.run(cmd, capture_output=True, text=True)

    def test_release_gate_has_no_network_subprocess_or_token_code(self):
        src = (ROOT / "tools" / "release_gate.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        forbidden = {"urllib", "http", "socket", "subprocess", "requests", "ssl", "ftplib", "smtplib"}
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & forbidden, set())
        self.assertNotIn("GITHUB_TOKEN", src)
        self.assertNotIn("GH_TOKEN", src)

    def test_everything_green_passes_gate(self):
        combined = self._build_combined(make_all_reports("linux", REV_A), make_all_reports("macos", REV_A))
        issues = self._write_issues([])
        out_json = self.tmp / "sim.json"
        res = self._run_gate(
            "simulate", "--report", str(combined), "--revision", REV_A, "--issues", str(issues), "--json-out", str(out_json)
        )
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout.strip(), "simulation only: nothing was published")
        data = json.loads(out_json.read_text())
        self.assertTrue(data["allowed"])
        self.assertFalse(data["published"])
        self.assertEqual(data["blocking_reasons"], [])

    def test_failing_sandbox_without_critical_issue_blocks_and_marks_failed(self):
        linux = make_all_reports("linux", REV_A)
        linux["sandbox"]["cases"][1]["observed"] = "allowed"
        linux["sandbox"]["cases"][1]["outcome"] = "failed"
        linux["sandbox"]["outcome"] = "failed"
        combined = self._build_combined(linux, make_all_reports("macos", REV_A))
        issues = self._write_issues([])

        comb_data = json.loads(combined.read_text())
        self.assertEqual(comb_data["platforms"]["linux"]["outcome"], "failed")

        sim = self._run_gate("simulate", "--report", str(combined), "--revision", REV_A, "--issues", str(issues))
        self.assertEqual(sim.returncode, 1)
        self.assertIn("linux/sandbox", sim.stdout)
        self.assertIn("failed", sim.stdout)

        ci = self._run_gate("ci-verdict", "--report", str(combined), "--revision", REV_A, "--issues", str(issues), "--allow-smoke-baseline")
        self.assertEqual(ci.returncode, 1)

    def test_absent_macos_runner_blocks_and_marks_untested(self):
        combined = self._build_combined(make_all_reports("linux", REV_A), None)
        issues = self._write_issues([])

        comb_data = json.loads(combined.read_text())
        self.assertEqual(comb_data["platforms"]["macos"]["outcome"], "untested")
        self.assertEqual(comb_data["platforms"]["macos"]["reason"], "runner absent")

        sim = self._run_gate("simulate", "--report", str(combined), "--revision", REV_A, "--issues", str(issues))
        self.assertEqual(sim.returncode, 1)
        self.assertIn("macos", sim.stdout)
        self.assertIn("runner absent", sim.stdout)

        ci = self._run_gate("ci-verdict", "--report", str(combined), "--revision", REV_A, "--issues", str(issues), "--allow-smoke-baseline")
        self.assertEqual(ci.returncode, 1)

    def test_stale_revision_check_and_mismatched_combined_revision_block(self):
        linux = make_all_reports("linux", REV_A)
        linux["ipc"]["revision"] = REV_B
        combined = self._build_combined(linux, make_all_reports("macos", REV_A))
        issues = self._write_issues([])

        sim = self._run_gate("simulate", "--report", str(combined), "--revision", REV_A, "--issues", str(issues))
        self.assertEqual(sim.returncode, 1)
        self.assertIn("stale revision", sim.stdout)

        # Also test valid report for REV_A simulated against REV_B.
        green = self._build_combined(make_all_reports("linux", REV_A), make_all_reports("macos", REV_A))
        sim_wrong = self._run_gate("simulate", "--report", str(green), "--revision", REV_B, "--issues", str(issues))
        self.assertEqual(sim_wrong.returncode, 1)
        self.assertIn("revision_mismatch", sim_wrong.stdout)

    def test_passed_report_with_untested_case_tampered_p95_and_skipped_check_block(self):
        issues = self._write_issues([])

        # Passed report with untested case inside
        linux_u = make_all_reports("linux", REV_A)
        linux_u["window"]["cases"].append({"id": "extra_untested", "requirement": "E00-REQ-06", "expected": "ok", "observed": "no", "outcome": "untested"})
        comb_u = self._build_combined(linux_u, make_all_reports("macos", REV_A))
        res_u = self._run_gate("simulate", "--report", str(comb_u), "--revision", REV_A, "--issues", str(issues))
        self.assertEqual(res_u.returncode, 1)
        self.assertIn("contradictory", res_u.stdout)

        # Tampered p95
        linux_p = make_all_reports("linux", REV_A)
        linux_p["baseline"]["groups"]["linux_desktop"]["statistics"]["startup"]["p95_startup_to_input_ms"] = 0.5
        comb_p = self._build_combined(linux_p, make_all_reports("macos", REV_A))
        res_p = self._run_gate("simulate", "--report", str(comb_p), "--revision", REV_A, "--issues", str(issues))
        self.assertEqual(res_p.returncode, 1)
        self.assertIn("linux/baseline", res_p.stdout)

        # Skipped check
        linux_s = make_all_reports("linux", REV_A)
        linux_s["pattern"]["outcome"] = "skipped"
        comb_s = self._build_combined(linux_s, make_all_reports("macos", REV_A))
        res_s = self._run_gate("simulate", "--report", str(comb_s), "--revision", REV_A, "--issues", str(issues))
        self.assertEqual(res_s.returncode, 1)
        self.assertIn("skipped", res_s.stdout)

    def test_critical_issue_open_mitigated_and_closed(self):
        combined = self._build_combined(make_all_reports("linux", REV_A), make_all_reports("macos", REV_A))

        # Open unmitigated critical issue (gh dict label format) -> blocks with #42
        open_iss = self._write_issues([
            {"number": 42, "state": "OPEN", "labels": [{"name": "critical"}, {"name": "security"}]},
        ])
        res = self._run_gate("simulate", "--report", str(combined), "--revision", REV_A, "--issues", str(open_iss))
        self.assertEqual(res.returncode, 1)
        self.assertIn("#42", res.stdout)
        self.assertIn("critical_issue", res.stdout)
        ci = self._run_gate("ci-verdict", "--report", str(combined), "--revision", REV_A, "--issues", str(open_iss), "--allow-smoke-baseline")
        self.assertEqual(ci.returncode, 1)

        # Open critical issue WITH mitigated label -> passes
        mit_iss = self._write_issues([
            {"number": 42, "state": "OPEN", "labels": [{"name": "critical"}, {"name": "mitigated"}]},
        ])
        res_mit = self._run_gate("simulate", "--report", str(combined), "--revision", REV_A, "--issues", str(mit_iss))
        self.assertEqual(res_mit.returncode, 0)
        self.assertEqual(res_mit.stdout.strip(), "simulation only: nothing was published")

        # Closed critical issue without mitigated -> passes
        closed_iss = self._write_issues([
            {"number": 43, "state": "CLOSED", "labels": ["critical"]},
        ])
        res_closed = self._run_gate("simulate", "--report", str(combined), "--revision", REV_A, "--issues", str(closed_iss))
        self.assertEqual(res_closed.returncode, 0)

    def test_missing_empty_and_malformed_issue_list_block(self):
        combined = self._build_combined(make_all_reports("linux", REV_A), make_all_reports("macos", REV_A))

        # Missing file (simulates failed `gh issue list`)
        res_missing = self._run_gate("simulate", "--report", str(combined), "--revision", REV_A, "--issues", str(self.tmp / "absent.json"))
        self.assertEqual(res_missing.returncode, 1)
        self.assertIn("issues_unreadable", res_missing.stdout)

        # Empty file
        empty = self._write_issues("")
        res_empty = self._run_gate("simulate", "--report", str(combined), "--revision", REV_A, "--issues", str(empty))
        self.assertEqual(res_empty.returncode, 1)
        self.assertIn("issues_unreadable", res_empty.stdout)

        # Corrupt JSON
        bad = self._write_issues("{broken")
        res_bad = self._run_gate("simulate", "--report", str(combined), "--revision", REV_A, "--issues", str(bad))
        self.assertEqual(res_bad.returncode, 1)
        self.assertIn("issues_unreadable", res_bad.stdout)

        # Wrong JSON type (object instead of array)
        wrong_type = self._write_issues({"issues": []})
        res_wt = self._run_gate("simulate", "--report", str(combined), "--revision", REV_A, "--issues", str(wrong_type))
        self.assertEqual(res_wt.returncode, 1)
        self.assertIn("issues_malformed", res_wt.stdout)

    def test_ci_verdict_distinguishes_known_limits_smoke_and_unexpected_untested(self):
        issues = self._write_issues([])

        # Normal PR run: smoke baseline on both OSes + macOS known window limit.
        comb_pr = self._build_combined(
            make_all_reports("linux", REV_A, smoke_baseline=True),
            make_all_reports("macos", REV_A, smoke_baseline=True, macos_window_limit=True),
        )
        sim_pr = self._run_gate("simulate", "--report", str(comb_pr), "--revision", REV_A, "--issues", str(issues))
        self.assertEqual(sim_pr.returncode, 1)
        self.assertIn("baseline_smoke", sim_pr.stdout)
        self.assertIn("known_limit", sim_pr.stdout)

        ci_pr = self._run_gate("ci-verdict", "--report", str(comb_pr), "--revision", REV_A, "--issues", str(issues), "--allow-smoke-baseline")
        self.assertEqual(ci_pr.returncode, 0)

        # Dispatched full-baseline run does NOT allow smoke baseline.
        ci_full_fail = self._run_gate("ci-verdict", "--report", str(comb_pr), "--revision", REV_A, "--issues", str(issues))
        self.assertEqual(ci_full_fail.returncode, 1)

        # Full baseline + macOS known window limit -> simulate refuses, ci-verdict passes.
        comb_full = self._build_combined(
            make_all_reports("linux", REV_A, smoke_baseline=False),
            make_all_reports("macos", REV_A, smoke_baseline=False, macos_window_limit=True),
        )
        sim_full = self._run_gate("simulate", "--report", str(comb_full), "--revision", REV_A, "--issues", str(issues))
        self.assertEqual(sim_full.returncode, 1)
        ci_full_ok = self._run_gate("ci-verdict", "--report", str(comb_full), "--revision", REV_A, "--issues", str(issues))
        self.assertEqual(ci_full_ok.returncode, 0)

        # Unexpected macOS untested case (TCC refused window_open) -> ci-verdict MUST fail!
        macos_tcc = make_all_reports("macos", REV_A, smoke_baseline=True, macos_window_limit=True)
        macos_tcc["window"]["cases"][0]["outcome"] = "untested"
        macos_tcc["window"]["cases"][0]["observed"] = {"untested_reason": "tcc_accessibility_denied"}
        macos_tcc["window"]["outcome"] = "untested"
        comb_tcc = self._build_combined(make_all_reports("linux", REV_A, smoke_baseline=True), macos_tcc)
        ci_tcc = self._run_gate("ci-verdict", "--report", str(comb_tcc), "--revision", REV_A, "--issues", str(issues), "--allow-smoke-baseline")
        self.assertEqual(ci_tcc.returncode, 1)
        self.assertIn("window_open", ci_tcc.stderr)

    def test_forged_combined_report_fields_are_rejected(self):
        issues = self._write_issues([])

        # Control 1: full baseline + macOS known window limit passes ci-verdict.
        comb_kl = self._build_combined(
            make_all_reports("linux", REV_A, smoke_baseline=False),
            make_all_reports("macos", REV_A, smoke_baseline=False, macos_window_limit=True),
        )
        ctrl1 = self._run_gate("ci-verdict", "--report", str(comb_kl), "--revision", REV_A, "--issues", str(issues))
        self.assertEqual(ctrl1.returncode, 0, ctrl1.stderr)

        # 1. Forged known_limit=True on a non-known-limit untested case (valid counts/outcomes) must fail ci-verdict.
        forged_kl = json.loads(comb_kl.read_text())
        mwin = forged_kl["platforms"]["macos"]["checks"]["window"]
        mwin["untested_cases"].append({
            "id": "window_open",
            "requirement": "E00-REQ-05",
            "reason": "forged",
            "known_limit": True,
        })
        mwin["case_counts"]["untested"] += 1
        mwin["case_counts"]["passed"] -= 1
        p1 = self.tmp / "forged_kl.json"
        p1.write_text(json.dumps(forged_kl))
        res1 = self._run_gate("ci-verdict", "--report", str(p1), "--revision", REV_A, "--issues", str(issues))
        self.assertEqual(res1.returncode, 1)
        self.assertIn("UNEXPECTED_REFUSAL [check_untested]: macos/window/window_open", res1.stderr)
        self.assertNotIn("invalid case counts", res1.stderr)

        # Control 2: all-green report passes simulate.
        comb_green = self._build_combined(
            make_all_reports("linux", REV_A, smoke_baseline=False),
            make_all_reports("macos", REV_A, smoke_baseline=False, macos_window_limit=False),
        )
        ctrl2 = self._run_gate("simulate", "--report", str(comb_green), "--revision", REV_A, "--issues", str(issues))
        self.assertEqual(ctrl2.returncode, 0, ctrl2.stdout)

        # 2. Forged baseline or png outcome=passed with ONLY stats_verified=False must block simulate on that guard.
        green_data = json.loads(comb_green.read_text())
        for chk in ("baseline", "png"):
            forged_stat = json.loads(json.dumps(green_data))
            forged_stat["platforms"]["linux"]["checks"][chk]["stats_verified"] = False
            p2 = self.tmp / f"forged_stat_{chk}.json"
            p2.write_text(json.dumps(forged_stat))
            res2 = self._run_gate("simulate", "--report", str(p2), "--revision", REV_A, "--issues", str(issues))
            self.assertEqual(res2.returncode, 1)
            self.assertEqual(
                res2.stdout.strip(),
                f"BLOCKED [check_contradictory]: linux/{chk}: claims passed without verified statistics",
            )

        # Control 3: clean smoke baseline + macOS known window limit passes ci-verdict --allow-smoke-baseline.
        comb_smoke = self._build_combined(
            make_all_reports("linux", REV_A, smoke_baseline=True),
            make_all_reports("macos", REV_A, smoke_baseline=True, macos_window_limit=True),
        )
        ctrl3 = self._run_gate(
            "ci-verdict", "--report", str(comb_smoke), "--revision", REV_A, "--issues", str(issues), "--allow-smoke-baseline"
        )
        self.assertEqual(ctrl3.returncode, 0, ctrl3.stderr)

        # 3. Forged smoke_only=True with ONLY stats_verified=False must fail ci-verdict as unexpected untested.
        forged_smoke = json.loads(comb_smoke.read_text())
        forged_smoke["platforms"]["linux"]["checks"]["baseline"]["stats_verified"] = False
        p3 = self.tmp / "forged_smoke.json"
        p3.write_text(json.dumps(forged_smoke))
        res3 = self._run_gate(
            "ci-verdict", "--report", str(p3), "--revision", REV_A, "--issues", str(issues), "--allow-smoke-baseline"
        )
        self.assertEqual(res3.returncode, 1)
        self.assertIn("UNEXPECTED_REFUSAL [check_untested]: linux/baseline/baseline-sample-requirement", res3.stderr)
        self.assertNotIn("invalid case counts", res3.stderr)
        self.assertNotIn("outcome_mismatch", res3.stderr)

    def test_truncated_smoke_baseline_and_macos_window_refused_by_ci_verdict(self):
        issues = self._write_issues([])

        # Truncated smoke baseline (dropped a real check)
        l_smoke = make_all_reports("linux", REV_A, smoke_baseline=True)
        l_smoke["baseline"]["cases"] = [c for c in l_smoke["baseline"]["cases"] if c["id"] != "desktop-startup"]
        comb_sb = self._build_combined(l_smoke, make_all_reports("macos", REV_A, smoke_baseline=True, macos_window_limit=True))
        ci_sb = self._run_gate("ci-verdict", "--report", str(comb_sb), "--revision", REV_A, "--issues", str(issues), "--allow-smoke-baseline")
        self.assertEqual(ci_sb.returncode, 1)
        self.assertIn("missing cases: desktop-startup", ci_sb.stderr)

        # Truncated macOS window carrying only the known limit
        m_win = make_all_reports("macos", REV_A, smoke_baseline=True, macos_window_limit=True)
        m_win["window"]["cases"] = [c for c in m_win["window"]["cases"] if c["id"] == "req06_no_window_server"]
        comb_mw = self._build_combined(make_all_reports("linux", REV_A, smoke_baseline=True), m_win)
        ci_mw = self._run_gate("ci-verdict", "--report", str(comb_mw), "--revision", REV_A, "--issues", str(issues), "--allow-smoke-baseline")
        self.assertEqual(ci_mw.returncode, 1)
        self.assertIn("missing cases:", ci_mw.stderr)

    def test_forged_combined_report_case_ids_and_not_applicable_refused(self):
        issues = self._write_issues([])
        comb_full = self._build_combined(make_all_reports("linux", REV_A), make_all_reports("macos", REV_A))
        full_data = json.loads(comb_full.read_text())

        # 1. Forged passed sandbox with missing case IDs
        f1 = json.loads(json.dumps(full_data))
        f1["platforms"]["linux"]["checks"]["sandbox"]["case_ids"] = ["read"]
        f1["platforms"]["linux"]["checks"]["sandbox"]["case_counts"]["total"] = 1
        f1["platforms"]["linux"]["checks"]["sandbox"]["case_counts"]["passed"] = 1
        p1 = self.tmp / "forged_low_passed.json"
        p1.write_text(json.dumps(f1))
        r1 = self._run_gate("simulate", "--report", str(p1), "--revision", REV_A, "--issues", str(issues))
        self.assertEqual(r1.returncode, 1)
        self.assertIn("check_contradictory", r1.stdout)
        self.assertIn("missing cases:", r1.stdout)

        # 2. Forged passed sandbox with swapped/unlisted case ID
        f1b = json.loads(json.dumps(full_data))
        f1b["platforms"]["linux"]["checks"]["sandbox"]["case_ids"][0] = "new_fake_case"
        p1b = self.tmp / "forged_unlisted.json"
        p1b.write_text(json.dumps(f1b))
        r1b = self._run_gate("simulate", "--report", str(p1b), "--revision", REV_A, "--issues", str(issues))
        self.assertEqual(r1b.returncode, 1)
        self.assertIn("unlisted cases: new_fake_case", r1b.stdout)

        # 3. Forged passed sandbox with disallowed not_applicable
        f1c = json.loads(json.dumps(full_data))
        f1c["platforms"]["linux"]["checks"]["sandbox"]["not_applicable_cases"] = [{"id": "passwd", "reason": "skipped"}]
        f1c["platforms"]["linux"]["checks"]["sandbox"]["case_counts"]["not_applicable"] = 1
        f1c["platforms"]["linux"]["checks"]["sandbox"]["case_counts"]["passed"] -= 1
        p1c = self.tmp / "forged_na.json"
        p1c.write_text(json.dumps(f1c))
        r1c = self._run_gate("simulate", "--report", str(p1c), "--revision", REV_A, "--issues", str(issues))
        self.assertEqual(r1c.returncode, 1)
        self.assertIn("not_applicable not allowed: passwd", r1c.stdout)

        # 4. Forged macOS known-limit window with missing case IDs
        comb_pr = self._build_combined(
            make_all_reports("linux", REV_A, smoke_baseline=True),
            make_all_reports("macos", REV_A, smoke_baseline=True, macos_window_limit=True),
        )
        pr_data = json.loads(comb_pr.read_text())
        f2 = json.loads(json.dumps(pr_data))
        f2["platforms"]["macos"]["checks"]["window"]["case_ids"] = ["req06_no_window_server"]
        f2["platforms"]["macos"]["checks"]["window"]["case_counts"]["total"] = 1
        f2["platforms"]["macos"]["checks"]["window"]["case_counts"]["passed"] = 0
        p2 = self.tmp / "forged_low_limit.json"
        p2.write_text(json.dumps(f2))
        ci2 = self._run_gate("ci-verdict", "--report", str(p2), "--revision", REV_A, "--issues", str(issues), "--allow-smoke-baseline")
        self.assertEqual(ci2.returncode, 1)
        self.assertIn("check_contradictory", ci2.stderr)

        # 5. Forged smoke baseline missing desktop-startup
        f3 = json.loads(json.dumps(pr_data))
        f3["platforms"]["linux"]["checks"]["baseline"]["case_ids"] = [
            i for i in f3["platforms"]["linux"]["checks"]["baseline"]["case_ids"] if i != "desktop-startup"
        ]
        f3["platforms"]["linux"]["checks"]["baseline"]["case_counts"]["total"] = 10
        f3["platforms"]["linux"]["checks"]["baseline"]["case_counts"]["passed"] -= 1
        p3 = self.tmp / "forged_low_smoke.json"
        p3.write_text(json.dumps(f3))
        ci3 = self._run_gate("ci-verdict", "--report", str(p3), "--revision", REV_A, "--issues", str(issues), "--allow-smoke-baseline")
        self.assertEqual(ci3.returncode, 1)
        self.assertIn("check_contradictory", ci3.stderr)

        # 6. Missing expected_cases.json blocks gate cleanly
        with mock.patch.object(rv, "EXPECTED_CASES_PATH", self.tmp / "missing_expected.json"):
            verdict = rg.evaluate(comb_full, REV_A, issues, platform_jobs_result="success")
            self.assertFalse(verdict["allowed"])
            self.assertTrue(any(r["kind"] == "expected_cases_unreadable" for r in verdict["blocking_reasons"]))

    def test_failed_verify_ci_steps_and_platform_jobs_result_block(self):
        issues = self._write_issues([])

        # 1. Failed `blood test` in verify.json with all other checks green
        l_bad_v = make_all_reports("linux", REV_A)
        for c in l_bad_v["verify"]["cases"]:
            if c["id"] == "test":
                c["outcome"] = "failed"
                c["observed"] = "FAIL (120 ms)"
        l_bad_v["verify"]["outcome"] = "failed"
        comb_v = self._build_combined(l_bad_v, make_all_reports("macos", REV_A))
        res_v = self._run_gate("simulate", "--report", str(comb_v), "--revision", REV_A, "--issues", str(issues))
        self.assertEqual(res_v.returncode, 1)
        self.assertIn("linux/verify", res_v.stdout)

        # 2. Failed `unit_tests` in ci_steps.json with all other checks green
        l_bad_ci = make_all_reports("linux", REV_A)
        for c in l_bad_ci["ci_steps"]["cases"]:
            if c["id"] == "unit_tests":
                c["outcome"] = "failed"
                c["observed"] = "failure"
        l_bad_ci["ci_steps"]["outcome"] = "failed"
        comb_ci = self._build_combined(l_bad_ci, make_all_reports("macos", REV_A))
        res_ci = self._run_gate("simulate", "--report", str(comb_ci), "--revision", REV_A, "--issues", str(issues))
        self.assertEqual(res_ci.returncode, 1)
        self.assertIn("linux/ci_steps", res_ci.stdout)

        # 3. Missing or non-success --platform-jobs-result blocks simulate and ci-verdict
        comb_ok = self._build_combined(make_all_reports("linux", REV_A), make_all_reports("macos", REV_A))
        res_none = self._run_gate("simulate", "--report", str(comb_ok), "--revision", REV_A, "--issues", str(issues), jobs_result=None)
        self.assertEqual(res_none.returncode, 1)
        self.assertIn("platform_jobs_not_successful", res_none.stdout)
        res_fail = self._run_gate("ci-verdict", "--report", str(comb_ok), "--revision", REV_A, "--issues", str(issues), "--allow-smoke-baseline", jobs_result="failure")
        self.assertEqual(res_fail.returncode, 1)
        self.assertIn("platform_jobs_not_successful", res_fail.stderr)

        # 4. Absent artifact when platform jobs ended in failure reports no report uploaded
        comb_no_up = self._build_combined(make_all_reports("linux", REV_A), None, jobs_result="failure")
        data_no_up = json.loads(comb_no_up.read_text())
        self.assertEqual(data_no_up["platforms"]["macos"]["reason"], "no report uploaded (platform jobs ended: failure)")

    def test_gate_rejects_mismatched_platform_os_entry(self):
        issues = self._write_issues([])
        comb = self._build_combined(make_all_reports("linux", REV_A), make_all_reports("macos", REV_A))
        data = json.loads(comb.read_text())

        # Copy linux platform entry into macos slot.
        forged = json.loads(json.dumps(data))
        forged["platforms"]["macos"] = json.loads(json.dumps(data["platforms"]["linux"]))
        p1 = self.tmp / "macos_is_linux.json"
        p1.write_text(json.dumps(forged))
        r1 = self._run_gate("simulate", "--report", str(p1), "--revision", REV_A, "--issues", str(issues))
        self.assertEqual(r1.returncode, 1)
        self.assertIn("platform_mismatch", r1.stdout)

        # Keep macos key/os="macos" + macOS case IDs, but forge platform.os="linux".
        forged2 = json.loads(json.dumps(data))
        forged2["platforms"]["macos"]["platform"]["os"] = "linux"
        p2 = self.tmp / "macos_plat_os_linux.json"
        p2.write_text(json.dumps(forged2))
        r2 = self._run_gate("simulate", "--report", str(p2), "--revision", REV_A, "--issues", str(issues))
        self.assertEqual(r2.returncode, 1)
        self.assertIn("platform_mismatch", r2.stdout)

    def test_truncated_issue_list_at_limit_is_refused(self):
        comb = self._build_combined(make_all_reports("linux", REV_A), make_all_reports("macos", REV_A))
        mitigated_1000 = self._write_issues([
            {"number": i + 1, "state": "OPEN", "labels": [{"name": "critical"}, {"name": "mitigated"}]}
            for i in range(1000)
        ])
        r_sim = self._run_gate("simulate", "--report", str(comb), "--revision", REV_A, "--issues", str(mitigated_1000))
        self.assertEqual(r_sim.returncode, 1)
        self.assertIn("issue list may be truncated", r_sim.stdout)
        r_pr = self._run_gate("ci-verdict", "--report", str(comb), "--revision", REV_A, "--issues", str(mitigated_1000), "--event", "pull_request")
        self.assertEqual(r_pr.returncode, 1)

        mitigated_999 = self._write_issues([
            {"number": i + 1, "state": "OPEN", "labels": [{"name": "critical"}, {"name": "mitigated"}]}
            for i in range(999)
        ])
        r_ok = self._run_gate("simulate", "--report", str(comb), "--revision", REV_A, "--issues", str(mitigated_999))
        self.assertEqual(r_ok.returncode, 0)

    def test_ci_verdict_critical_issue_policy_by_event(self):
        comb = self._build_combined(make_all_reports("linux", REV_A), make_all_reports("macos", REV_A))
        open_iss = self._write_issues([{"number": 42, "state": "OPEN", "labels": [{"name": "critical"}]}])

        # simulate always refuses
        r_sim = self._run_gate("simulate", "--report", str(comb), "--revision", REV_A, "--issues", str(open_iss))
        self.assertEqual(r_sim.returncode, 1)
        self.assertIn("#42", r_sim.stdout)

        # pull_request treats critical_issue as expected refusal
        r_pr = self._run_gate("ci-verdict", "--report", str(comb), "--revision", REV_A, "--issues", str(open_iss), "--event", "pull_request")
        self.assertEqual(r_pr.returncode, 0)
        self.assertIn("EXPECTED_SIMULATION_REFUSAL [critical_issue]", r_pr.stdout)

        # push, workflow_dispatch, and omitted event keep critical_issue unexpected
        for extra in (("--event", "push"), ("--event", "workflow_dispatch"), ()):
            r_other = self._run_gate("ci-verdict", "--report", str(comb), "--revision", REV_A, "--issues", str(open_iss), *extra)
            self.assertEqual(r_other.returncode, 1)
            self.assertIn("UNEXPECTED_REFUSAL [critical_issue]", r_other.stderr)

        # unreadable issues stay unexpected even on pull_request
        r_bad = self._run_gate("ci-verdict", "--report", str(comb), "--revision", REV_A, "--issues", str(self.tmp / "absent.json"), "--event", "pull_request")
        self.assertEqual(r_bad.returncode, 1)
        self.assertIn("issues_unreadable", r_bad.stderr)

    def test_simulation_output_escapes_hostile_report_text(self):
        issues = self._write_issues([])
        linux = make_all_reports("linux", REV_A)
        linux["window"]["cases"][0]["outcome"] = "failed"
        linux["window"]["cases"][0]["observed"] = {
            "error": "bad\n```\n# Fake Heading\n<img src=x>@team [link](https://evil.example) ![img](https://evil.example/p.png)\x07"
        }
        linux["window"]["outcome"] = "failed"
        comb = self._build_combined(linux, make_all_reports("macos", REV_A))
        res = self._run_gate("simulate", "--report", str(comb), "--revision", REV_A, "--issues", str(issues))
        self.assertEqual(res.returncode, 1)
        lines = res.stdout.strip().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertNotIn("```", res.stdout)
        self.assertNotIn("<img", res.stdout)
        self.assertNotIn("\x07", res.stdout)
        self.assertIn("\\@team", res.stdout)
        self.assertNotIn("[link](https://evil.example)", res.stdout)
        self.assertNotIn("![img](https://evil.example/p.png)", res.stdout)
        self.assertIn("\\[link\\](https://evil.example)", res.stdout)
        self.assertIn("\\!\\[img\\](https://evil.example/p.png)", res.stdout)

    def test_non_object_combined_reports_are_malformed(self):
        issues = self._write_issues([])
        for name, raw in (
            ("null.json", "null\n"),
            ("list.json", "[]\n"),
            ("num.json", "42\n"),
            ("str.json", '"passed"\n'),
            ("bool.json", "true\n"),
        ):
            p = self.tmp / name
            p.write_text(raw, encoding="utf-8")
            verdict = rg.evaluate(p, REV_A, issues, platform_jobs_result="success")
            self.assertFalse(verdict["allowed"], f"{name} unexpectedly allowed")
            self.assertTrue(
                any(r["kind"] == "report_malformed" for r in verdict["blocking_reasons"]),
                f"{name}: expected report_malformed, got {verdict['blocking_reasons']}",
            )
            res = self._run_gate("simulate", "--report", str(p), "--revision", REV_A, "--issues", str(issues))
            self.assertEqual(res.returncode, 1)

    def test_invalid_case_counts_rejected_by_loader_and_gate(self):
        issues = self._write_issues([])
        ldir, mdir = self.tmp / "cnt_l", self.tmp / "cnt_m"
        write_report_dir(ldir, make_all_reports("linux", REV_A))
        write_report_dir(mdir, make_all_reports("macos", REV_A))
        lrep = pr.build_platform_report("linux", REV_A, ldir)
        mrep = pr.build_platform_report("macos", REV_A, mdir)
        mp = self.tmp / "cnt_m.json"
        mp.write_text(json.dumps(mrep))

        # Baseline valid combined report (toolchain without cases stays allowed).
        lp_ok = self.tmp / "cnt_l_ok.json"
        lp_ok.write_text(json.dumps(lrep))
        comb_ok = pr.combine_platform_reports(REV_A, lp_ok, mp, platform_jobs_result="success")
        cp_ok = self.tmp / "cnt_comb_ok.json"
        cp_ok.write_text(json.dumps(comb_ok))
        self.assertTrue(rg.evaluate(cp_ok, REV_A, issues, platform_jobs_result="success")["allowed"])

        def mutate_bad_bool(c):
            c["case_counts"]["passed"] = True

        def mutate_negative(c):
            c["case_counts"]["failed"] = -1
            c["case_counts"]["passed"] += 1

        def mutate_bad_sum(c):
            c["case_counts"]["passed"] -= 1

        def mutate_zero_passed(c):
            n = c["case_counts"]["total"]
            c["case_counts"]["passed"] = 0
            c["case_counts"]["not_applicable"] = n
            c["not_applicable_cases"] = [{"id": cid, "reason": "na"} for cid in c["case_ids"]]

        def mutate_unlisted_na(c):
            c["case_counts"]["passed"] -= 1
            c["case_counts"]["not_applicable"] = 1
            c["not_applicable_cases"] = [{"id": "phantom_id", "reason": "na"}]

        def mutate_case_ids_mismatch(c):
            c["case_ids"] = c["case_ids"][:-1]

        def mutate_untested_mismatch(c):
            c["outcome"] = "untested"
            c["case_counts"]["passed"] -= 1
            c["case_counts"]["untested"] = 1
            c["untested_cases"] = []

        def mutate_failed_mismatch(c):
            c["outcome"] = "failed"
            c["case_counts"]["passed"] -= 1
            c["case_counts"]["failed"] = 1
            c["failed_cases"] = []

        for label, mut in (
            ("bool", mutate_bad_bool),
            ("negative", mutate_negative),
            ("sum", mutate_bad_sum),
            ("zero_passed", mutate_zero_passed),
            ("unlisted_na", mutate_unlisted_na),
            ("case_ids_len", mutate_case_ids_mismatch),
            ("untested_mismatch", mutate_untested_mismatch),
            ("failed_mismatch", mutate_failed_mismatch),
        ):
            # 1. Platform-report loader (combine) rejects it
            bad_l = json.loads(json.dumps(lrep))
            mut(bad_l["checks"]["sandbox"])
            lp = self.tmp / f"cnt_{label}_l.json"
            lp.write_text(json.dumps(bad_l))
            comb_loader = pr.combine_platform_reports(REV_A, lp, mp, platform_jobs_result="success")
            self.assertEqual(comb_loader["platforms"]["linux"]["outcome"], "failed", f"loader missed {label}")
            self.assertIn("invalid case counts", comb_loader["platforms"]["linux"]["reason"])

            # 2. Gate rejects the forged combined report directly
            forged_comb = json.loads(json.dumps(comb_ok))
            mut(forged_comb["platforms"]["linux"]["checks"]["sandbox"])
            cp = self.tmp / f"cnt_{label}_comb.json"
            cp.write_text(json.dumps(forged_comb))
            verdict = rg.evaluate(cp, REV_A, issues, platform_jobs_result="success")
            self.assertFalse(verdict["allowed"], f"gate missed {label}")
            self.assertTrue(
                any(r["kind"] == "check_contradictory" for r in verdict["blocking_reasons"]),
                f"gate {label}: {verdict['blocking_reasons']}",
            )

    def test_missing_platform_metadata_reports_platforms_own_reason(self):
        issues = self._write_issues([])
        # Every Linux check is stale -> platform is None, outcome is untested, reason mentions stale revision.
        comb = self._build_combined(make_all_reports("linux", REV_B), make_all_reports("macos", REV_A))
        res = self._run_gate("simulate", "--report", str(comb), "--revision", REV_A, "--issues", str(issues))
        self.assertEqual(res.returncode, 1)
        self.assertIn("stale revision", res.stdout)
        self.assertNotIn("platform.os is None", res.stdout)

        # Forged outcome=passed with platform=None must still be refused as platform_mismatch.
        data = json.loads(comb.read_text())
        data["platforms"]["linux"]["outcome"] = "passed"
        forged = self.tmp / "forged_no_plat.json"
        forged.write_text(json.dumps(data))
        res_f = self._run_gate("simulate", "--report", str(forged), "--revision", REV_A, "--issues", str(issues))
        self.assertEqual(res_f.returncode, 1)
        self.assertIn("platform_mismatch", res_f.stdout)

    def test_untested_check_platform_os_mismatch_is_unexpected_refusal(self):
        issues = self._write_issues([])
        comb = self._build_combined(
            make_all_reports("linux", REV_A, smoke_baseline=True),
            make_all_reports("macos", REV_A, smoke_baseline=True, macos_window_limit=True),
        )
        ctrl = self._run_gate("ci-verdict", "--report", str(comb), "--revision", REV_A, "--issues", str(issues), "--allow-smoke-baseline")
        self.assertEqual(ctrl.returncode, 0)
        base = json.loads(comb.read_text())

        for check_name in ("window", "baseline"):
            forged = json.loads(json.dumps(base))
            forged["platforms"]["macos"]["checks"][check_name]["platform"]["os"] = "linux"
            p = self.tmp / f"untested_os_{check_name}.json"
            p.write_text(json.dumps(forged))
            res = self._run_gate("ci-verdict", "--report", str(p), "--revision", REV_A, "--issues", str(issues), "--allow-smoke-baseline")
            self.assertEqual(res.returncode, 1, f"{check_name} should refuse wrong platform.os")
            self.assertIn("check_contradictory", res.stderr)
            self.assertIn(f"macos/{check_name}: untested check has platform.os 'linux', expected 'darwin'", res.stderr)

    def test_non_string_and_unhashable_outcomes_give_structured_refusal_and_json_out(self):
        issues = self._write_issues([])
        comb = self._build_combined(
            make_all_reports("linux", REV_A, smoke_baseline=True),
            make_all_reports("macos", REV_A, smoke_baseline=True, macos_window_limit=True),
        )
        base = json.loads(comb.read_text())

        for idx, bad_val in enumerate(([], {}, None, 123)):
            forged = json.loads(json.dumps(base))
            forged["platforms"]["linux"]["checks"]["sandbox"]["outcome"] = bad_val
            p = self.tmp / f"bad_chk_out_{idx}.json"
            jout = self.tmp / f"bad_chk_out_{idx}.verdict.json"
            p.write_text(json.dumps(forged))
            res = self._run_gate(
                "ci-verdict", "--report", str(p), "--revision", REV_A, "--issues", str(issues),
                "--allow-smoke-baseline", "--json-out", str(jout),
            )
            self.assertEqual(res.returncode, 1)
            self.assertTrue(jout.is_file(), f"missing --json-out for outcome={bad_val!r}")
            vdata = json.loads(jout.read_text())
            self.assertFalse(vdata["allowed"])
            self.assertTrue(any(r["kind"] == "check_invalid" for r in vdata["unexpected_reasons"]))

        # Unhashable platform and combined outcomes also refuse cleanly and write --json-out.
        forged_agg = json.loads(json.dumps(base))
        forged_agg["platforms"]["linux"]["outcome"] = []
        forged_agg["outcome"] = {}
        pa = self.tmp / "bad_agg_out.json"
        ja = self.tmp / "bad_agg_out.verdict.json"
        pa.write_text(json.dumps(forged_agg))
        res_a = self._run_gate("simulate", "--report", str(pa), "--revision", REV_A, "--issues", str(issues), "--json-out", str(ja))
        self.assertEqual(res_a.returncode, 1)
        self.assertTrue(ja.is_file())
        va = json.loads(ja.read_text())
        kinds = {r["kind"] for r in va["unexpected_reasons"]}
        self.assertIn("platform_outcome_mismatch", kinds)
        self.assertIn("report_outcome_mismatch", kinds)

        # Unhashable outcome in loader (combine) and raw report (build) gives failed, not TypeError.
        raw_lin = make_all_reports("linux", REV_A)
        raw_lin["pattern"]["outcome"] = []
        write_report_dir(self.tmp / "unhash_raw", raw_lin)
        built = pr.build_platform_report("linux", REV_A, self.tmp / "unhash_raw")
        self.assertEqual(built["checks"]["pattern"]["outcome"], "failed")

        lp = self.tmp / "unhash_plat.json"
        built["checks"]["sandbox"]["outcome"] = {}
        lp.write_text(json.dumps(built))
        loaded = pr.combine_platform_reports(REV_A, linux_path=lp, platform_jobs_result="success")
        self.assertEqual(loaded["platforms"]["linux"]["outcome"], "failed")

    def test_gate_recomputes_platform_and_combined_outcomes_even_with_expected_refusals(self):
        issues = self._write_issues([])
        comb_pr = self._build_combined(
            make_all_reports("linux", REV_A, smoke_baseline=True),
            make_all_reports("macos", REV_A, smoke_baseline=True, macos_window_limit=True),
        )
        # Control: correct untested aggregates stay expected.
        ctrl = self._run_gate("ci-verdict", "--report", str(comb_pr), "--revision", REV_A, "--issues", str(issues), "--allow-smoke-baseline")
        self.assertEqual(ctrl.returncode, 0)
        base = json.loads(comb_pr.read_text())

        # Forge macOS platform outcome to "passed" alongside expected known_limit & baseline_smoke.
        f_plat = json.loads(json.dumps(base))
        f_plat["platforms"]["macos"]["outcome"] = "passed"
        p1 = self.tmp / "forge_plat_pass.json"
        p1.write_text(json.dumps(f_plat))
        r1 = self._run_gate("ci-verdict", "--report", str(p1), "--revision", REV_A, "--issues", str(issues), "--allow-smoke-baseline")
        self.assertEqual(r1.returncode, 1)
        self.assertIn("platform_outcome_mismatch", r1.stderr)

        # Forge combined outcome to "passed" alongside expected untested platforms.
        f_comb = json.loads(json.dumps(base))
        f_comb["outcome"] = "passed"
        p2 = self.tmp / "forge_comb_pass.json"
        p2.write_text(json.dumps(f_comb))
        r2 = self._run_gate("ci-verdict", "--report", str(p2), "--revision", REV_A, "--issues", str(issues), "--allow-smoke-baseline")
        self.assertEqual(r2.returncode, 1)
        self.assertIn("report_outcome_mismatch", r2.stderr)

        # Forge linux platform outcome to "failed" while checks evaluate to "untested".
        f_fail = json.loads(json.dumps(base))
        f_fail["platforms"]["linux"]["outcome"] = "failed"
        p3 = self.tmp / "forge_plat_fail.json"
        p3.write_text(json.dumps(f_fail))
        r3 = self._run_gate("ci-verdict", "--report", str(p3), "--revision", REV_A, "--issues", str(issues), "--allow-smoke-baseline")
        self.assertEqual(r3.returncode, 1)
        self.assertIn("platform_outcome_mismatch", r3.stderr)

    def test_runs_under_faked_darwin_arm64_platform(self):
        with mock.patch.object(common, "os_key", return_value="macos"), mock.patch.object(
            common, "platform_info", return_value={"os": "darwin", "arch": "arm64", "os_version": "15.8.3"}
        ):
            combined = self._build_combined(make_all_reports("linux", REV_A), make_all_reports("macos", REV_A))
            issues = self._write_issues([])
            verdict = rg.evaluate(combined, REV_A, issues, platform_jobs_result="success")
            self.assertTrue(verdict["allowed"])


if __name__ == "__main__":
    unittest.main()
