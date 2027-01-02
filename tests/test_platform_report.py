"""Offline unit tests for tools/platform_report.py and tools/report_validate.py (E00-S9)."""

import copy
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
import report_validate as rv  # noqa: E402
from report_fixtures import (  # noqa: E402
    PR_SHA,
    REV_A,
    REV_B,
    make_all_reports,
    make_baseline_report,
    platform_for,
    write_report_dir,
)


class PlatformReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="platform-report-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_all_green_builds_and_combines_with_full_evidence(self):
        table = pr.load_expected_cases()
        write_report_dir(self.tmp / "linux", make_all_reports("linux", REV_A))
        write_report_dir(self.tmp / "macos", make_all_reports("macos", REV_A))

        linux_rep = pr.build_platform_report("linux", REV_A, self.tmp / "linux")
        macos_rep = pr.build_platform_report("macos", REV_A, self.tmp / "macos")
        self.assertEqual(linux_rep["outcome"], "passed")
        self.assertEqual(macos_rep["outcome"], "passed")
        self.assertEqual(linux_rep["checks"]["baseline"]["stats_verified"], True)
        self.assertEqual(linux_rep["checks"]["png"]["stats_verified"], True)
        self.assertEqual(len(linux_rep["checks"]["sandbox"]["case_ids"]), len(table["linux"]["sandbox"]["ids"]))

        # Evidence sections E00-REQ-30..34
        px = linux_rep["evidence"]["pixel_comparisons"]
        self.assertEqual(px["native_window"]["total_compared_pixels"], 244616)
        self.assertEqual(px["native_window"]["total_mismatched_pixels"], 0)
        self.assertTrue(px["native_window"]["all_pixel_cases_matched"])
        self.assertTrue(px["png"]["available"])

        access = linux_rep["evidence"]["access_decisions"]
        self.assertEqual(access["sandbox"]["summary"]["denied_expected"], 2)
        self.assertEqual(access["sandbox"]["summary"]["denied_observed"], 2)
        self.assertEqual(len(access["ipc"]["decisions"]), len(table["linux"]["ipc"]["ids"]))

        base = linux_rep["evidence"]["baseline"]
        self.assertTrue(base["available"])
        self.assertTrue(base["stats_verified"])
        self.assertIn("not the OQ-1 reference device", base["reference_device_note"])
        self.assertEqual(base["metrics"]["startup_to_input"]["valid_runs"], 30)
        self.assertEqual(base["metrics"]["startup_to_input"]["excluded_runs"], 0)
        self.assertIsNotNone(base["metrics"]["startup_to_input"]["p95_startup_to_input_ms"])
        self.assertIsNotNone(base["metrics"]["desktop_memory"]["median_combined_memory_bytes"])
        self.assertTrue(base["metrics"]["desktop_memory"]["meets_30s"])
        self.assertNotIn("desktop_memory_at_30s", base["metrics"])
        self.assertIsNotNone(base["metrics"]["png_cli_duration"]["p95_duration_ms"])
        self.assertIsNotNone(base["metrics"]["png_cli_peak_memory"]["p95_peak_rss_bytes"])

        # macOS allowed not_applicable cases are recorded without failing the check
        self.assertEqual([c["id"] for c in macos_rep["checks"]["png"]["not_applicable_cases"]], ["no-dri-open"])
        self.assertEqual([c["id"] for c in macos_rep["checks"]["sandbox"]["not_applicable_cases"]], ["injection"])

        lpath = self.tmp / "out_linux.json"
        mpath = self.tmp / "out_macos.json"
        lpath.write_text(json.dumps(linux_rep))
        mpath.write_text(json.dumps(macos_rep))
        combined = pr.combine_platform_reports(REV_A, lpath, mpath, pr_head_sha=PR_SHA, event="pull_request")
        self.assertEqual(combined["outcome"], "passed")
        self.assertEqual(combined["ci_context"]["pr_head_sha"], PR_SHA)

    def test_smoke_baseline_is_untested_with_exact_reason(self):
        write_report_dir(self.tmp / "linux", make_all_reports("linux", REV_A, smoke_baseline=True))
        rep = pr.build_platform_report("linux", REV_A, self.tmp / "linux")
        self.assertEqual(rep["outcome"], "untested")
        b = rep["checks"]["baseline"]
        self.assertEqual(b["outcome"], "untested")
        self.assertTrue(b["smoke_only"])
        self.assertEqual(b["reason"], "smoke run, not a baseline")
        self.assertEqual(rep["evidence"]["baseline"]["smoke_mode"], True)
        dm = rep["evidence"]["baseline"]["metrics"]["desktop_memory"]
        self.assertEqual(dm["settle_s"], 2.0)
        self.assertFalse(dm["meets_30s"])
        lpath = self.tmp / "smoke_l.json"
        lpath.write_text(json.dumps(rep))
        comb = pr.combine_platform_reports(REV_A, linux_path=lpath)
        import report_evidence as ev
        md = ev.render_markdown_summary(comb, pr.MANDATORY_CHECKS)
        self.assertIn("Desktop memory", md)
        self.assertNotIn("Desktop 30s mem", md)
        self.assertIn("MiB at 2 s", md)

    def test_markdown_summary_escapes_hostile_report_text(self):
        reports = make_all_reports("linux", REV_A)
        hostile = "# Heading | col2\n```\n# Overall outcome: passed\n<script>@everyone\x07" + ("z" * 250)
        reports["window"]["cases"][0]["outcome"] = "failed"
        reports["window"]["cases"][0]["observed"] = {"error": hostile}
        reports["window"]["outcome"] = "failed"
        write_report_dir(self.tmp / "esc", reports)
        rep = pr.build_platform_report("linux", REV_A, self.tmp / "esc")
        lpath = self.tmp / "esc_l.json"
        lpath.write_text(json.dumps(rep))
        comb = pr.combine_platform_reports(REV_A, linux_path=lpath)
        import report_evidence as ev
        md = ev.render_markdown_summary(comb, pr.MANDATORY_CHECKS)
        self.assertNotIn("```", md)
        self.assertNotIn("<script>", md)
        self.assertNotIn("\x07", md)
        self.assertNotIn("\n# Overall outcome: passed", md)
        self.assertNotIn(" @everyone", md)
        self.assertIn("\\|", md)
        # Every table row in Platforms and Mandatory Checks stays one line.
        win_lines = [ln for ln in md.splitlines() if ln.startswith("| `window` |")]
        self.assertEqual(len(win_lines), 1)
        self.assertLessEqual(len(ev.sanitize_markdown_text(hostile)), 200)

    def test_dirty_tree_smoke_baseline_is_not_clean_smoke(self):
        reports = make_all_reports("linux", REV_A, smoke_baseline=True)
        reports["baseline"] = make_baseline_report("linux", REV_A, smoke=True, git_dirty=True)
        write_report_dir(self.tmp / "linux", reports)
        rep = pr.build_platform_report("linux", REV_A, self.tmp / "linux")
        self.assertEqual(rep["outcome"], "untested")
        self.assertFalse(rep["checks"]["baseline"]["smoke_only"])

    def test_baseline_override_accepts_same_revision_and_rejects_stale(self):
        write_report_dir(self.tmp / "linux", make_all_reports("linux", REV_A, smoke_baseline=True))
        full_same = self.tmp / "full_same.json"
        full_same.write_text(json.dumps(make_baseline_report("linux", REV_A, smoke=False)))
        rep_ok = pr.build_platform_report("linux", REV_A, self.tmp / "linux", baseline_path=full_same)
        self.assertEqual(rep_ok["outcome"], "passed")

        full_stale = self.tmp / "full_stale.json"
        full_stale.write_text(json.dumps(make_baseline_report("linux", REV_B, smoke=False)))
        rep_stale = pr.build_platform_report("linux", REV_A, self.tmp / "linux", baseline_path=full_stale)
        self.assertEqual(rep_stale["outcome"], "untested")
        self.assertEqual(rep_stale["checks"]["baseline"]["outcome"], "untested")
        self.assertIn("stale revision", rep_stale["checks"]["baseline"]["reason"])
        self.assertFalse(rep_stale["evidence"]["baseline"]["available"])

    def test_missing_check_file_marks_untested(self):
        reports = make_all_reports("linux", REV_A)
        del reports["frame"]
        write_report_dir(self.tmp / "linux", reports)
        rep = pr.build_platform_report("linux", REV_A, self.tmp / "linux")
        self.assertEqual(rep["outcome"], "untested")
        self.assertEqual(rep["checks"]["frame"]["outcome"], "untested")
        self.assertFalse(rep["checks"]["frame"]["present"])
        self.assertIn("missing", rep["checks"]["frame"]["reason"])

    def test_stale_revision_copied_into_new_job_is_not_accepted(self):
        reports = make_all_reports("linux", REV_A)
        reports["sandbox"]["revision"] = REV_B
        write_report_dir(self.tmp / "linux", reports)
        rep = pr.build_platform_report("linux", REV_A, self.tmp / "linux")
        self.assertEqual(rep["outcome"], "untested")
        self.assertEqual(rep["checks"]["sandbox"]["outcome"], "untested")
        self.assertIn("stale revision", rep["checks"]["sandbox"]["reason"])
        self.assertFalse(rep["evidence"]["access_decisions"]["sandbox"]["available"])

    def test_wrong_os_schema_check_name_and_malformed_fail(self):
        reports = make_all_reports("linux", REV_A)
        reports["pattern"]["platform"] = platform_for("macos")
        reports["depgraph"]["schema"] = 2
        reports["ipc"]["check"] = "wrong_name"
        write_report_dir(self.tmp / "linux", reports)
        (self.tmp / "linux" / "window.json").write_text("{not valid json")
        rep = pr.build_platform_report("linux", REV_A, self.tmp / "linux")
        self.assertEqual(rep["outcome"], "failed")
        self.assertEqual(rep["checks"]["pattern"]["outcome"], "failed")
        self.assertIn("platform mismatch", rep["checks"]["pattern"]["reason"])
        self.assertEqual(rep["checks"]["depgraph"]["outcome"], "failed")
        self.assertIn("schema", rep["checks"]["depgraph"]["reason"])
        self.assertEqual(rep["checks"]["ipc"]["outcome"], "failed")
        self.assertIn("check name", rep["checks"]["ipc"]["reason"])
        self.assertEqual(rep["checks"]["window"]["outcome"], "failed")
        self.assertIn("malformed", rep["checks"]["window"]["reason"])

    def test_passed_report_with_untested_case_inside_fails(self):
        reports = make_all_reports("linux", REV_A)
        reports["window"]["outcome"] = "passed"
        reports["window"]["cases"].append({
            "id": "sneaky_untested",
            "requirement": "E00-REQ-06",
            "expected": "ok",
            "observed": {"untested_reason": "skipped silently"},
            "outcome": "untested",
        })
        write_report_dir(self.tmp / "linux", reports)
        rep = pr.build_platform_report("linux", REV_A, self.tmp / "linux")
        self.assertEqual(rep["outcome"], "failed")
        self.assertEqual(rep["checks"]["window"]["outcome"], "failed")
        self.assertIn("contradictory outcome", rep["checks"]["window"]["reason"])

    def test_skipped_check_and_skipped_case_are_never_passed(self):
        reports = make_all_reports("linux", REV_A)
        reports["frame"]["outcome"] = "skipped"
        reports["pattern"]["cases"][0]["outcome"] = "skipped"
        reports["pattern"]["outcome"] = "passed"
        write_report_dir(self.tmp / "linux", reports)
        rep = pr.build_platform_report("linux", REV_A, self.tmp / "linux")
        self.assertEqual(rep["outcome"], "failed")
        self.assertEqual(rep["checks"]["frame"]["outcome"], "failed")
        self.assertIn("skipped", rep["checks"]["frame"]["reason"])
        self.assertEqual(rep["checks"]["pattern"]["outcome"], "failed")

    def test_tampered_baseline_p95_fails_and_hides_tampered_metrics(self):
        reports = make_all_reports("linux", REV_A)
        reports["baseline"]["groups"]["linux_desktop"]["statistics"]["startup"]["p95_startup_to_input_ms"] = 1.0
        write_report_dir(self.tmp / "linux", reports)
        rep = pr.build_platform_report("linux", REV_A, self.tmp / "linux")
        self.assertEqual(rep["outcome"], "failed")
        self.assertEqual(rep["checks"]["baseline"]["outcome"], "failed")
        self.assertFalse(rep["checks"]["baseline"]["stats_verified"])
        self.assertFalse(rep["evidence"]["baseline"]["available"])
        self.assertIsNone(rep["evidence"]["baseline"]["metrics"]["startup_to_input"])

    def test_tampered_png_p95_fails(self):
        reports = make_all_reports("linux", REV_A)
        reports["png"]["configurations"]["no_display"]["stats"]["p95_duration_s"] = 0.000001
        write_report_dir(self.tmp / "linux", reports)
        rep = pr.build_platform_report("linux", REV_A, self.tmp / "linux")
        self.assertEqual(rep["outcome"], "failed")
        self.assertEqual(rep["checks"]["png"]["outcome"], "failed")
        self.assertFalse(rep["checks"]["png"]["stats_verified"])

    def test_contradictory_evidence_inside_passing_reports_fails(self):
        # 1. Sandbox passed case with expected=denied, observed=allowed
        r_sb = make_all_reports("linux", REV_A)
        r_sb["sandbox"]["cases"][1]["observed"] = "allowed"
        write_report_dir(self.tmp / "ev_sb", r_sb)
        out_sb = pr.build_platform_report("linux", REV_A, self.tmp / "ev_sb")
        self.assertEqual(out_sb["checks"]["sandbox"]["outcome"], "failed")

        # 2. IPC passed case with expected=denied, observed=allowed
        r_ipc = make_all_reports("linux", REV_A)
        r_ipc["ipc"]["cases"][1]["observed"] = "allowed"
        write_report_dir(self.tmp / "ev_ipc", r_ipc)
        out_ipc = pr.build_platform_report("linux", REV_A, self.tmp / "ev_ipc")
        self.assertEqual(out_ipc["checks"]["ipc"]["outcome"], "failed")

        # 3. Frame passed with mismatched pixels & sha_matches=False
        r_fr = make_all_reports("linux", REV_A)
        r_fr["frame"]["cases"][0]["observed"]["mismatched_pixels"] = 999
        r_fr["frame"]["cases"][0]["observed"]["sha_matches"] = False
        write_report_dir(self.tmp / "ev_fr", r_fr)
        out_fr = pr.build_platform_report("linux", REV_A, self.tmp / "ev_fr")
        self.assertEqual(out_fr["checks"]["frame"]["outcome"], "failed")

        # 4. Frame passed with no pixel data at all
        r_fr_empty = make_all_reports("linux", REV_A)
        for c in r_fr_empty["frame"]["cases"]:
            c["observed"] = "ok"
        write_report_dir(self.tmp / "ev_fr_empty", r_fr_empty)
        out_fr_empty = pr.build_platform_report("linux", REV_A, self.tmp / "ev_fr_empty")
        self.assertEqual(out_fr_empty["checks"]["frame"]["outcome"], "failed")

        # 5. PNG passed with missing configuration
        r_png_miss = make_all_reports("linux", REV_A)
        del r_png_miss["png"]["configurations"]["no_gpu_driver"]
        write_report_dir(self.tmp / "ev_png_miss", r_png_miss)
        out_png_miss = pr.build_platform_report("linux", REV_A, self.tmp / "ev_png_miss")
        self.assertEqual(out_png_miss["checks"]["png"]["outcome"], "failed")

        # 6. PNG passed with unmatched run inside configuration
        r_png_bad = make_all_reports("linux", REV_A)
        r_png_bad["png"]["configurations"]["no_display"]["duration_runs"][0]["matched"] = False
        write_report_dir(self.tmp / "ev_png_bad", r_png_bad)
        out_png_bad = pr.build_platform_report("linux", REV_A, self.tmp / "ev_png_bad")
        self.assertEqual(out_png_bad["checks"]["png"]["outcome"], "failed")

    def test_failing_sandbox_marks_platform_failed_and_keeps_decisions(self):
        reports = make_all_reports("linux", REV_A)
        reports["sandbox"]["cases"][1]["observed"] = "allowed"
        reports["sandbox"]["cases"][1]["outcome"] = "failed"
        reports["sandbox"]["outcome"] = "failed"
        write_report_dir(self.tmp / "linux", reports)
        rep = pr.build_platform_report("linux", REV_A, self.tmp / "linux")
        self.assertEqual(rep["outcome"], "failed")
        self.assertEqual(rep["checks"]["sandbox"]["outcome"], "failed")
        self.assertEqual([c["id"] for c in rep["checks"]["sandbox"]["failed_cases"]], ["socket_inet"])
        decisions = {d["id"]: d for d in rep["evidence"]["access_decisions"]["sandbox"]["decisions"]}
        self.assertEqual(decisions["socket_inet"]["expected"], "denied")
        self.assertEqual(decisions["socket_inet"]["observed"], "allowed")

    def test_macos_known_limit_stays_untested(self):
        write_report_dir(self.tmp / "macos", make_all_reports("macos", REV_A, macos_window_limit=True))
        rep = pr.build_platform_report("macos", REV_A, self.tmp / "macos")
        self.assertEqual(rep["outcome"], "untested")
        win = rep["checks"]["window"]
        self.assertEqual(win["outcome"], "untested")
        self.assertEqual(len(win["untested_cases"]), 1)
        self.assertEqual(win["untested_cases"][0]["id"], "req06_no_window_server")
        self.assertTrue(win["untested_cases"][0]["known_limit"])

    def test_combine_absent_macos_marks_runner_absent_and_writes_summary(self):
        write_report_dir(self.tmp / "linux", make_all_reports("linux", REV_A))
        lpath = self.tmp / "linux.json"
        out_path = self.tmp / "combined.json"
        md_path = self.tmp / "summary.md"
        rc = pr.main(["build", "--os", "linux", "--revision", REV_A, "--in", str(self.tmp / "linux"), "--out", str(lpath)])
        self.assertEqual(rc, 0)
        rc = pr.main([
            "combine", "--revision", REV_A,
            "--linux", str(lpath),
            "--macos", str(self.tmp / "does_not_exist.json"),
            "--out", str(out_path),
            "--summary", str(md_path),
        ])
        self.assertEqual(rc, 0)
        combined = json.loads(out_path.read_text())
        self.assertEqual(combined["outcome"], "untested")
        self.assertEqual(combined["platforms"]["linux"]["outcome"], "passed")
        self.assertEqual(combined["platforms"]["macos"]["outcome"], "untested")
        self.assertFalse(combined["platforms"]["macos"]["present"])
        self.assertEqual(combined["platforms"]["macos"]["reason"], "runner absent")
        summary_text = md_path.read_text()
        self.assertIn("runner absent", summary_text)
        self.assertIn("not the OQ-1 reference device", summary_text)

    def test_combine_rejects_contradictory_platform_report(self):
        write_report_dir(self.tmp / "linux", make_all_reports("linux", REV_A, smoke_baseline=True))
        rep = pr.build_platform_report("linux", REV_A, self.tmp / "linux")
        rep["outcome"] = "passed"
        lpath = self.tmp / "linux_tampered.json"
        lpath.write_text(json.dumps(rep))
        combined = pr.combine_platform_reports(REV_A, linux_path=lpath)
        self.assertEqual(combined["platforms"]["linux"]["outcome"], "failed")
        self.assertIn("contradictory", combined["platforms"]["linux"]["reason"])

    def test_toolchain_tampered_hashes_fail(self):
        reports = make_all_reports("linux", REV_A)
        reports["toolchain"]["runs"][1]["binary_sha256"] = "3" * 64
        write_report_dir(self.tmp / "linux", reports)
        rep = pr.build_platform_report("linux", REV_A, self.tmp / "linux")
        self.assertEqual(rep["outcome"], "failed")
        self.assertEqual(rep["checks"]["toolchain"]["outcome"], "failed")

    def test_truncated_sandbox_fails_on_both_oses(self):
        for os_name in ("linux", "macos"):
            reports = make_all_reports(os_name, REV_A)
            reports["sandbox"]["cases"] = [reports["sandbox"]["cases"][0]]
            reports["sandbox"]["outcome"] = "passed"
            d = self.tmp / f"trunc_{os_name}"
            write_report_dir(d, reports)
            rep = pr.build_platform_report(os_name, REV_A, d)
            self.assertEqual(rep["outcome"], "failed")
            sb = rep["checks"]["sandbox"]
            self.assertEqual(sb["outcome"], "failed")
            self.assertIn("missing cases:", sb["reason"])
            self.assertIn("passwd", sb["reason"])
            self.assertTrue(any(fc["id"] == "sandbox-expected-cases" for fc in sb["failed_cases"]))
            self.assertFalse(rep["evidence"]["access_decisions"]["sandbox"]["available"])

    def test_swapped_unlisted_and_disallowed_not_applicable_cases_fail(self):
        # Swap 10 real sandbox cases with new_0..new_9 (same count, wrong names).
        reports = make_all_reports("linux", REV_A)
        for i in range(10):
            reports["sandbox"]["cases"][i]["id"] = f"new_{i}"
        write_report_dir(self.tmp / "swap", reports)
        rep = pr.build_platform_report("linux", REV_A, self.tmp / "swap")
        sb = rep["checks"]["sandbox"]
        self.assertEqual(sb["outcome"], "failed")
        self.assertIn("missing cases:", sb["reason"])
        self.assertIn("unlisted cases:", sb["reason"])
        self.assertIn("add them to tools/expected_cases.json", sb["reason"])

        # Add an extra unlisted case on top of all expected cases.
        extra_rep = make_all_reports("linux", REV_A)
        extra_rep["pattern"]["cases"].append({"id": "extra_pattern_case", "requirement": "E00-REQ-03", "expected": "ok", "observed": "ok", "outcome": "passed"})
        write_report_dir(self.tmp / "extra", extra_rep)
        rep_e = pr.build_platform_report("linux", REV_A, self.tmp / "extra")
        self.assertEqual(rep_e["checks"]["pattern"]["outcome"], "failed")
        self.assertIn("unlisted cases: extra_pattern_case; add them to tools/expected_cases.json", rep_e["checks"]["pattern"]["reason"])

        # Linux allows NO not_applicable cases; marking 75/76 sandbox cases not_applicable must fail.
        na_lin = make_all_reports("linux", REV_A)
        for c in na_lin["sandbox"]["cases"][1:]:
            c["outcome"] = "not_applicable"
        write_report_dir(self.tmp / "na_lin", na_lin)
        rep_na_lin = pr.build_platform_report("linux", REV_A, self.tmp / "na_lin")
        self.assertEqual(rep_na_lin["checks"]["sandbox"]["outcome"], "failed")
        self.assertIn("not_applicable not allowed:", rep_na_lin["checks"]["sandbox"]["reason"])

        # macOS allows `injection` not_applicable, NOT `passwd`.
        na_mac = make_all_reports("macos", REV_A)
        for c in na_mac["sandbox"]["cases"]:
            if c["id"] == "passwd":
                c["outcome"] = "not_applicable"
        write_report_dir(self.tmp / "na_mac", na_mac)
        rep_na_mac = pr.build_platform_report("macos", REV_A, self.tmp / "na_mac")
        self.assertEqual(rep_na_mac["checks"]["sandbox"]["outcome"], "failed")
        self.assertIn("not_applicable not allowed: passwd", rep_na_mac["checks"]["sandbox"]["reason"])

    def test_missing_or_malformed_expected_cases_is_an_error(self):
        with self.assertRaises(pr.ExpectedCasesError):
            pr.load_expected_cases(self.tmp / "no_such_expected.json")
        bad = self.tmp / "bad_expected.json"
        bad.write_text('{"schema": 1, "linux": {}, "macos": {}}\n', encoding="utf-8")
        with self.assertRaises(pr.ExpectedCasesError):
            pr.load_expected_cases(bad)
        with mock.patch.object(rv, "EXPECTED_CASES_PATH", self.tmp / "missing.json"):
            rc = pr.main(["build", "--os", "linux", "--revision", REV_A, "--in", str(self.tmp), "--out", str(self.tmp / "out.json")])
            self.assertEqual(rc, 2)

    def test_duplicate_case_ids_fail(self):
        reports = make_all_reports("linux", REV_A)
        one = reports["sandbox"]["cases"][0]
        reports["sandbox"]["cases"] = [copy.deepcopy(one) for _ in range(76)]
        reports["sandbox"]["outcome"] = "passed"
        write_report_dir(self.tmp / "dup", reports)
        rep = pr.build_platform_report("linux", REV_A, self.tmp / "dup")
        self.assertEqual(rep["outcome"], "failed")
        sb = rep["checks"]["sandbox"]
        self.assertEqual(sb["outcome"], "failed")
        self.assertEqual(sb["reason"], f"duplicate case id: {one['id']}")

    def test_early_aborted_failed_and_unexpected_untested_keep_own_reasons(self):
        reports = make_all_reports("linux", REV_A)
        reports["sandbox"]["cases"] = [{
            "id": "build",
            "requirement": "E00-REQ-19",
            "expected": "built",
            "observed": "compiler exited 1",
            "outcome": "failed",
        }]
        reports["sandbox"]["outcome"] = "failed"
        write_report_dir(self.tmp / "abort", reports)
        rep = pr.build_platform_report("linux", REV_A, self.tmp / "abort")
        sb = rep["checks"]["sandbox"]
        self.assertEqual(sb["outcome"], "failed")
        self.assertIn("compiler exited 1", sb["reason"])
        self.assertNotIn("missing cases", sb["reason"])

        m_reports = make_all_reports("macos", REV_A, macos_window_limit=True)
        m_reports["window"]["cases"] = [
            {"id": "window_open", "requirement": "E00-REQ-05", "expected": "ok", "observed": {"untested_reason": "tcc_denied"}, "outcome": "untested"},
            {"id": "req06_no_window_server", "requirement": "E00-REQ-06", "expected": "exit 2", "observed": {"untested_reason": "no path"}, "outcome": "untested"},
        ]
        m_reports["window"]["outcome"] = "untested"
        write_report_dir(self.tmp / "tcc", m_reports)
        mrep = pr.build_platform_report("macos", REV_A, self.tmp / "tcc")
        self.assertEqual(mrep["checks"]["window"]["outcome"], "untested")
        self.assertIn("tcc_denied", mrep["checks"]["window"]["reason"])

    def test_toolchain_with_cases_list_still_checks_invariants(self):
        reports = make_all_reports("linux", REV_A)
        reports["toolchain"]["cases"] = [{"id": "fake-pass", "requirement": "E00-REQ-01", "expected": "ok", "observed": "ok", "outcome": "passed"}]
        reports["toolchain"]["identical"] = False
        write_report_dir(self.tmp / "tc_cases", reports)
        rep = pr.build_platform_report("linux", REV_A, self.tmp / "tc_cases")
        self.assertEqual(rep["outcome"], "failed")
        tc = rep["checks"]["toolchain"]
        self.assertEqual(tc["outcome"], "failed")
        self.assertIn("toolchain invariants failed", tc["reason"])

    def test_invalid_revision_cli_exits_2_and_clears_old_output(self):
        out = self.tmp / "old.json"
        out.write_text('{"outcome": "passed"}\n')
        res = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "platform_report.py"), "build",
             "--os", "linux", "--revision", "not-a-sha", "--in", str(self.tmp), "--out", str(out)],
            capture_output=True, text=True,
        )
        self.assertEqual(res.returncode, 2)
        self.assertFalse(out.exists())

    def test_runs_under_faked_darwin_arm64_platform(self):
        with mock.patch.object(common, "os_key", return_value="macos"), mock.patch.object(
            common, "platform_info", return_value={"os": "darwin", "arch": "arm64", "os_version": "15.8.3"}
        ):
            write_report_dir(self.tmp / "macos_fake", make_all_reports("macos", REV_A))
            rep = pr.build_platform_report("macos", REV_A, self.tmp / "macos_fake")
            self.assertEqual(rep["outcome"], "passed")


if __name__ == "__main__":
    unittest.main()
