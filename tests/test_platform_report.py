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
        self.assertEqual(px["native_window"]["compared_case_count"], 28)
        self.assertEqual(px["native_window"]["total_compared_pixels"], 270616)
        self.assertEqual(px["native_window"]["total_mismatched_pixels"], 0)
        self.assertTrue(px["native_window"]["all_pixel_cases_matched"])
        self.assertTrue(px["png"]["available"])

        access = linux_rep["evidence"]["access_decisions"]
        self.assertEqual(access["sandbox"]["summary"]["denied_expected"], 2)
        self.assertEqual(access["sandbox"]["summary"]["denied_observed"], 2)
        self.assertEqual(len(access["ipc"]["decisions"]), len(table["linux"]["ipc"]["ids"]))

        shell_ev = linux_rep["evidence"]["shell"]
        self.assertTrue(shell_ev["available"])
        self.assertEqual(shell_ev["outcome"], "passed")
        self.assertEqual(shell_ev["summary"], {"total": 12, "passed": 12, "failed": 0,
                                               "untested": 0, "not_applicable": 0})
        self.assertEqual(len(shell_ev["verdicts"]), 12)
        self.assertEqual(len(macos_rep["evidence"]["shell"]["verdicts"]), 12)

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
        self.assertIn("| OS | Native S2 pixels | PNG S2 | Sandbox | IPC | Document | Shell |", md)
        self.assertIn("12/12", md)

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

    def test_failed_macos_frame_case_names_helper_and_hides_detail(self):
        reports = make_all_reports("macos", REV_A)
        reports["frame"]["cases"][0]["outcome"] = "failed"
        reports["frame"]["cases"][0]["observed"] = {
            "error": "MacWinError", "error_class": "capture_failed", "error_detail": "SECRETDETAIL"}
        reports["frame"]["outcome"] = "failed"
        write_report_dir(self.tmp / "macos", reports)
        rep = pr.build_platform_report("macos", REV_A, self.tmp / "macos")
        failed = rep["checks"]["frame"]["failed_cases"][0]
        self.assertIn("MacWinError capture_failed", failed["reason"])
        self.assertNotIn("SECRETDETAIL", failed["reason"])
        self.assertEqual(rep["checks"]["frame"]["reason"],
                         "frame_display_open_pattern: MacWinError capture_failed")
        mpath = self.tmp / "macos.json"
        mpath.write_text(json.dumps(rep))
        comb = pr.combine_platform_reports(REV_A, macos_path=mpath)
        import report_evidence as ev
        md = ev.render_markdown_summary(comb, pr.MANDATORY_CHECKS)
        self.assertIn("MacWinError capture_failed", md)
        self.assertNotIn("SECRETDETAIL", md)

    def test_failed_case_without_error_class_keeps_old_reason(self):
        reports = make_all_reports("macos", REV_A)
        reports["frame"]["cases"][0]["outcome"] = "failed"
        reports["frame"]["cases"][0]["observed"] = {"error": "CaptureScaleError"}
        reports["frame"]["outcome"] = "failed"
        write_report_dir(self.tmp / "macos", reports)
        rep = pr.build_platform_report("macos", REV_A, self.tmp / "macos")
        self.assertEqual(rep["checks"]["frame"]["failed_cases"][0]["reason"], "CaptureScaleError")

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

    def test_missing_shell_report_is_untested(self):
        reports = make_all_reports("linux", REV_A)
        del reports["shell"]
        write_report_dir(self.tmp / "linux", reports)
        rep = pr.build_platform_report("linux", REV_A, self.tmp / "linux")
        self.assertEqual(rep["outcome"], "untested")
        self.assertEqual(rep["checks"]["shell"]["outcome"], "untested")
        self.assertFalse(rep["checks"]["shell"]["present"])
        self.assertIn("missing", rep["checks"]["shell"]["reason"])

    def test_shell_report_mutations_fail_the_check(self):
        reports = make_all_reports("linux", REV_A)
        del reports["shell"]["cases"][3]  # shell_page_pixels_match_frame removed
        write_report_dir(self.tmp / "shell_removed", reports)
        rep = pr.build_platform_report("linux", REV_A, self.tmp / "shell_removed")
        self.assertEqual(rep["checks"]["shell"]["outcome"], "failed")
        self.assertIn("missing cases: shell_page_pixels_match_frame", rep["checks"]["shell"]["reason"])

        reports = make_all_reports("linux", REV_A)
        case = reports["shell"]["cases"][4]  # shell_grow_shows_background verdict flipped
        case["outcome"] = "failed"
        case["observed"] = {"error": "grab failed"}
        reports["shell"]["outcome"] = "failed"
        write_report_dir(self.tmp / "shell_verdict", reports)
        rep = pr.build_platform_report("linux", REV_A, self.tmp / "shell_verdict")
        self.assertEqual(rep["checks"]["shell"]["outcome"], "failed")
        self.assertIn("shell_grow_shows_background", [c["id"] for c in rep["checks"]["shell"]["failed_cases"]])

        reports = make_all_reports("linux", REV_A)
        reports["shell"]["cases"][3]["observed"]["exact_mismatches"] = 5
        write_report_dir(self.tmp / "shell_numbers", reports)
        rep = pr.build_platform_report("linux", REV_A, self.tmp / "shell_numbers")
        self.assertEqual(rep["checks"]["shell"]["outcome"], "failed")
        self.assertIn("contradictory shell evidence in shell_page_pixels_match_frame",
                      rep["checks"]["shell"]["reason"])
        self.assertEqual(rep["outcome"], "failed")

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

    def test_sandbox_ipc_equality_and_frame_required_pixel_cases(self):
        # 1. Sandbox passed case with non-allowed/denied mismatch fails
        r_sb_m = make_all_reports("linux", REV_A)
        r_sb_m["sandbox"]["cases"][0]["expected"] = "refused"
        r_sb_m["sandbox"]["cases"][0]["observed"] = "unexpected startup"
        write_report_dir(self.tmp / "sb_m", r_sb_m)
        self.assertEqual(pr.build_platform_report("linux", REV_A, self.tmp / "sb_m")["checks"]["sandbox"]["outcome"], "failed")

        # 2. IPC passed case with non-allowed/denied mismatch fails
        r_ipc_m = make_all_reports("linux", REV_A)
        r_ipc_m["ipc"]["cases"][0]["expected"] = "exit 0"
        r_ipc_m["ipc"]["cases"][0]["observed"] = "WRONG"
        write_report_dir(self.tmp / "ipc_m", r_ipc_m)
        self.assertEqual(pr.build_platform_report("linux", REV_A, self.tmp / "ipc_m")["checks"]["ipc"]["outcome"], "failed")

        # 3. Sandbox and IPC passed cases missing expected or observed fail
        for chk in ("sandbox", "ipc"):
            r_miss = make_all_reports("linux", REV_A)
            del r_miss[chk]["cases"][0]["expected"]
            del r_miss[chk]["cases"][0]["observed"]
            write_report_dir(self.tmp / f"{chk}_miss", r_miss)
            out = pr.build_platform_report("linux", REV_A, self.tmp / f"{chk}_miss")
            self.assertEqual(out["checks"][chk]["outcome"], "failed")
            self.assertIn("missing expected/observed", out["checks"][chk]["reason"])

        # 4. Frame loses pixel data on one of the 28 required cases -> fails on both OSes
        for os_name in ("linux", "macos"):
            r_drop = make_all_reports(os_name, REV_A)
            r_drop["frame"]["cases"][5]["observed"] = "ok"
            write_report_dir(self.tmp / f"fr_drop_{os_name}", r_drop)
            out = pr.build_platform_report(os_name, REV_A, self.tmp / f"fr_drop_{os_name}")
            self.assertEqual(out["checks"]["frame"]["outcome"], "failed")
            self.assertIn("frame pixel data missing or invalid", out["checks"]["frame"]["reason"])

        # 5. Frame required pixel case with compared_pixels == 0 fails
        r_zero = make_all_reports("linux", REV_A)
        r_zero["frame"]["cases"][0]["observed"]["compared_pixels"] = 0
        write_report_dir(self.tmp / "fr_zero", r_zero)
        out_z = pr.build_platform_report("linux", REV_A, self.tmp / "fr_zero")
        self.assertEqual(out_z["checks"]["frame"]["outcome"], "failed")
        self.assertIn("frame pixel data missing or invalid", out_z["checks"]["frame"]["reason"])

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

    def test_malformed_nested_samples_and_internal_error_return_failed_not_exception(self):
        # 1. PNG malformed nested duration_s / peak_rss_bytes / floor / container type
        for label, mutate in (
            ("dur_str", lambda p: p["configurations"]["no_display"]["duration_runs"][0].__setitem__("duration_s", "bad")),
            ("mem_str", lambda p: p["configurations"]["no_display"]["memory_runs"][0].__setitem__("peak_rss_bytes", "bad")),
            ("floor_str", lambda p: p["configurations"]["no_display"]["stats"].__setitem__("floor_peak_rss_bytes", "bad")),
            ("cfg_list", lambda p: p.__setitem__("configurations", [])),
        ):
            reports = make_all_reports("linux", REV_A)
            mutate(reports["png"])
            d = self.tmp / f"bad_png_{label}"
            write_report_dir(d, reports)
            rep = pr.build_platform_report("linux", REV_A, d)
            self.assertEqual(rep["checks"]["png"]["outcome"], "failed", f"png {label} did not fail")
            self.assertEqual(rep["checks"]["sandbox"]["outcome"], "passed")

        # 2. Baseline malformed nested samples (null sample, bad containers)
        for label, mutate in (
            ("null_sample", lambda b: b["groups"]["linux_desktop"]["raw_samples"]["startup"].__setitem__(0, None)),
            ("groups_list", lambda b: b.__setitem__("groups", [])),
            ("raw_str", lambda b: b["groups"]["linux_desktop"]["raw_samples"].__setitem__("startup", "bad")),
            ("req_list", lambda b: b.__setitem__("requested", [])),
            ("settle_str", lambda b: b["groups"]["linux_desktop"]["config"].__setitem__("settle_s", "30")),
        ):
            reports = make_all_reports("linux", REV_A)
            mutate(reports["baseline"])
            d = self.tmp / f"bad_base_{label}"
            write_report_dir(d, reports)
            rep = pr.build_platform_report("linux", REV_A, d)
            self.assertEqual(rep["checks"]["baseline"]["outcome"], "failed", f"baseline {label} did not fail")
            self.assertEqual(rep["checks"]["sandbox"]["outcome"], "passed")

        # 3. Unexpected exception inside one check's validation & evidence -> failed with internal error; others still reported
        reports = make_all_reports("linux", REV_A)
        d_exc = self.tmp / "exc_check"
        write_report_dir(d_exc, reports)
        import report_evidence as ev
        import report_summary as rs
        with mock.patch.object(ev, "extract_frame_evidence", side_effect=RuntimeError("boom")):
            rep = pr.build_platform_report("linux", REV_A, d_exc)
        self.assertEqual(rep["outcome"], "failed")
        self.assertEqual(rep["checks"]["frame"]["outcome"], "failed")
        self.assertEqual(rep["checks"]["frame"]["reason"], "internal error: RuntimeError")
        self.assertFalse(rep["evidence"]["pixel_comparisons"]["native_window"]["available"])
        self.assertEqual(rep["evidence"]["pixel_comparisons"]["native_window"]["error"], "RuntimeError")
        self.assertEqual(rep["checks"]["sandbox"]["outcome"], "passed")
        self.assertEqual(rep["checks"]["baseline"]["outcome"], "passed")
        p_exc = self.tmp / "exc_l.json"
        p_exc.write_text(json.dumps(rep))
        comb_exc = pr.combine_platform_reports(REV_A, linux_path=p_exc, platform_jobs_result="success")
        md_exc = rs.render_markdown_summary(comb_exc, pr.MANDATORY_CHECKS)
        self.assertIn("internal error: RuntimeError", md_exc)

        # 4. Extraction raises on a check that claimed passed -> check & platform become failed, summary renders
        with mock.patch.object(ev, "_extract_sandbox_evidence", side_effect=ValueError("bad sandbox")):
            rep_ev = pr.build_platform_report("linux", REV_A, d_exc)
        self.assertEqual(rep_ev["outcome"], "failed")
        self.assertEqual(rep_ev["checks"]["sandbox"]["outcome"], "failed")
        self.assertEqual(rep_ev["checks"]["sandbox"]["reason"], "internal error: ValueError")
        self.assertFalse(rep_ev["evidence"]["access_decisions"]["sandbox"]["available"])
        self.assertEqual(rep_ev["evidence"]["access_decisions"]["sandbox"]["error"], "ValueError")
        self.assertEqual(rep_ev["checks"]["frame"]["outcome"], "passed")
        p_ev = self.tmp / "ev_l.json"
        p_ev.write_text(json.dumps(rep_ev))
        comb_ev = pr.combine_platform_reports(REV_A, linux_path=p_ev, platform_jobs_result="success")
        self.assertEqual(comb_ev["platforms"]["linux"]["outcome"], "failed")
        md_ev = rs.render_markdown_summary(comb_ev, pr.MANDATORY_CHECKS)
        self.assertIn("internal error: ValueError", md_ev)

        # 5. Untested reports with malformed nested types -> turn failed, evidence unavailable with error, summary renders
        r_nonpass = make_all_reports("linux", REV_A)
        r_nonpass["png"]["cases"][0]["outcome"] = "untested"
        r_nonpass["png"]["outcome"] = "untested"
        r_nonpass["png"]["configurations"] = []
        r_nonpass["frame"]["cases"][0]["outcome"] = "untested"
        r_nonpass["frame"]["cases"][0]["observed"]["compared_pixels"] = "bad"
        r_nonpass["frame"]["outcome"] = "untested"
        d_np = self.tmp / "nonpass_bad"
        write_report_dir(d_np, r_nonpass)
        rep_np = pr.build_platform_report("linux", REV_A, d_np)
        self.assertEqual(rep_np["outcome"], "failed")
        self.assertEqual(rep_np["checks"]["png"]["outcome"], "failed")
        self.assertEqual(rep_np["checks"]["png"]["reason"], "internal error: TypeError")
        self.assertFalse(rep_np["evidence"]["pixel_comparisons"]["png"]["available"])
        self.assertEqual(rep_np["evidence"]["pixel_comparisons"]["png"]["error"], "TypeError")
        self.assertEqual(rep_np["checks"]["frame"]["outcome"], "failed")
        self.assertEqual(rep_np["checks"]["frame"]["reason"], "internal error: TypeError")
        self.assertFalse(rep_np["evidence"]["pixel_comparisons"]["native_window"]["available"])
        self.assertEqual(rep_np["evidence"]["pixel_comparisons"]["native_window"]["error"], "TypeError")
        p_np = self.tmp / "np_l.json"
        p_np.write_text(json.dumps(rep_np))
        comb_np = pr.combine_platform_reports(REV_A, linux_path=p_np, platform_jobs_result="success")
        md_np = rs.render_markdown_summary(comb_np, pr.MANDATORY_CHECKS)
        self.assertIn("| linux | n/a | n/a |", md_np)

        # 6. Already-failed report with broken evidence keeps its original failure reason
        r_failed = make_all_reports("linux", REV_A)
        r_failed["png"]["cases"][0]["outcome"] = "failed"
        r_failed["png"]["cases"][0]["observed"] = {"error": "original probe failure"}
        r_failed["png"]["outcome"] = "failed"
        r_failed["png"]["configurations"] = []
        d_f = self.tmp / "failed_broken_ev"
        write_report_dir(d_f, r_failed)
        rep_f = pr.build_platform_report("linux", REV_A, d_f)
        self.assertEqual(rep_f["checks"]["png"]["outcome"], "failed")
        self.assertIn("original probe failure", rep_f["checks"]["png"]["reason"])
        self.assertFalse(rep_f["evidence"]["pixel_comparisons"]["png"]["available"])
        self.assertEqual(rep_f["evidence"]["pixel_comparisons"]["png"]["error"], "TypeError")

    def test_broken_window_evidence_fails_untested_macos_and_requires_real_fields(self):
        import release_gate as rg
        issues = self.tmp / "b_issues.json"
        issues.write_text("[]\n", encoding="utf-8")
        ldir = self.tmp / "b_linux"
        write_report_dir(ldir, make_all_reports("linux", REV_A, smoke_baseline=True))
        lrep = pr.build_platform_report("linux", REV_A, ldir)
        lp = self.tmp / "b_linux.json"
        lp.write_text(json.dumps(lrep))

        cases = (
            ("bad_type", lambda w: w["cases"][0].__setitem__("observed", 5), "TypeError"),
            ("empty_open", lambda w: w["cases"][0].__setitem__("observed", {}), "ValueError"),
            ("empty_reopen", lambda w: w["cases"][1].__setitem__("observed", {}), "ValueError"),
            ("empty_diff", lambda w: w["cases"][2].__setitem__("observed", {}), "ValueError"),
            ("false_diff", lambda w: w["cases"][2]["observed"].__setitem__("different", False), "ValueError"),
        )
        for label, mutate, want_err in cases:
            m_reports = make_all_reports("macos", REV_A, smoke_baseline=True, macos_window_limit=True)
            mutate(m_reports["window"])
            mdir = self.tmp / f"b_mac_{label}"
            write_report_dir(mdir, m_reports)
            mrep = pr.build_platform_report("macos", REV_A, mdir)
            self.assertEqual(mrep["outcome"], "failed", f"{label} should fail platform")
            self.assertEqual(mrep["checks"]["window"]["outcome"], "failed", f"{label} should fail window")
            self.assertEqual(mrep["checks"]["window"]["reason"], f"internal error: {want_err}")
            self.assertFalse(mrep["evidence"]["pixel_comparisons"]["window_probe"]["available"])
            self.assertEqual(mrep["evidence"]["pixel_comparisons"]["window_probe"]["error"], want_err)

            mp = self.tmp / f"b_mac_{label}.json"
            cp = self.tmp / f"b_comb_{label}.json"
            mp.write_text(json.dumps(mrep))
            comb = pr.combine_platform_reports(REV_A, lp, mp, platform_jobs_result="success")
            cp.write_text(json.dumps(comb))
            verdict = rg.evaluate(cp, REV_A, issues, allow_smoke_baseline=True, platform_jobs_result="success")
            self.assertTrue(verdict["unexpected_reasons"], f"{label} should turn ci-verdict red")
            self.assertTrue(any(r["kind"] == "check_failed" and r.get("check") == "window" for r in verdict["unexpected_reasons"]))

    def test_typed_characters_differ_requires_strictly_larger_reopen_glyph(self):
        good = make_all_reports("linux", REV_A)["window"]["cases"][2]["observed"]

        def window_probe_evidence(label, observed):
            reports = make_all_reports("linux", REV_A)
            reports["window"]["cases"][2]["observed"] = observed
            d = self.tmp / f"typed_{label}"
            write_report_dir(d, reports)
            return pr.build_platform_report("linux", REV_A, d)["evidence"]["pixel_comparisons"]["window_probe"]

        for label, width, height in (
            ("width_equal", good["open_width"], good["reopen_height"]),
            ("width_smaller", good["open_width"] - 1, good["reopen_height"]),
            ("height_equal", good["reopen_width"], good["open_height"]),
            ("height_smaller", good["reopen_width"], good["open_height"] - 1),
        ):
            ev = window_probe_evidence(label, dict(good, reopen_width=width, reopen_height=height))
            self.assertFalse(ev["available"], f"{label} should refuse the evidence")
            self.assertEqual(ev["error"], "ValueError", label)
        self.assertTrue(window_probe_evidence("larger", dict(good))["available"])

    def test_markdown_summary_escapes_links_and_remote_images(self):
        import report_summary as rs
        raw = "see [click](https://evil.example) and ![pixel](https://evil.example/a.png) and \\[x\\](u) and \\!\\[y\\](u) ok!"
        escaped = rs.sanitize_markdown_text(raw)
        self.assertEqual(
            escaped,
            "see \\[click\\](https://evil.example) and \\!\\[pixel\\](https://evil.example/a.png) "
            "and \\\\\\[x\\\\\\](u) and \\\\!\\\\\\[y\\\\\\](u) ok!",
        )
        self.assertNotIn("![pixel](", escaped)
        self.assertNotIn("[click](", escaped)

        reports = make_all_reports("linux", REV_A)
        reports["window"]["cases"][0]["outcome"] = "failed"
        reports["window"]["cases"][0]["observed"] = {"error": "[click](https://evil.example) ![img](https://evil.example/x.png)"}
        reports["window"]["outcome"] = "failed"
        write_report_dir(self.tmp / "md_link", reports)
        rep = pr.build_platform_report("linux", REV_A, self.tmp / "md_link")
        lp = self.tmp / "md_link.json"
        lp.write_text(json.dumps(rep))
        comb = pr.combine_platform_reports(REV_A, linux_path=lp, platform_jobs_result="success")
        md = rs.render_markdown_summary(comb, pr.MANDATORY_CHECKS)
        self.assertNotIn("[click](https://evil.example)", md)
        self.assertNotIn("![img](https://evil.example/x.png)", md)
        self.assertIn("\\[click\\](https://evil.example)", md)
        self.assertIn("\\!\\[img\\](https://evil.example/x.png)", md)

    def test_smoke_and_full_baseline_require_both_groups_and_requested_samples(self):
        import release_gate as rg
        issues = self.tmp / "empty_issues.json"
        issues.write_text("[]\n", encoding="utf-8")

        def run_ci_verdict(linux_reports):
            ldir, mdir = self.tmp / "bs_l", self.tmp / "bs_m"
            shutil.rmtree(ldir, ignore_errors=True)
            shutil.rmtree(mdir, ignore_errors=True)
            write_report_dir(ldir, linux_reports)
            write_report_dir(mdir, make_all_reports("macos", REV_A, smoke_baseline=True, macos_window_limit=True))
            lrep = pr.build_platform_report("linux", REV_A, ldir)
            mrep = pr.build_platform_report("macos", REV_A, mdir)
            lp, mp, cp = self.tmp / "bs_l.json", self.tmp / "bs_m.json", self.tmp / "bs_c.json"
            lp.write_text(json.dumps(lrep))
            mp.write_text(json.dumps(mrep))
            comb = pr.combine_platform_reports(REV_A, lp, mp, platform_jobs_result="success")
            cp.write_text(json.dumps(comb))
            return lrep, rg.evaluate(cp, REV_A, issues, allow_smoke_baseline=True, platform_jobs_result="success")

        # 1. Smoke baseline with groups: {} is NOT a clean smoke run
        sm_empty = make_all_reports("linux", REV_A, smoke_baseline=True)
        sm_empty["baseline"]["groups"] = {}
        lrep, verdict = run_ci_verdict(sm_empty)
        self.assertFalse(lrep["checks"]["baseline"]["smoke_only"])
        self.assertTrue(verdict["unexpected_reasons"])

        # 2. Smoke baseline missing linux_png group is NOT a clean smoke run
        sm_one = make_all_reports("linux", REV_A, smoke_baseline=True)
        del sm_one["baseline"]["groups"]["linux_png"]
        lrep, verdict = run_ci_verdict(sm_one)
        self.assertFalse(lrep["checks"]["baseline"]["smoke_only"])
        self.assertTrue(verdict["unexpected_reasons"])

        # 3. Smoke baseline with fewer valid samples than requested.runs is NOT a clean smoke run
        sm_short = make_all_reports("linux", REV_A, smoke_baseline=True)
        sm_short["baseline"]["requested"]["runs"] = 5
        lrep, verdict = run_ci_verdict(sm_short)
        self.assertFalse(lrep["checks"]["baseline"]["smoke_only"])
        self.assertTrue(verdict["unexpected_reasons"])

        # 3b. macOS smoke baseline missing macos_desktop is NOT a clean smoke run
        m_one = make_all_reports("macos", REV_A, smoke_baseline=True, macos_window_limit=True)
        del m_one["baseline"]["groups"]["macos_desktop"]
        write_report_dir(self.tmp / "m_one", m_one)
        mrep = pr.build_platform_report("macos", REV_A, self.tmp / "m_one")
        self.assertFalse(mrep["checks"]["baseline"]["smoke_only"])

        # 4. Full baseline claiming passed with missing group or fewer valid samples than requested.runs fails
        for label, mutate in (
            ("empty_groups", lambda b: b.__setitem__("groups", {})),
            ("missing_png", lambda b: b["groups"].pop("linux_png")),
            ("short_requested", lambda b: b["requested"].__setitem__("runs", 35)),
        ):
            full_bad = make_all_reports("linux", REV_A, smoke_baseline=False)
            mutate(full_bad["baseline"])
            d = self.tmp / f"full_bad_{label}"
            write_report_dir(d, full_bad)
            rep = pr.build_platform_report("linux", REV_A, d)
            self.assertEqual(rep["checks"]["baseline"]["outcome"], "failed", f"full {label} did not fail")

    def test_malformed_case_after_untested_resets_lists_and_combine_keeps_other_checks(self):
        reports = make_all_reports("linux", REV_A)
        reports["window"]["cases"] = [
            {"id": "window_open", "requirement": "E00-REQ-05", "expected": "ok", "observed": "no", "outcome": "untested"},
            {"not_a_valid_case": True},
        ]
        reports["window"]["outcome"] = "untested"
        write_report_dir(self.tmp / "mcase", reports)
        rep = pr.build_platform_report("linux", REV_A, self.tmp / "mcase")
        win = rep["checks"]["window"]
        self.assertEqual(win["outcome"], "failed")
        self.assertEqual(win["reason"], "malformed case at index 1")
        self.assertEqual(win["case_counts"]["total"], 0)
        self.assertEqual(win["case_ids"], [])
        self.assertEqual(win["failed_cases"], [])
        self.assertEqual(win["untested_cases"], [])
        self.assertEqual(win["not_applicable_cases"], [])

        lp = self.tmp / "mcase_l.json"
        lp.write_text(json.dumps(rep))
        comb = pr.combine_platform_reports(REV_A, linux_path=lp, platform_jobs_result="success")
        self.assertEqual(len(comb["platforms"]["linux"]["checks"]), len(pr.MANDATORY_CHECKS))
        self.assertEqual(comb["platforms"]["linux"]["checks"]["sandbox"]["outcome"], "passed")
        self.assertEqual(comb["platforms"]["linux"]["checks"]["window"]["outcome"], "failed")
        self.assertEqual(comb["platforms"]["linux"]["checks"]["window"]["reason"], "malformed case at index 1")

    def test_png_run_count_minimum_and_frame_max_diff_tolerance(self):
        import png_probe

        # 1. PNG passed report with fewer than png_probe.RUNS duration_runs fails (stats recomputed cleanly)
        for series_key in ("duration_runs", "memory_runs"):
            r_png = make_all_reports("linux", REV_A)
            cfg = r_png["png"]["configurations"]["no_display"]
            cfg[series_key] = cfg[series_key][: png_probe.RUNS - 1]
            floor = cfg["stats"]["floor_peak_rss_bytes"]
            method = cfg["stats"]["memory_method"]
            cfg["stats"] = {**png_probe.summarize(cfg["duration_runs"]), **png_probe.memory_summary(cfg["memory_runs"], floor, method)}
            for c in r_png["png"]["cases"]:
                if c["id"] == "perf-no_display":
                    c["observed"] = dict(cfg["stats"])
            d = self.tmp / f"png_short_{series_key}"
            write_report_dir(d, r_png)
            rep = pr.build_platform_report("linux", REV_A, d)
            self.assertEqual(rep["checks"]["png"]["outcome"], "failed", f"short {series_key} should fail")
            self.assertIn(f"expected at least {png_probe.RUNS}", rep["checks"]["png"]["reason"])

        # 2. Frame compared case with max_diff > tolerance fails (even with mismatched_pixels == 0)
        r_fr = make_all_reports("linux", REV_A)
        r_fr["frame"]["cases"][0]["observed"]["max_diff"] = 3
        r_fr["frame"]["cases"][0]["observed"]["tolerance"] = 2
        write_report_dir(self.tmp / "fr_diff", r_fr)
        rep_fr = pr.build_platform_report("linux", REV_A, self.tmp / "fr_diff")
        self.assertEqual(rep_fr["checks"]["frame"]["outcome"], "failed")
        self.assertIn("frame pixel data missing or invalid", rep_fr["checks"]["frame"]["reason"])

        # Also check a non-required compared case with max_diff > tolerance fails all_pixel_cases_matched
        r_fr2 = make_all_reports("linux", REV_A)
        for c in r_fr2["frame"]["cases"]:
            if c["id"] == "frame_scale1_pixel_rejected":
                c["observed"] = {
                    "compared_pixels": 100,
                    "mismatched_pixels": 0,
                    "max_diff": 5,
                    "tolerance": 2,
                    "sha_matches": True,
                }
        write_report_dir(self.tmp / "fr_diff2", r_fr2)
        rep_fr2 = pr.build_platform_report("linux", REV_A, self.tmp / "fr_diff2")
        self.assertEqual(rep_fr2["checks"]["frame"]["outcome"], "failed")

    def test_shell_consistent_accepts_macos_decoration_and_rejects_bad_numbers(self):
        import shell_checks as sc

        # macOS fixture carries realistic decoration numbers and passes.
        mac_reports = make_all_reports("macos", REV_A)
        mac_cases = {c["id"]: c for c in mac_reports["shell"]["cases"]}
        self.assertGreater(mac_cases["shell_toolbar_clipped_magenta"]["observed"]["page_decoration_pixels"], 0)
        self.assertEqual(mac_cases["shell_dark_theme_and_native_close"]["observed"]["dark_surface_decoration_max_diff"], 46)
        write_report_dir(self.tmp / "shell_mac_ok", mac_reports)
        rep = pr.build_platform_report("macos", REV_A, self.tmp / "shell_mac_ok")
        self.assertEqual(rep["checks"]["shell"]["outcome"], "passed")

        # Unknown OS fails closed.
        self.assertFalse(sc.consistent(mac_cases["shell_toolbar_clipped_magenta"], "darwin"))

        # Corner-only decoration (pixels > 0, max_diff == 0) passes on macOS, fails on Linux.
        corner_only = copy.deepcopy(mac_cases["shell_toolbar_clipped_magenta"])
        corner_only["observed"]["page_decoration_pixels"] = 2
        corner_only["observed"]["page_decoration_max_diff"] = 0
        self.assertTrue(sc.consistent(corner_only, "macos"))
        self.assertFalse(sc.consistent(corner_only, "linux"))

        # Edge-line max diff boundary: 64 allowed on macOS, 65 and invalid values rejected.
        for val, ok in ((0, True), (64, True), (None, True), (65, False), (-1, False),
                        (True, False), (1.5, False), ("3", False)):
            c = copy.deepcopy(mac_cases["shell_toolbar_clipped_magenta"])
            c["observed"]["page_decoration_max_diff"] = val
            self.assertEqual(sc.consistent(c, "macos"), ok, f"macos max_diff={val!r}")

        # Decoration pixels must be None or non-negative int (and 0/None on Linux).
        for val, ok in ((0, True), (10, True), (None, True), (-1, False), (True, False),
                        (2.5, False), ("10", False)):
            c = copy.deepcopy(mac_cases["shell_toolbar_clipped_magenta"])
            c["observed"]["page_decoration_pixels"] = val
            self.assertEqual(sc.consistent(c, "macos"), ok, f"macos dec_px={val!r}")

        # Any *_mismatches field != 0 or non-int fails on both OSes.
        for cid, key in (
            ("shell_first_char_without_click", "empty_mismatches"),
            ("shell_toolbar_clipped_magenta", "page_mismatches"),
            ("shell_page_pixels_match_frame", "oversized_mismatches"),
            ("shell_grow_shows_background", "kept_mismatches"),
            ("shell_grow_shows_background", "right_mismatches"),
            ("shell_grow_shows_background", "bottom_mismatches"),
            ("shell_late_old_frame_ignored", "current_mismatches"),
            ("shell_repeated_resize_newest_generation", "final_mismatches"),
            ("shell_dark_theme_and_native_close", "dark_surface_mismatches"),
        ):
            for bad_val in (1, -1, False, None, "0"):
                c = copy.deepcopy(mac_cases[cid])
                c["observed"][key] = bad_val
                self.assertFalse(sc.consistent(c, "macos"), f"{cid}.{key}={bad_val!r}")

        # Grow case still requires the original field names.
        grow = copy.deepcopy(mac_cases["shell_grow_shows_background"])
        del grow["observed"]["old_frame_kept_1to1"]
        self.assertFalse(sc.consistent(grow, "macos"))

        # Linux rejects any decoration field > 0 through build_platform_report.
        lin_cases_mutations = (
            ("lin_dec_px", 0, "empty_decoration_pixels", 1),
            ("lin_dec_max", 2, "page_decoration_max_diff", 1),
            ("mac_dec_65", 2, "page_decoration_max_diff", 65),
        )
        for label, idx, key, val in lin_cases_mutations:
            os_name = "macos" if label.startswith("mac_") else "linux"
            reps = make_all_reports(os_name, REV_A)
            reps["shell"]["cases"][idx]["observed"][key] = val
            d = self.tmp / label
            write_report_dir(d, reps)
            out = pr.build_platform_report(os_name, REV_A, d)
            self.assertEqual(out["checks"]["shell"]["outcome"], "failed", label)

        # Linux allows None and 0 in decoration fields.
        lin_zero = make_all_reports("linux", REV_A)
        lin_zero["shell"]["cases"][0]["observed"]["empty_decoration_pixels"] = 0
        lin_zero["shell"]["cases"][0]["observed"]["empty_decoration_max_diff"] = 0
        write_report_dir(self.tmp / "lin_zero", lin_zero)
        self.assertEqual(pr.build_platform_report("linux", REV_A, self.tmp / "lin_zero")["checks"]["shell"]["outcome"], "passed")

    def test_runs_under_faked_darwin_arm64_platform(self):
        with mock.patch.object(common, "os_key", return_value="macos"), mock.patch.object(
            common, "platform_info", return_value={"os": "darwin", "arch": "arm64", "os_version": "15.8.3"}
        ):
            write_report_dir(self.tmp / "macos_fake", make_all_reports("macos", REV_A))
            rep = pr.build_platform_report("macos", REV_A, self.tmp / "macos_fake")
            self.assertEqual(rep["outcome"], "passed")


if __name__ == "__main__":
    unittest.main()
