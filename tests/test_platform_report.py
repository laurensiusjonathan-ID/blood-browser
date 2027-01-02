"""Offline unit tests for tools/platform_report.py and tools/report_evidence.py (E00-S9)."""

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

import baseline_stats as bs  # noqa: E402
import common  # noqa: E402
import frame_checks as fc  # noqa: E402
import platform_report as pr  # noqa: E402
import png_probe  # noqa: E402

REV_A = "a" * 40
REV_B = "b" * 40
PR_SHA = "c" * 40
W, H = 448, 284
EXPECTED_SHA = fc.fnv1a64(fc.expected_pattern_bytes(W, H))

FIXTURE_MIN_CASES = {
    ("linux", "depgraph"): 16,
    ("linux", "pattern"): 2,
    ("linux", "png"): 22,
    ("linux", "ipc"): 65,
    ("linux", "sandbox"): 76,
    ("linux", "window"): 10,
    ("linux", "frame"): 59,
    ("linux", "baseline"): 10,
    ("macos", "depgraph"): 16,
    ("macos", "pattern"): 2,
    ("macos", "png"): 20,
    ("macos", "ipc"): 63,
    ("macos", "sandbox"): 38,
    ("macos", "window"): 5,
    ("macos", "frame"): 42,
    ("macos", "baseline"): 10,
}


def pad_cases(cases, os_name, check_name, *, smoke_baseline=False):
    """Pad synthetic test cases with unique passed ids up to the OS/check minimum."""
    target = FIXTURE_MIN_CASES[(os_name, check_name)] + (1 if check_name == "baseline" and smoke_baseline else 0)
    seen = {c["id"] for c in cases}
    idx = 0
    while len(cases) < target:
        cid = f"pad-{check_name}-{idx}"
        idx += 1
        if cid in seen:
            continue
        seen.add(cid)
        cases.append({"id": cid, "requirement": "E00-TEST", "expected": "ok", "observed": "ok", "outcome": "passed"})
    return cases


def platform_for(os_name):
    if os_name == "linux":
        return {"os": "linux", "arch": "x86_64", "os_version": "6.8.0-test"}
    return {"os": "darwin", "arch": "arm64", "os_version": "15.8.3"}


def _baseline_sample(kind, os_name, attempt):
    ext = {"verified": True, "child_of_desktop": True, "reasons": []}
    s = {
        "attempt": attempt,
        "exit_code": 0,
        "sandbox": "verified",
        "sandbox_error": None,
        "sandbox_os": bs.EXPECTED_OS_CODE[os_name],
        "sandbox_layers": bs.EXPECTED_LAYERS[os_name],
        "sandbox_abi": 4 if os_name == "linux" else 0,
        "renderer_pid": 3000 + attempt,
        "width": W,
        "height": H,
        "frame_sha": EXPECTED_SHA,
        "external_sandbox": ext,
        "pixels_matched": True,
        "mismatched_pixels": 0,
        "no_leftover_processes": True,
        "valid": True,
        "invalid_reasons": [],
    }
    if kind == "desktop_startup":
        s.update(
            field_focused=True,
            first_char_accepted=True,
            no_log_leaks=True,
            startup_to_input_ms=140.0 + attempt * 0.5,
            harness_ready_ms=120.0,
            app_ready_ms=115.0,
            app_first_char_ms=130.0,
            harness_input_tool_ms=15.0,
        )
    elif kind == "desktop_memory":
        s.update(
            no_log_leaks=True,
            combined_memory_bytes=120_000_000 + attempt * 4096,
            combined_rss_bytes=140_000_000 + attempt * 4096,
            process_count=2,
            all_processes_measured=True,
            renderer_in_memory_sum=True,
            idle_cpu_s=0.05,
            idle_cpu_pct=0.167,
            idle_interval_s=30.0,
        )
    elif kind == "png_duration":
        s.update(output_written=True, decoded_png_sha=EXPECTED_SHA, duration_ms=6.0 + attempt * 0.05)
    elif kind == "png_memory":
        s.update(output_written=True, decoded_png_sha=EXPECTED_SHA, peak_rss_bytes=4_500_000 + attempt * 1024)
    ok, reasons = bs.validate_sample(s, kind, os_name, EXPECTED_SHA, (W, H))
    s["valid"] = ok
    s["invalid_reasons"] = reasons
    return s


def make_baseline_report(os_name="linux", revision=REV_A, *, smoke=False, git_dirty=False):
    runs = 3 if smoke else 30
    settle = 2.0 if smoke else 30.0
    ds = [_baseline_sample("desktop_startup", os_name, i) for i in range(runs)]
    dm = [_baseline_sample("desktop_memory", os_name, i) for i in range(runs)]
    pd = [_baseline_sample("png_duration", os_name, i) for i in range(runs)]
    pm = [_baseline_sample("png_memory", os_name, i) for i in range(runs)]

    ds_st = bs.summarize_series(ds, "desktop_startup", os_name, EXPECTED_SHA, (W, H))
    dm_st = bs.summarize_series(dm, "desktop_memory", os_name, EXPECTED_SHA, (W, H), settle_s=settle)
    pd_st = bs.summarize_series(pd, "png_duration", os_name, EXPECTED_SHA, (W, H))
    pm_st = bs.summarize_series(pm, "png_memory", os_name, EXPECTED_SHA, (W, H))

    prov = {
        "os": os_name,
        "os_version": "Ubuntu 24.04.3 LTS" if os_name == "linux" else "macOS 15.8.3",
        "arch": "x86_64" if os_name == "linux" else "arm64",
        "cpu": "Synthetic CPU (4 logical CPUs)",
        "memory_bytes": 8 * 1024**3,
        "revision": revision,
        "git_dirty": git_dirty,
        "pin_valid": True,
        "pin_version": "0.0.30",
        "baseline_eligible": not git_dirty,
        "device_class": "ci_runner_not_reference_device",
        "device_note": "CI/local machine is not the OQ-1 reference device (owner decision pending)",
        "frame_kind": "synthetic frame, not product thresholds",
        "thresholds": "none",
    }
    d_status = "complete" if (ds_st["complete"] and dm_st["complete"]) else "incomplete"
    p_status = "complete" if (pd_st["complete"] and pm_st["complete"]) else "incomplete"
    groups = {
        f"{os_name}_desktop": {
            "config": {"os": os_name, "mode": "desktop", "revision": revision, "settle_s": settle},
            "raw_samples": {"startup": ds, "memory": dm},
            "statistics": {"startup": ds_st, "memory": dm_st},
            "status": d_status,
        },
        f"{os_name}_png": {
            "config": {"os": os_name, "mode": "png", "revision": revision},
            "raw_samples": {"duration": pd, "memory": pm},
            "statistics": {"duration": pd_st, "memory": pm_st},
            "status": p_status,
            "memory_method": "gnu_time_%M" if os_name == "linux" else "wait4_ru_maxrss",
            "floor_peak_rss_bytes": 1_290_240,
        },
    }
    cases = [
        {"id": "build-release", "requirement": "E00-REQ-22", "expected": "built", "observed": {}, "outcome": "passed"},
        {"id": "frame-origin-desktop", "requirement": "E00-REQ-22", "expected": "ok", "observed": {}, "outcome": "passed"},
        {"id": "frame-origin-png", "requirement": "E00-REQ-22", "expected": "ok", "observed": {}, "outcome": "passed"},
        {
            "id": "baseline-provenance",
            "requirement": "E00-REQ-22",
            "expected": "clean",
            "observed": prov,
            "outcome": "passed" if not git_dirty else ("untested" if smoke else "failed"),
        },
        {"id": "desktop-startup", "requirement": "E00-REQ-24", "expected": "ok", "observed": ds_st, "outcome": "passed"},
        {"id": "desktop-memory", "requirement": "E00-REQ-25", "expected": "ok", "observed": dm_st, "outcome": "passed"},
        {"id": "png-duration", "requirement": "E00-REQ-26", "expected": "ok", "observed": pd_st, "outcome": "passed"},
        {"id": "png-memory", "requirement": "E00-REQ-26", "expected": "ok", "observed": pm_st, "outcome": "passed"},
        {"id": "frame-hash-match", "requirement": "E00-REQ-22", "expected": "match", "observed": {}, "outcome": "passed"},
        {"id": "stats-integrity", "requirement": "E00-REQ-22", "expected": "verified", "observed": "verified", "outcome": "passed"},
    ]
    if smoke:
        cases.append({
            "id": "baseline-sample-requirement",
            "requirement": "E00-REQ-24, E00-REQ-25, E00-REQ-26",
            "expected": "at least 30 valid runs",
            "observed": {"status": "incomplete", "reason": "smoke mode (3 runs, 2.0s settle); fewer than 30 valid runs is incomplete"},
            "outcome": "untested",
        })
    outcome = common.overall(cases)
    baseline_status = "complete" if (outcome == "passed" and not smoke and not git_dirty) else ("failed" if outcome == "failed" else "incomplete")
    return {
        "schema": 1,
        "check": "baseline",
        "outcome": outcome,
        "baseline_status": baseline_status,
        "revision": revision,
        "platform": platform_for(os_name),
        "provenance": prov,
        "frame": {"width": W, "height": H, "expected_sha": EXPECTED_SHA},
        "requested": {
            "runs": runs,
            "settle_s": settle,
            "modes": ["desktop", "png"],
            "smoke_mode": smoke,
            "overrides": [],
            "both_modes": True,
        },
        "replacements": {"used": 0, "max": 3},
        "methods": {"p95": bs.P95_METHOD, "median": bs.MEDIAN_METHOD, "outliers": bs.OUTLIER_POLICY},
        "groups": groups,
        "cases": cases,
    }


def make_png_report(os_name="linux", revision=REV_A):
    dur_runs = [{"run": i, "duration_s": round(0.0007 + i * 0.00001, 6), "decoded": True, "matched": True} for i in range(30)]
    mem_runs = [{"run": i, "peak_rss_bytes": 2_200_000 + i * 4096, "decoded": True, "matched": True} for i in range(30)]
    alpha_runs = [{"run": 0, "duration_s": 0.0008, "decoded": True, "matched": True}]
    method = "gnu_time_%M" if os_name == "linux" else "wait4_ru_maxrss"
    floor = 1_290_240
    st = {**png_probe.summarize(dur_runs), **png_probe.memory_summary(mem_runs, floor, method)}
    configs = {}
    for cname in ("no_display", "no_gpu_driver"):
        configs[cname] = {
            "duration_runs": copy.deepcopy(dur_runs),
            "alpha_runs": copy.deepcopy(alpha_runs),
            "memory_runs": copy.deepcopy(mem_runs),
            "stats": dict(st),
        }
    cases = [
        {"id": "build-release", "requirement": "E00-REQ-10", "expected": "built", "observed": "out/bin/headless-release", "outcome": "passed"},
        {"id": "probe-png-file-no_display", "requirement": "E00-REQ-10", "expected": "ok", "observed": "file written and matches", "outcome": "passed"},
        {"id": "probe-png-file-no_gpu_driver", "requirement": "E00-REQ-10", "expected": "ok", "observed": "file written and matches", "outcome": "passed"},
        {"id": "decode-compare-classification", "requirement": "E00-REQ-12", "expected": "decoded", "observed": "122 images decoded and compared", "outcome": "passed"},
        {"id": "perf-no_display", "requirement": "E00-REQ-13", "expected": "30 runs", "observed": dict(st), "outcome": "passed"},
        {"id": "perf-no_gpu_driver", "requirement": "E00-REQ-13", "expected": "30 runs", "observed": dict(st), "outcome": "passed"},
    ]
    if os_name == "macos":
        cases.append({
            "id": "no-dri-open",
            "requirement": "E00-REQ-10",
            "expected": "no /dev/dri",
            "observed": "macOS has no /dev/dri",
            "outcome": "not_applicable",
        })
    pad_cases(cases, os_name, "png")
    return {
        "schema": 1,
        "check": "png",
        "outcome": common.overall(cases),
        "revision": revision,
        "platform": platform_for(os_name),
        "cases": cases,
        "configurations": configs,
    }


def make_all_reports(os_name="linux", revision=REV_A, *, smoke_baseline=False, macos_window_limit=False):
    plat = platform_for(os_name)
    h1 = "1" * 64
    h2 = "2" * 64
    toolchain = {
        "schema": 1,
        "check": "toolchain",
        "outcome": "passed",
        "revision": revision,
        "platform": plat,
        "compiler": {"version": "0.0.30", "archive_sha256": h1, "blood_sha256": h2},
        "runs": [
            {"build_ms": 1000, "binary_sha256": h1, "output_sha256": h2},
            {"build_ms": 500, "binary_sha256": h1, "output_sha256": h2},
        ],
        "output": pr.EXPECTED_TOOLCHAIN_OUTPUT,
        "identical": True,
    }
    depgraph = {
        "schema": 1,
        "check": "depgraph",
        "outcome": "passed",
        "revision": revision,
        "platform": plat,
        "cases": pad_cases(
            [{"id": "graph-engine", "requirement": "E00-REQ-04", "expected": "clean", "observed": [], "outcome": "passed"}],
            os_name,
            "depgraph",
        ),
    }
    pattern = {
        "schema": 1,
        "check": "pattern",
        "outcome": "passed",
        "revision": revision,
        "platform": plat,
        "cases": [
            {"id": "dump-pattern-headless", "requirement": "E00-REQ-03", "expected": "2x2", "observed": "2x2", "exit_status": 0, "outcome": "passed"},
            {"id": "dump-pattern-desktop", "requirement": "E00-REQ-03", "expected": "2x2", "observed": "2x2", "exit_status": 0, "outcome": "passed"},
        ],
    }
    ipc_cases = [
        {"id": "granted_read", "requirement": "E00-REQ-14", "expected": "allowed", "observed": "allowed", "outcome": "passed", "privileged_effects": 0},
        {"id": "denied_secret", "requirement": "E00-REQ-15", "expected": "denied", "observed": "denied", "outcome": "passed", "privileged_effects": 0},
    ]
    if os_name == "macos":
        ipc_cases.append({
            "id": "sigkill_controller_hung",
            "requirement": "E00-REQ-16",
            "expected": "child gone",
            "observed": "not run: macOS has no parent-death signal",
            "outcome": "not_applicable",
            "privileged_effects": 0,
        })
    pad_cases(ipc_cases, os_name, "ipc")
    ipc = {
        "schema": 1,
        "check": "ipc",
        "outcome": common.overall(ipc_cases),
        "revision": revision,
        "platform": plat,
        "sandbox": "required (S7): synthetic data only",
        "cases": ipc_cases,
    }
    sandbox_cases = [
        {"id": "read", "requirement": "E00-REQ-19", "expected": "allowed", "observed": "allowed", "mechanism": "Landlock" if os_name == "linux" else "Seatbelt", "errno": 0, "outcome": "passed"},
        {"id": "socket_inet", "requirement": "E00-REQ-19", "expected": "denied", "observed": "denied", "mechanism": "seccomp" if os_name == "linux" else "Seatbelt", "errno": 1, "outcome": "passed"},
        {"id": "passwd", "requirement": "E00-REQ-19", "expected": "denied", "observed": "denied", "mechanism": "Landlock" if os_name == "linux" else "Seatbelt", "errno": 13, "outcome": "passed"},
    ]
    if os_name == "macos":
        sandbox_cases.append({
            "id": "injection",
            "requirement": "E00-REQ-20",
            "expected": "Linux",
            "observed": "Linux strace only",
            "mechanism": "strace",
            "errno": None,
            "outcome": "not_applicable",
        })
    pad_cases(sandbox_cases, os_name, "sandbox")
    sandbox = {
        "schema": 1,
        "check": "sandbox",
        "outcome": common.overall(sandbox_cases),
        "revision": revision,
        "platform": plat,
        "active_layers": 31 if os_name == "linux" else 41,
        "landlock_abi": 4 if os_name == "linux" else None,
        "policy": {"core": 0, "nofile": 16},
        "verification": "verified",
        "cases": sandbox_cases,
    }
    window_cases = [
        {
            "id": "window_open",
            "requirement": "E00-REQ-05, E00-REQ-06",
            "expected": "ok",
            "observed": {
                "field_changed_pixels": 210,
                "field_changed_column_band_px": 12,
                "typed_ink_columns": 12,
                "resized_ink_columns": 12,
                "redrawn": True,
                "negative_control": {"caret_only": True},
            },
            "outcome": "passed",
        },
        {"id": "window_reopen", "requirement": "E00-REQ-05, E00-REQ-06", "expected": "ok", "observed": {"redrawn": True}, "outcome": "passed"},
        {"id": "typed_characters_differ", "requirement": "E00-REQ-05", "expected": "differ", "observed": {"differ": True}, "outcome": "passed"},
    ]
    if os_name == "macos" and macos_window_limit:
        window_cases.append({
            "id": "req06_no_window_server",
            "requirement": "E00-REQ-06",
            "expected": "exit 2",
            "observed": {"untested_reason": "macOS 15 runner always has a window-server session"},
            "outcome": "untested",
        })
    pad_cases(window_cases, os_name, "window")
    window = {
        "schema": 1,
        "check": "window",
        "outcome": common.overall(window_cases),
        "revision": revision,
        "platform": plat,
        "cases": window_cases,
    }
    frame = {
        "schema": 1,
        "check": "frame",
        "outcome": "passed",
        "revision": revision,
        "platform": plat,
        "cases": [
            {
                "id": "frame_scale1_open_pattern",
                "requirement": "E00-REQ-07, E00-REQ-09",
                "expected": "matches S2",
                "observed": {
                    "expected_rect": [16, 64, 448, 284],
                    "compared_pixels": 127232,
                    "mismatched_pixels": 0,
                    "max_diff": 0,
                    "tolerance": 0 if os_name == "linux" else 2,
                    "sha_matches": True,
                    "profile": "none" if os_name == "linux" else "display",
                    "screen": "out/screens/frame_scale1_open_pattern.png",
                },
                "outcome": "passed",
            },
            {
                "id": "frame_scale1_alpha_black",
                "requirement": "E00-REQ-09",
                "expected": "matches composite.json",
                "observed": {
                    "expected_rect": [16, 64, 448, 284],
                    "compared_pixels": 117384,
                    "mismatched_pixels": 0,
                    "max_diff": 0,
                    "tolerance": 0 if os_name == "linux" else 2,
                    "sha_matches": True,
                    "profile": "none" if os_name == "linux" else "display",
                    "screen": "out/screens/frame_scale1_alpha_black.png",
                },
                "outcome": "passed",
            },
        ],
    }
    pad_cases(frame["cases"], os_name, "frame")
    return {
        "toolchain": toolchain,
        "depgraph": depgraph,
        "pattern": pattern,
        "png": make_png_report(os_name, revision),
        "ipc": ipc,
        "sandbox": sandbox,
        "window": window,
        "frame": frame,
        "baseline": make_baseline_report(os_name, revision, smoke=smoke_baseline),
    }


def write_report_dir(directory, reports):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    for name, payload in reports.items():
        (directory / f"{name}.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


class PlatformReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="platform-report-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_all_green_builds_and_combines_with_full_evidence(self):
        self.assertEqual(FIXTURE_MIN_CASES, pr.MIN_CASES)
        write_report_dir(self.tmp / "linux", make_all_reports("linux", REV_A))
        write_report_dir(self.tmp / "macos", make_all_reports("macos", REV_A))

        linux_rep = pr.build_platform_report("linux", REV_A, self.tmp / "linux")
        macos_rep = pr.build_platform_report("macos", REV_A, self.tmp / "macos")
        self.assertEqual(linux_rep["outcome"], "passed")
        self.assertEqual(macos_rep["outcome"], "passed")
        self.assertEqual(linux_rep["checks"]["baseline"]["stats_verified"], True)
        self.assertEqual(linux_rep["checks"]["png"]["stats_verified"], True)

        # Evidence sections E00-REQ-30..34
        px = linux_rep["evidence"]["pixel_comparisons"]
        self.assertEqual(px["native_window"]["total_compared_pixels"], 244616)
        self.assertEqual(px["native_window"]["total_mismatched_pixels"], 0)
        self.assertTrue(px["native_window"]["all_pixel_cases_matched"])
        self.assertTrue(px["png"]["available"])

        access = linux_rep["evidence"]["access_decisions"]
        self.assertEqual(access["sandbox"]["summary"]["denied_expected"], 2)
        self.assertEqual(access["sandbox"]["summary"]["denied_observed"], 2)
        self.assertEqual(len(access["ipc"]["decisions"]), FIXTURE_MIN_CASES[("linux", "ipc")])

        base = linux_rep["evidence"]["baseline"]
        self.assertTrue(base["available"])
        self.assertTrue(base["stats_verified"])
        self.assertIn("not the OQ-1 reference device", base["reference_device_note"])
        self.assertEqual(base["metrics"]["startup_to_input"]["valid_runs"], 30)
        self.assertEqual(base["metrics"]["startup_to_input"]["excluded_runs"], 0)
        self.assertIsNotNone(base["metrics"]["startup_to_input"]["p95_startup_to_input_ms"])
        self.assertIsNotNone(base["metrics"]["desktop_memory_at_30s"]["median_combined_memory_bytes"])
        self.assertIsNotNone(base["metrics"]["png_cli_duration"]["p95_duration_ms"])
        self.assertIsNotNone(base["metrics"]["png_cli_peak_memory"]["p95_peak_rss_bytes"])

        # macOS not_applicable cases are recorded without failing the check
        self.assertEqual([c["id"] for c in macos_rep["checks"]["png"]["not_applicable_cases"]], ["no-dri-open"])
        self.assertEqual([c["id"] for c in macos_rep["checks"]["sandbox"]["not_applicable_cases"]], ["injection"])

        # Combine and check PR head metadata + Markdown summary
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
        rep["outcome"] = "passed"  # Tampered top-level while baseline is untested!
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
        for os_name, expected_min in (("linux", 76), ("macos", 38)):
            reports = make_all_reports(os_name, REV_A)
            reports["sandbox"]["cases"] = [reports["sandbox"]["cases"][0]]
            reports["sandbox"]["outcome"] = "passed"
            d = self.tmp / f"trunc_{os_name}"
            write_report_dir(d, reports)
            rep = pr.build_platform_report(os_name, REV_A, d)
            self.assertEqual(rep["outcome"], "failed")
            sb = rep["checks"]["sandbox"]
            self.assertEqual(sb["outcome"], "failed")
            self.assertEqual(sb["reason"], f"incomplete report: 1 cases, expected at least {expected_min}")
            self.assertTrue(any(fc["id"] == "sandbox-case-count" for fc in sb["failed_cases"]))
            self.assertFalse(rep["evidence"]["access_decisions"]["sandbox"]["available"])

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
        # Early-aborted failed report keeps its original failure reason.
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
        self.assertNotIn("incomplete report", sb["reason"])

        # Unexpected untested case with fewer cases than minimum stays untested with its own reason.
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
