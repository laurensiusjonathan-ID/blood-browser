"""Unit and integration tests for PR #9 review fixes (E00-S8 Decisions 1-7, 10)."""

import copy
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))

import baseline  # noqa: E402
import baseline_origin as bo  # noqa: E402
import baseline_runs as br  # noqa: E402
import baseline_stats as bs  # noqa: E402
import baseline_sys as bsys  # noqa: E402
import baseline_test_bins as bbins  # noqa: E402
import common  # noqa: E402
import frame_checks as fc  # noqa: E402
import test_baseline as tb  # noqa: E402

W, H = tb.W, tb.H
EXPECTED_BYTES = tb.EXPECTED_BYTES
EXPECTED_SHA = tb.EXPECTED_SHA


class FrameOriginTests(unittest.TestCase):
    def test_altered_pixel_verification_for_grab_and_png(self):
        alt_rgba = fc.expected_pattern_bytes(W, H, [bs.ALTERED_PIXEL])
        ref_rgba = EXPECTED_BYTES

        def to_rgb(rgba):
            out = bytearray()
            for i in range(0, len(rgba), 4):
                out.extend(rgba[i:i + 3])
            return bytes(out)

        ok, details = bs.verify_frame_origin_grab(to_rgb(alt_rgba), W, [0, 0, W, H], W, H, tol=0)
        self.assertTrue(ok, details)
        self.assertEqual(details["ref_diff_count"], 1)

        # Unchanged reference pattern (client ignored child frame) must fail.
        ok_ref, _ = bs.verify_frame_origin_grab(to_rgb(ref_rgba), W, [0, 0, W, H], W, H, tol=0)
        self.assertFalse(ok_ref)

        # Extra pixel changed must fail.
        extra = bytearray(alt_rgba)
        extra[(2 * W + 5) * 4] ^= 0xFF
        ok_extra, _ = bs.verify_frame_origin_grab(to_rgb(bytes(extra)), W, [0, 0, W, H], W, H, tol=0)
        self.assertFalse(ok_extra)

        # Wrong color at (3, 1) must fail.
        wrong_col = bytearray(ref_rgba)
        at = (1 * W + 3) * 4
        wrong_col[at:at + 4] = bytes((0, 255, 0, 255))
        ok_wrong, _ = bs.verify_frame_origin_grab(to_rgb(bytes(wrong_col)), W, [0, 0, W, H], W, H, tol=0)
        self.assertFalse(ok_wrong)

        # PNG RGBA check: exact altered passes; reference, extra diff, wrong color all fail.
        self.assertTrue(bs.verify_frame_origin_png_bytes(alt_rgba, W, H)[0])
        self.assertFalse(bs.verify_frame_origin_png_bytes(ref_rgba, W, H)[0])
        self.assertFalse(bs.verify_frame_origin_png_bytes(bytes(extra), W, H)[0])
        self.assertFalse(bs.verify_frame_origin_png_bytes(bytes(wrong_col), W, H)[0])

    def test_failed_or_missing_frame_origin_blocks_complete_report(self):
        report = tb._build_complete_report(n=30)
        self.assertEqual(bs.verify_report_stats(report), [])
        for bad_cases in (
            [{"id": "frame-origin-desktop", "outcome": "failed"}, {"id": "frame-origin-png", "outcome": "passed"}],
            [{"id": "frame-origin-desktop", "outcome": "passed"}, {"id": "frame-origin-png", "outcome": "failed"}],
            [],
        ):
            bad = copy.deepcopy(report)
            bad["cases"] = bad_cases
            problems = bs.verify_report_stats(bad)
            self.assertTrue(any("frame-origin" in p for p in problems), problems)


class DesktopLeftoverAndCacheTests(unittest.TestCase):
    def _mock_desktop_run(self, live_vals, run_memory=False):
        ready = {
            "event": "ready", "t_ms": 1, "ready_us": 1000, "sandbox_us": 10, "window_us": 900,
            "render_us": 40, "present_us": 45, "w": 480, "h": 360, "width": W, "height": H,
            "rect": [16, 60, 448, 284], "field_pt": [16, 16, 448, 32], "scale_milli": 1000,
            "titlebar_milli": 0, "focused": True, "frame_sha": EXPECTED_SHA,
            "sandbox": "verified", "sandbox_os": 1, "sandbox_layers": 31, "sandbox_abi": 4,
            "renderer_pid": 4321,
        }
        first_char = {"event": "first_char", "t_ms": 2, "t_us": 2000, "input_us": 100, "len": 1}

        class FakeApp:
            def __init__(self, argv, env):
                self.proc = SimpleNamespace(pid=999_999, poll=lambda: None)
                self.mark = "m"
                self.lines = []
                self.err_lines = []

            def next_event(self, name, timeout=15.0, predicate=None):
                return dict(ready) if name == "ready" else (dict(first_char) if name == "first_char" else None)

            def finish(self, timeout=10.0, typed=""):
                return 0, True, True

            def kill(self):
                pass

        fake_x11 = SimpleNamespace(
            wait_for_window=lambda pid, timeout=10.0: 77,
            type_key=lambda ch: None,
            screen_size=lambda: (1280, 800),
            grab_rgb=lambda *a: b"\x00" * (W * H * 3),
        )
        fake_conn = SimpleNamespace(move_window=lambda *a: None, focus_window=lambda *a: None, send_wm_delete=lambda *a: None)
        bins = {"desktop": Path("/tmp/fake-desktop"), "renderer": Path("/tmp/fake-renderer")}
        stopped = []
        scan = {"n": 0}

        def fake_live(_paths):
            val = live_vals[min(scan["n"], len(live_vals) - 1)]
            scan["n"] += 1
            return val

        mem_result = {
            "memory_method": "linux_proc_smaps_rollup_pss_sum",
            "combined_memory_bytes": 100_000, "combined_pss_bytes": 100_000, "combined_rss_bytes": 120_000,
            "process_count": 2, "all_processes_measured": True, "renderer_in_memory_sum": True, "processes": [],
        }
        with mock.patch.object(br, "BaselineApp", FakeApp), \
                mock.patch.dict(sys.modules, {"x11": fake_x11}), \
                mock.patch.object(br, "_grab_and_compare_desktop", return_value=(True, 0, True, "none")), \
                mock.patch.object(bsys, "verify_desktop_renderer_external",
                                  return_value={"verified": True, "child_of_desktop": True, "reasons": []}), \
                mock.patch.object(bsys, "discover_run_pids", return_value=([], set())), \
                mock.patch.object(bsys, "live_processes_of", side_effect=fake_live), \
                mock.patch.object(bsys, "stop_processes_of", side_effect=lambda p, **k: stopped.append(p) or []), \
                mock.patch.object(bsys, "snapshot_tree_cpu", return_value=(0.1, "m")), \
                mock.patch.object(bsys, "measure_tree_memory", return_value=mem_result):
            if run_memory:
                sample = br.run_desktop_memory_once(0, bins, "linux", fake_conn, 0, ROOT / "out", {}, {"size": None, "scale_milli": 1000, "titlebar_milli": 0})
            else:
                sample = br.run_desktop_startup_once(0, bins, "linux", fake_conn, ROOT / "out", {}, {"size": None, "scale_milli": 1000, "titlebar_milli": 0})
        return sample, stopped

    def test_desktop_startup_and_memory_reject_leftover_or_ps_failure(self):
        # live_vals = [before-scan, after-scan]; leftover checks see only new pids.
        for run_memory in (False, True):
            for live_vals, want_ok, want_stop in (
                ([[], []], True, False),            # clean run
                ([[], [5555]], False, True),        # leftover appeared during the run
                ([[5555], [5555]], True, False),    # pid predates the run: foreign session, ignored
                ([None, [5555]], False, False),     # before-scan failed: invalid, nothing killed
                ([[], None], False, False),         # after-scan failed: invalid, nothing killed
            ):
                with self.subTest(memory=run_memory, live_vals=live_vals):
                    sample, stopped = self._mock_desktop_run(live_vals, run_memory=run_memory)
                    self.assertEqual(sample["no_leftover_processes"], want_ok)
                    self.assertEqual(bool(stopped), want_stop)
                    if want_stop:
                        self.assertEqual(stopped, [Path("/tmp/fake-renderer")])

    def test_stop_processes_of_only_kills_exact_renderer_path(self):
        source = shutil.which("sleep")
        if not source:
            self.skipTest("no sleep binary")
        with tempfile.TemporaryDirectory(prefix="baseline-stop-") as tmp:
            target = Path(tmp) / "target-renderer"
            other = Path(tmp) / "target-renderer-other"
            for exe in (target, other):
                shutil.copyfile(source, exe)
                exe.chmod(0o755)
            p_target = subprocess.Popen([str(target), "30"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            p_other = subprocess.Popen([str(other), "30"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                time.sleep(0.15)
                killed = bsys.stop_processes_of(target)
                self.assertIn(p_target.pid, killed)
                self.assertNotIn(p_other.pid, killed)
                p_target.wait(timeout=5)
                self.assertIsNone(p_other.poll(), "unrelated process must not be killed")
            finally:
                for p in (p_target, p_other):
                    if p.poll() is None:
                        p.kill()
                        p.wait()

    def test_desktop_private_cache_env_and_accurate_cache_state(self):
        with tempfile.TemporaryDirectory(prefix="baseline-cache-test-") as tmp:
            env = br._desktop_env("linux", tmp)
            self.assertEqual(env["XDG_CACHE_HOME"], tmp)
            self.assertEqual(env["MESA_SHADER_CACHE_DIR"], str(Path(tmp) / "mesa_shader_cache"))
            self.assertTrue(Path(env["MESA_SHADER_CACHE_DIR"]).is_dir())

        for os_key, mode, expect_substr in (
            ("linux", "desktop", "MESA_SHADER_CACHE_DIR"),
            ("macos", "desktop", "Metal"),
            ("linux", "png", "PNG mode"),
        ):
            host = {
                "os": os_key, "os_version": "1", "arch": "x86_64", "cpu": "c", "memory_bytes": 1,
                "revision": "0" * 40, "git_dirty": False, "device_class": "d", "device_note": "n",
                "frame_kind": "f", "thresholds": "t",
            }
            cfg = baseline._make_config(host, mode, (W, H), 1000, settle_s=30)
            text = json.dumps(cfg["cache_state"])
            self.assertIn(expect_substr, text)
            self.assertNotIn("no browser profile or disk cache", text)


class OverridesAndIntegrityTests(unittest.TestCase):
    def test_overrides_and_single_mode_never_complete_or_passed(self):
        # Test verify_report_stats catches overrides and single mode claiming complete/passed.
        for label, patch in (
            ("renderer_override", {"overrides": ["--renderer"], "modes": ["desktop", "png"]}),
            ("desktop_override", {"overrides": ["--desktop-bin"], "modes": ["desktop", "png"]}),
            ("headless_override", {"overrides": ["--headless-bin"], "modes": ["desktop", "png"]}),
            ("single_mode_png", {"overrides": [], "modes": ["png"]}),
        ):
            with self.subTest(label=label):
                bad = tb._build_complete_report(n=30)
                bad["requested"].update(patch)
                problems = bs.verify_report_stats(bad)
                self.assertTrue(any("overrides or missing mode" in p for p in problems), problems)

        # Real run_baseline at --runs 30 --settle 30 with --renderer override -> never complete/passed, exit 3.
        canned = {
            "png_duration": [tb._valid_sample("png_duration", attempt=i) for i in range(30)],
            "png_memory": [tb._valid_sample("png_memory", attempt=i) for i in range(30)],
        }
        fake_bins = {"renderer": Path("/tmp/r"), "altered": Path("/tmp/a"), "headless": Path("/tmp/h")}
        fake_origin = {"id": "frame-origin-png", "requirement": "E00-REQ-22", "expected": "ok", "observed": {}, "outcome": "passed"}
        fake_host = {
            "os": "linux", "os_version": "u", "arch": "x86_64", "cpu": "c", "memory_bytes": 1,
            "revision": "0" * 40, "git_dirty": False, "pin_valid": True, "pin_version": "0.0.30",
            "baseline_eligible": True, "device_class": "d", "device_note": "n", "frame_kind": "f", "thresholds": "t",
        }
        with tempfile.TemporaryDirectory(prefix="baseline-ovr-") as tmp:
            with mock.patch.object(common, "os_key", return_value="linux"), \
                    mock.patch.object(common, "platform_info", return_value={"os": "linux", "arch": "x86_64", "os_version": "6.8"}), \
                    mock.patch.object(bsys, "collect_host_info", return_value=fake_host), \
                    mock.patch.object(baseline, "build_binaries", return_value=fake_bins), \
                    mock.patch.object(bo, "run_frame_origin_png", return_value=fake_origin), \
                    mock.patch.object(bsys, "audit_png_linux", return_value={"available": True, "verified": True, "reasons": []}), \
                    mock.patch.object(br, "run_series", side_effect=lambda kind, *a, **k: canned[kind]), \
                    mock.patch.object(baseline.png_probe, "memory_method_name", return_value="gnu_time_%M"), \
                    mock.patch.object(baseline.png_probe, "measure_floor", return_value=1024), \
                    mock.patch("builtins.print"):
                code = baseline.run_baseline(SimpleNamespace(
                    modes="png", runs=30, settle=30, out=tmp,
                    renderer="/tmp/r", desktop_bin=None, headless_bin=None,
                ))
            self.assertEqual(code, 3)
            report = json.loads((Path(tmp) / "baseline.json").read_text())
            self.assertEqual(report["baseline_status"], "incomplete")
            self.assertEqual(report["outcome"], "untested")
            by_id = {c["id"]: c for c in report["cases"]}
            self.assertEqual(by_id["baseline-configuration-scope"]["outcome"], "untested")
            self.assertEqual(bs.verify_report_stats(report), [])
            self.assertIn("desktop_memory_limit", report["methods"])

    def test_slowest_replaced_by_fastest_and_20_extra_excluded_detected(self):
        # 1. Replace slowest sample (attempt 29) with a copy of the fastest (attempt 0) and recompute stats.
        report = tb._build_complete_report(n=30)
        ds = report["groups"]["linux_desktop"]["raw_samples"]["startup"]
        ds[29] = copy.deepcopy(ds[0])  # duplicate attempt 0!
        report["groups"]["linux_desktop"]["statistics"]["startup"] = bs.summarize_series(
            ds, "desktop_startup", "linux", EXPECTED_SHA, (W, H)
        )
        problems = bs.verify_report_stats(report)
        self.assertTrue(any("attempt sequence" in p for p in problems), problems)

        # 2. 20 extra excluded attempts (attempts 0..49 in order, stats recomputed accurately).
        report2 = tb._build_complete_report(n=30)
        pd = report2["groups"]["linux_png"]["raw_samples"]["duration"]
        for i in range(30, 50):
            pd.append(tb._valid_sample(
                "png_duration", attempt=i, pixels_matched=False, mismatched_pixels=1,
                valid=False, invalid_reasons=["pixel_mismatch"],
            ))
        report2["groups"]["linux_png"]["statistics"]["duration"] = bs.summarize_series(
            pd, "png_duration", "linux", EXPECTED_SHA, (W, H)
        )
        problems2 = bs.verify_report_stats(report2)
        self.assertTrue(any("exceeds MAX_REPLACEMENTS" in p for p in problems2), problems2)

    def test_threat_model_states_memory_sum_limit(self):
        text = (ROOT / "browser" / "sandbox" / "THREAT_MODEL.md").read_text()
        self.assertIn("detaches", text)
        self.assertIn("process group", text)
        self.assertIn("clears its environment", text)


class PartialSamplesAndTccTests(unittest.TestCase):
    @staticmethod
    def _fake_host(os_key):
        return {
            "os": os_key, "os_version": "test", "arch": "x86_64" if os_key == "linux" else "arm64",
            "cpu": "c", "memory_bytes": 1, "revision": "0" * 40, "git_dirty": False,
            "pin_valid": True, "pin_version": "0.0.30", "baseline_eligible": True,
            "device_class": "d", "device_note": "n", "frame_kind": "f", "thresholds": "t",
        }

    def test_exception_in_desktop_memory_preserves_startup_samples(self):
        fake_bins = {"renderer": Path("/tmp/r"), "altered": Path("/tmp/a"), "desktop": Path("/tmp/d")}
        fake_origin = {"id": "frame-origin-desktop", "requirement": "E00-REQ-22", "expected": "ok", "observed": {}, "outcome": "passed"}
        fake_x11 = SimpleNamespace(X11=lambda: SimpleNamespace(close=lambda: None))
        with tempfile.TemporaryDirectory(prefix="baseline-exc-desk-") as tmp:
            with mock.patch.object(common, "os_key", return_value="linux"), \
                    mock.patch.object(common, "platform_info", return_value={"os": "linux", "arch": "x86_64", "os_version": "6.8"}), \
                    mock.patch.dict(os.environ, {baseline.XVFB_GUARD: "1"}), \
                    mock.patch.dict(sys.modules, {"x11": fake_x11}), \
                    mock.patch.object(baseline.fp, "set_linux_scale"), \
                    mock.patch.object(bsys, "collect_host_info", return_value=self._fake_host("linux")), \
                    mock.patch.object(baseline, "build_binaries", return_value=fake_bins), \
                    mock.patch.object(bo, "run_frame_origin_desktop", return_value=fake_origin), \
                    mock.patch.object(br, "run_desktop_startup_once",
                                      side_effect=lambda i, *a, **k: tb._valid_sample("desktop_startup", attempt=i)), \
                    mock.patch.object(br, "run_desktop_memory_once", side_effect=RuntimeError("x11 boom")), \
                    mock.patch("builtins.print"):
                code = baseline.run_baseline(SimpleNamespace(
                    modes="desktop", runs=3, settle=2, out=tmp,
                    renderer=None, desktop_bin=None, headless_bin=None,
                ))
            self.assertEqual(code, 1)
            raw = json.loads((Path(tmp) / "baseline_raw.json").read_text())
            rep = json.loads((Path(tmp) / "baseline.json").read_text())
            self.assertEqual(len(raw["groups"]["linux_desktop"]["raw_samples"]["startup"]), 3)
            self.assertEqual(len(rep["groups"]["linux_desktop"]["raw_samples"]["startup"]), 3)
            self.assertEqual(rep["groups"]["linux_desktop"]["status"], "incomplete")
            self.assertEqual(rep["outcome"], "failed")
            self.assertEqual(rep["baseline_status"], "failed")
            self.assertEqual(bs.verify_report_stats(rep), [])

    def test_exception_in_png_memory_preserves_duration_samples(self):
        fake_bins = {"renderer": Path("/tmp/r"), "altered": Path("/tmp/a"), "headless": Path("/tmp/h")}
        fake_origin = {"id": "frame-origin-png", "requirement": "E00-REQ-22", "expected": "ok", "observed": {}, "outcome": "passed"}

        def fake_png(i, *a, memory=False, **k):
            if memory:
                raise RuntimeError("time boom")
            return tb._valid_sample("png_duration", attempt=i)

        with tempfile.TemporaryDirectory(prefix="baseline-exc-png-") as tmp:
            with mock.patch.object(common, "os_key", return_value="linux"), \
                    mock.patch.object(common, "platform_info", return_value={"os": "linux", "arch": "x86_64", "os_version": "6.8"}), \
                    mock.patch.object(bsys, "collect_host_info", return_value=self._fake_host("linux")), \
                    mock.patch.object(baseline, "build_binaries", return_value=fake_bins), \
                    mock.patch.object(bo, "run_frame_origin_png", return_value=fake_origin), \
                    mock.patch.object(bsys, "audit_png_linux", return_value={"available": True, "verified": True, "reasons": []}), \
                    mock.patch.object(br, "run_png_once", side_effect=fake_png), \
                    mock.patch.object(baseline.png_probe, "memory_method_name", return_value="gnu_time_%M"), \
                    mock.patch.object(baseline.png_probe, "measure_floor", return_value=1024), \
                    mock.patch("builtins.print"):
                code = baseline.run_baseline(SimpleNamespace(
                    modes="png", runs=3, settle=2, out=tmp,
                    renderer=None, desktop_bin=None, headless_bin=None,
                ))
            self.assertEqual(code, 1)
            raw = json.loads((Path(tmp) / "baseline_raw.json").read_text())
            rep = json.loads((Path(tmp) / "baseline.json").read_text())
            self.assertEqual(len(raw["groups"]["linux_png"]["raw_samples"]["duration"]), 3)
            self.assertEqual(len(rep["groups"]["linux_png"]["raw_samples"]["duration"]), 3)
            self.assertEqual(rep["groups"]["linux_png"]["status"], "incomplete")
            self.assertEqual(rep["outcome"], "failed")
            self.assertEqual(rep["baseline_status"], "failed")
            self.assertEqual(bs.verify_report_stats(rep), [])

    def test_tcc_denial_before_first_sample_exits_3_with_no_empty_group(self):
        fake_bins = {"renderer": Path("/tmp/r"), "altered": Path("/tmp/a"), "desktop": Path("/tmp/d")}
        with tempfile.TemporaryDirectory(prefix="baseline-tcc0-") as tmp:
            with mock.patch.object(common, "os_key", return_value="macos"), \
                    mock.patch.object(common, "platform_info", return_value={"os": "darwin", "arch": "arm64", "os_version": "15.0"}), \
                    mock.patch.object(bsys, "collect_host_info", return_value=self._fake_host("macos")), \
                    mock.patch.object(baseline, "build_binaries", return_value=fake_bins), \
                    mock.patch.object(bo, "run_frame_origin_desktop", side_effect=br.TccBlocked("tcc_screen_recording: denied")), \
                    mock.patch("builtins.print"):
                code = baseline.run_baseline(SimpleNamespace(
                    modes="desktop", runs=3, settle=2, out=tmp,
                    renderer=None, desktop_bin=None, headless_bin=None,
                ))
            self.assertEqual(code, 3)
            raw = json.loads((Path(tmp) / "baseline_raw.json").read_text())
            rep = json.loads((Path(tmp) / "baseline.json").read_text())
            self.assertEqual(raw["groups"], {})
            self.assertEqual(rep["groups"], {})
            self.assertEqual(rep["outcome"], "untested")
            self.assertEqual(rep["baseline_status"], "incomplete")
            self.assertEqual(bs.verify_report_stats(rep), [])

    def test_tcc_denial_after_samples_preserves_samples_and_exits_3(self):
        fake_bins = {"renderer": Path("/tmp/r"), "altered": Path("/tmp/a"), "desktop": Path("/tmp/d")}
        fake_origin = {"id": "frame-origin-desktop", "requirement": "E00-REQ-22", "expected": "ok", "observed": {}, "outcome": "passed"}

        def startup_then_tcc(i, *a, **k):
            if i == 2:
                raise br.TccBlocked("tcc_accessibility: denied")
            return tb._valid_sample("desktop_startup", os_key="macos", attempt=i)

        with tempfile.TemporaryDirectory(prefix="baseline-tcc2-") as tmp:
            with mock.patch.object(common, "os_key", return_value="macos"), \
                    mock.patch.object(common, "platform_info", return_value={"os": "darwin", "arch": "arm64", "os_version": "15.0"}), \
                    mock.patch.object(bsys, "collect_host_info", return_value=self._fake_host("macos")), \
                    mock.patch.object(baseline, "build_binaries", return_value=fake_bins), \
                    mock.patch.object(bo, "run_frame_origin_desktop", return_value=fake_origin), \
                    mock.patch.object(br, "run_desktop_startup_once", side_effect=startup_then_tcc), \
                    mock.patch("builtins.print"):
                code = baseline.run_baseline(SimpleNamespace(
                    modes="desktop", runs=3, settle=2, out=tmp,
                    renderer=None, desktop_bin=None, headless_bin=None,
                ))
            self.assertEqual(code, 3)
            raw = json.loads((Path(tmp) / "baseline_raw.json").read_text())
            rep = json.loads((Path(tmp) / "baseline.json").read_text())
            self.assertEqual(len(raw["groups"]["macos_desktop"]["raw_samples"]["startup"]), 2)
            self.assertEqual(len(rep["groups"]["macos_desktop"]["raw_samples"]["startup"]), 2)
            self.assertEqual(rep["groups"]["macos_desktop"]["status"], "incomplete")
            self.assertEqual(rep["outcome"], "untested")
            self.assertEqual(rep["baseline_status"], "incomplete")
            self.assertEqual(bs.verify_report_stats(rep), [])

    def test_tcc_denial_after_complete_startup_keeps_startup_passed(self):
        fake_bins = {"renderer": Path("/tmp/r"), "altered": Path("/tmp/a"), "desktop": Path("/tmp/d")}
        fake_origin = {"id": "frame-origin-desktop", "requirement": "E00-REQ-22", "expected": "ok", "observed": {}, "outcome": "passed"}

        def memory_tcc(i, *a, **k):
            raise br.TccBlocked("tcc_screen_recording: denied")

        with tempfile.TemporaryDirectory(prefix="baseline-tcc-pass-") as tmp:
            with mock.patch.object(common, "os_key", return_value="macos"), \
                    mock.patch.object(common, "platform_info", return_value={"os": "darwin", "arch": "arm64", "os_version": "15.0"}), \
                    mock.patch.object(bsys, "collect_host_info", return_value=self._fake_host("macos")), \
                    mock.patch.object(baseline, "build_binaries", return_value=fake_bins), \
                    mock.patch.object(bo, "run_frame_origin_desktop", return_value=fake_origin), \
                    mock.patch.object(br, "run_desktop_startup_once",
                                      side_effect=lambda i, *a, **k: tb._valid_sample("desktop_startup", os_key="macos", attempt=i)), \
                    mock.patch.object(br, "run_desktop_memory_once", side_effect=memory_tcc), \
                    mock.patch("builtins.print"):
                code = baseline.run_baseline(SimpleNamespace(
                    modes="desktop", runs=3, settle=2, out=tmp,
                    renderer=None, desktop_bin=None, headless_bin=None,
                ))
            self.assertEqual(code, 3)
            rep = json.loads((Path(tmp) / "baseline.json").read_text())
            by_id = {c["id"]: c for c in rep["cases"]}
            self.assertEqual(by_id["frame-origin-desktop"]["outcome"], "passed")
            self.assertEqual(by_id["desktop-startup"]["outcome"], "passed")
            self.assertEqual(by_id["desktop-memory"]["outcome"], "untested")
            self.assertIn("untested_reason", by_id["desktop-memory"]["observed"])
            self.assertEqual(rep["outcome"], "untested")
            self.assertEqual(rep["baseline_status"], "incomplete")
            self.assertEqual(bs.verify_report_stats(rep), [])

    def test_tcc_denial_after_invalid_memory_reports_failed_exit_1(self):
        fake_bins = {"renderer": Path("/tmp/r"), "altered": Path("/tmp/a"), "desktop": Path("/tmp/d")}
        fake_origin = {"id": "frame-origin-desktop", "requirement": "E00-REQ-22", "expected": "ok", "observed": {}, "outcome": "passed"}

        def memory_mix(i, *a, **k):
            if i == 0:
                return tb._valid_sample(
                    "desktop_memory", os_key="macos", attempt=0,
                    pixels_matched=False, mismatched_pixels=1,
                    valid=False, invalid_reasons=["pixel_mismatch"],
                )
            raise br.TccBlocked("tcc_accessibility: denied")

        with tempfile.TemporaryDirectory(prefix="baseline-tcc-bad-") as tmp:
            with mock.patch.object(common, "os_key", return_value="macos"), \
                    mock.patch.object(common, "platform_info", return_value={"os": "darwin", "arch": "arm64", "os_version": "15.0"}), \
                    mock.patch.object(bsys, "collect_host_info", return_value=self._fake_host("macos")), \
                    mock.patch.object(baseline, "build_binaries", return_value=fake_bins), \
                    mock.patch.object(bo, "run_frame_origin_desktop", return_value=fake_origin), \
                    mock.patch.object(br, "run_desktop_startup_once",
                                      side_effect=lambda i, *a, **k: tb._valid_sample("desktop_startup", os_key="macos", attempt=i)), \
                    mock.patch.object(br, "run_desktop_memory_once", side_effect=memory_mix), \
                    mock.patch("builtins.print"):
                code = baseline.run_baseline(SimpleNamespace(
                    modes="desktop", runs=3, settle=2, out=tmp,
                    renderer=None, desktop_bin=None, headless_bin=None,
                ))
            self.assertEqual(code, 1)
            rep = json.loads((Path(tmp) / "baseline.json").read_text())
            by_id = {c["id"]: c for c in rep["cases"]}
            self.assertEqual(by_id["desktop-startup"]["outcome"], "passed")
            self.assertEqual(by_id["desktop-memory"]["outcome"], "failed")
            self.assertNotIn("untested_reason", by_id["desktop-memory"]["observed"])
            self.assertEqual(rep["outcome"], "failed")
            self.assertEqual(rep["baseline_status"], "failed")
            self.assertEqual(bs.verify_report_stats(rep), [])


class PngAuditAvailabilityTests(unittest.TestCase):
    @staticmethod
    def _fake_host():
        return PartialSamplesAndTccTests._fake_host("linux")

    def test_missing_strace_skips_png_series_and_exits_3_with_nothing_failed(self):
        fake_bins = {"renderer": Path("/tmp/r"), "altered": Path("/tmp/a"),
                     "desktop": Path("/tmp/d"), "headless": Path("/tmp/h")}
        fake_d_origin = {"id": "frame-origin-desktop", "requirement": "E00-REQ-22", "expected": "ok", "observed": {}, "outcome": "passed"}
        fake_p_origin = {"id": "frame-origin-png", "requirement": "E00-REQ-22", "expected": "ok", "observed": {}, "outcome": "passed"}
        fake_x11 = SimpleNamespace(X11=lambda: SimpleNamespace(close=lambda: None))
        png_called = []

        with tempfile.TemporaryDirectory(prefix="baseline-nostrace-") as tmp:
            with mock.patch.object(common, "os_key", return_value="linux"), \
                    mock.patch.object(common, "platform_info", return_value={"os": "linux", "arch": "x86_64", "os_version": "6.8"}), \
                    mock.patch.dict(os.environ, {baseline.XVFB_GUARD: "1"}), \
                    mock.patch.dict(sys.modules, {"x11": fake_x11}), \
                    mock.patch.object(baseline.fp, "set_linux_scale"), \
                    mock.patch.object(bsys, "collect_host_info", return_value=self._fake_host()), \
                    mock.patch.object(baseline, "build_binaries", return_value=fake_bins), \
                    mock.patch.object(bo, "run_frame_origin_desktop", return_value=fake_d_origin), \
                    mock.patch.object(bo, "run_frame_origin_png", return_value=fake_p_origin), \
                    mock.patch.object(br, "run_desktop_startup_once",
                                      side_effect=lambda i, *a, **k: tb._valid_sample("desktop_startup", attempt=i)), \
                    mock.patch.object(br, "run_desktop_memory_once",
                                      side_effect=lambda i, *a, **k: tb._valid_sample("desktop_memory", attempt=i)), \
                    mock.patch.object(bsys, "audit_png_linux",
                                      return_value={"available": False, "verified": None, "reasons": ["strace_missing"]}), \
                    mock.patch.object(br, "run_png_once", side_effect=lambda *a, **k: png_called.append(1)), \
                    mock.patch("builtins.print"):
                code = baseline.run_baseline(SimpleNamespace(
                    modes="desktop,png", runs=3, settle=2, out=tmp,
                    renderer=None, desktop_bin=None, headless_bin=None,
                ))
            self.assertEqual(code, 3)
            self.assertEqual(png_called, [], "PNG series must not run when strace is missing")
            rep = json.loads((Path(tmp) / "baseline.json").read_text())
            self.assertEqual(rep["replacements"]["used"], 0)
            self.assertEqual(rep["outcome"], "untested")
            self.assertEqual(rep["baseline_status"], "incomplete")
            self.assertEqual(rep["groups"]["linux_png"]["status"], "incomplete")
            self.assertEqual(rep["groups"]["linux_png"]["raw_samples"], {"duration": [], "memory": []})
            by_id = {c["id"]: c for c in rep["cases"]}
            self.assertEqual(by_id["png-duration"]["outcome"], "untested")
            self.assertEqual(by_id["png-memory"]["outcome"], "untested")
            self.assertEqual(by_id["frame-hash-match"]["outcome"], "untested")
            self.assertEqual(by_id["stats-integrity"]["outcome"], "passed")
            self.assertFalse(any(c["outcome"] == "failed" for c in rep["cases"]), rep["cases"])
            self.assertEqual(bs.verify_report_stats(rep), [])

    def test_real_png_audit_failure_still_fails_with_exit_1(self):
        fake_bins = {"renderer": Path("/tmp/r"), "altered": Path("/tmp/a"), "headless": Path("/tmp/h")}
        fake_p_origin = {"id": "frame-origin-png", "requirement": "E00-REQ-22", "expected": "ok", "observed": {}, "outcome": "passed"}
        bad_audit = {"available": True, "verified": False, "reasons": ["external_seccomp_missing"]}

        def fake_png(i, *a, memory=False, **k):
            kind = "png_memory" if memory else "png_duration"
            return tb._valid_sample(kind, attempt=i, external_sandbox=dict(bad_audit))

        with tempfile.TemporaryDirectory(prefix="baseline-badaudit-") as tmp:
            with mock.patch.object(common, "os_key", return_value="linux"), \
                    mock.patch.object(common, "platform_info", return_value={"os": "linux", "arch": "x86_64", "os_version": "6.8"}), \
                    mock.patch.object(bsys, "collect_host_info", return_value=self._fake_host()), \
                    mock.patch.object(baseline, "build_binaries", return_value=fake_bins), \
                    mock.patch.object(bo, "run_frame_origin_png", return_value=fake_p_origin), \
                    mock.patch.object(bsys, "audit_png_linux", return_value=bad_audit), \
                    mock.patch.object(br, "run_png_once", side_effect=fake_png), \
                    mock.patch.object(baseline.png_probe, "memory_method_name", return_value="gnu_time_%M"), \
                    mock.patch.object(baseline.png_probe, "measure_floor", return_value=1024), \
                    mock.patch("builtins.print"):
                code = baseline.run_baseline(SimpleNamespace(
                    modes="png", runs=3, settle=2, out=tmp,
                    renderer=None, desktop_bin=None, headless_bin=None,
                ))
            self.assertEqual(code, 1)
            rep = json.loads((Path(tmp) / "baseline.json").read_text())
            self.assertEqual(rep["outcome"], "failed")
            self.assertEqual(rep["baseline_status"], "failed")
            by_id = {c["id"]: c for c in rep["cases"]}
            self.assertEqual(by_id["png-duration"]["outcome"], "failed")
            self.assertEqual(by_id["png-memory"]["outcome"], "failed")
            self.assertEqual(by_id["frame-hash-match"]["outcome"], "failed")


class CpuSnapshotValidationTests(unittest.TestCase):
    STAT_LINE = "100 (app) S 1 100 100 0 -1 0 0 0 0 0 50 25 10 5 20 0 1 0 0"

    def test_snapshot_tree_cpu_empty_query_failure_unreadable_live_and_gone_process(self):
        # Empty process list -> None on both OSes.
        for os_key in ("linux", "macos"):
            with mock.patch.object(bsys, "discover_run_pids", return_value=([], set())):
                val, _ = bsys.snapshot_tree_cpu(100, None, os_key)
                self.assertIsNone(val, f"{os_key} empty pid list must return None")

        # macOS ps query failure or unparseable output -> None.
        for ret in ((1, ""), (-1, ""), (0, "100 garbage\n")):
            with mock.patch.object(bsys, "discover_run_pids", return_value=([100], set())), \
                    mock.patch.object(bsys, "_run_text", return_value=ret):
                val, _ = bsys.snapshot_tree_cpu(100, None, "macos")
                self.assertIsNone(val, f"macos ps {ret!r} must return None")

        # Live process unreadable -> None (Linux & macOS).
        with mock.patch.object(bsys, "discover_run_pids", return_value=([100, 200], {200})), \
                mock.patch.object(bsys, "_read_text", side_effect=lambda p: self.STAT_LINE if "/100/" in p else None), \
                mock.patch.object(bsys, "_pid_alive", return_value=True):
            val, _ = bsys.snapshot_tree_cpu(100, None, "linux")
            self.assertIsNone(val)

        with mock.patch.object(bsys, "discover_run_pids", return_value=([100, 200], {200})), \
                mock.patch.object(bsys, "_run_text", return_value=(0, "100 0:01.00\n")), \
                mock.patch.object(bsys, "_pid_alive", return_value=True):
            val, _ = bsys.snapshot_tree_cpu(100, None, "macos")
            self.assertIsNone(val)

        # Process that has just ended and is gone -> NOT an error (Linux & macOS).
        with mock.patch.object(bsys, "discover_run_pids", return_value=([100, 200], {200})), \
                mock.patch.object(bsys, "_read_text", side_effect=lambda p: self.STAT_LINE if "/100/" in p else None), \
                mock.patch.object(bsys, "_pid_alive", side_effect=lambda pid: pid == 100):
            val, _ = bsys.snapshot_tree_cpu(100, None, "linux")
            self.assertIsNotNone(val)
            self.assertGreater(val, 0.0)

        with mock.patch.object(bsys, "discover_run_pids", return_value=([100, 200], {200})), \
                mock.patch.object(bsys, "_run_text", return_value=(0, "100 0:01.50\n")), \
                mock.patch.object(bsys, "_pid_alive", side_effect=lambda pid: pid == 100):
            val, _ = bsys.snapshot_tree_cpu(100, None, "macos")
            self.assertAlmostEqual(val, 1.5)

    def test_memory_run_marks_missing_or_negative_cpu_delta_invalid(self):
        for label, seq in (
            ("cpu0_none", [(None, "m"), (0.5, "m")]),
            ("cpu1_none", [(0.5, "m"), (None, "m")]),
            ("negative_delta", [(1.5, "m"), (0.0, "m")]),
        ):
            with self.subTest(case=label):
                it = iter(seq)
                with mock.patch.object(bsys, "snapshot_tree_cpu", side_effect=lambda *a, **k: next(it)):
                    # Reuse _mock_desktop_run but keep our snapshot_tree_cpu mock active by patching inside.
                    ready = {
                        "event": "ready", "t_ms": 1, "ready_us": 1000, "sandbox_us": 10, "window_us": 900,
                        "render_us": 40, "present_us": 45, "w": 480, "h": 360, "width": W, "height": H,
                        "rect": [16, 60, 448, 284], "field_pt": [16, 16, 448, 32], "scale_milli": 1000,
                        "titlebar_milli": 0, "focused": True, "frame_sha": EXPECTED_SHA,
                        "sandbox": "verified", "sandbox_os": 1, "sandbox_layers": 31, "sandbox_abi": 4,
                        "renderer_pid": 4321,
                    }

                    class FakeApp:
                        def __init__(self, argv, env):
                            self.proc = SimpleNamespace(pid=999_999, poll=lambda: None)
                            self.mark = "m"
                            self.lines = []
                            self.err_lines = []

                        def next_event(self, name, timeout=15.0, predicate=None):
                            return dict(ready) if name == "ready" else None

                        def finish(self, timeout=10.0, typed=""):
                            return 0, True, True

                        def kill(self):
                            pass

                    fake_x11 = SimpleNamespace(wait_for_window=lambda pid, timeout=10.0: 77)
                    fake_conn = SimpleNamespace(move_window=lambda *a: None, send_wm_delete=lambda *a: None)
                    bins = {"desktop": Path("/tmp/fake-desktop"), "renderer": Path("/tmp/fake-renderer")}
                    mem_res = {
                        "memory_method": "linux_proc_smaps_rollup_pss_sum",
                        "combined_memory_bytes": 100_000, "combined_pss_bytes": 100_000, "combined_rss_bytes": 120_000,
                        "process_count": 2, "all_processes_measured": True, "renderer_in_memory_sum": True, "processes": [],
                    }
                    with mock.patch.object(br, "BaselineApp", FakeApp), \
                            mock.patch.dict(sys.modules, {"x11": fake_x11}), \
                            mock.patch.object(br, "_grab_and_compare_desktop", return_value=(True, 0, True, "none")), \
                            mock.patch.object(bsys, "verify_desktop_renderer_external",
                                              return_value={"verified": True, "child_of_desktop": True, "reasons": []}), \
                            mock.patch.object(bsys, "discover_run_pids", return_value=([], set())), \
                            mock.patch.object(bsys, "live_processes_of", return_value=[]), \
                            mock.patch.object(bsys, "measure_tree_memory", return_value=mem_res):
                        sample = br.run_desktop_memory_once(
                            0, bins, "linux", fake_conn, 0.01, ROOT / "out", {},
                            {"size": None, "scale_milli": 1000, "titlebar_milli": 0},
                        )
                self.assertIsNone(sample["idle_cpu_s"])
                self.assertIsNone(sample["idle_cpu_pct"])
                ok, reasons = bs.validate_sample(sample, "desktop_memory", "linux", EXPECTED_SHA, (W, H))
                self.assertFalse(ok)
                self.assertIn("missing_idle_cpu", reasons)

    def test_kill_returns_within_3s_when_detached_helper_holds_stdout_open(self):
        parent_code = (
            "import subprocess, sys, time\n"
            "h = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(6)'], "
            "stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env={}, start_new_session=True)\n"
            "print(f'HELPER_PID={h.pid}', flush=True)\n"
            "time.sleep(30)\n"
        )
        app = br.BaselineApp([sys.executable, "-c", parent_code], dict(os.environ))
        helper_pid = None
        try:
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and helper_pid is None:
                with app.lock:
                    for line in app.lines:
                        if line.startswith("HELPER_PID="):
                            helper_pid = int(line.split("=", 1)[1].strip())
                            break
                time.sleep(0.02)
            self.assertIsNotNone(helper_pid, "parent did not report detached helper pid")

            t0 = time.monotonic()
            app.kill()
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 3.0, f"kill() blocked for {elapsed:.2f}s while helper held stdout open")
            self.assertTrue(app.proc.stderr.closed)
        finally:
            if helper_pid is not None:
                try:
                    os.kill(helper_pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
            app._t_out.join(timeout=3.0)
            app._t_err.join(timeout=3.0)
            for t, p in ((app._t_out, app.proc.stdout), (app._t_err, app.proc.stderr)):
                if p and not p.closed and not t.is_alive():
                    p.close()


class RealCliAndRendererDeathTests(unittest.TestCase):
    def setUp(self):
        compiler = common.TOOLCHAIN_DIR / common.load_pin()["version"] / "blood"
        if not compiler.is_file():
            self.skipTest("pinned compiler not installed")
        self.compiler = compiler

    def _ensure_bin(self, entry, path):
        return bbins.ensure_session_bin(self.compiler, entry, path)

    def test_ensure_session_bin_rebuilds_stale_file_once_per_process(self):
        with tempfile.TemporaryDirectory(prefix="baseline-bin-fresh-") as tmp:
            stale = Path(tmp) / "stale-bin"
            stale.write_bytes(b"STALE")
            stale.chmod(0o755)
            calls = []

            def fake_build(argv, cwd=None, extra_env=None):
                calls.append(argv)
                out = Path(argv[argv.index("-o") + 1])
                out.write_bytes(b"FRESH")
                out.chmod(0o755)
                return subprocess.CompletedProcess(argv, 0, b"", b"")

            other = tb.RealHarnessUnconfinedRendererTest("test_substituted_unconfined_renderer_yields_zero_valid_runs")
            other.compiler = self.compiler
            with mock.patch.object(common, "run_child", side_effect=fake_build):
                p1 = self._ensure_bin("fake.entry.main", stale)
                p2 = other._ensure_bin("fake.entry.main", stale)
            self.assertEqual(p1, stale.resolve())
            self.assertEqual(p2, stale.resolve())
            self.assertEqual(len(calls), 1, "must rebuild pre-existing stale file once, then share within process")
            self.assertEqual(stale.read_bytes(), b"FRESH")

    def test_spawn_failure_vs_sandbox_refusal_on_built_cli(self):
        headless = self._ensure_bin("browser.headless.main", ROOT / "out" / "bin" / "baseline-headless")
        desktop = self._ensure_bin("browser.desktop.main", ROOT / "out" / "bin" / "baseline-desktop")
        unconfined = self._ensure_bin("testchild.unconfined.main", ROOT / "out" / "bin" / "test-unconfined-neg")

        with tempfile.TemporaryDirectory(prefix="baseline-spawn-") as tmp:
            tmp_path = Path(tmp)
            missing_out = tmp_path / "new.png"
            existing_out = tmp_path / "keep.png"
            existing_out.write_bytes(b"KEEP_EXISTING_BYTES")

            # Missing renderer -> renderer_failed:spawn, exit 1, no new file, existing file unchanged.
            r1 = common.run_child([str(headless), "--isolated", "--output", str(missing_out), "--renderer", "/nonexistent/renderer"], cwd=ROOT)
            self.assertEqual(r1.returncode, 1)
            self.assertEqual(r1.stdout, b"")
            self.assertIn(b"headless: renderer_failed:spawn", r1.stderr)
            self.assertNotIn(b"sandbox_refused", r1.stderr)
            self.assertFalse(missing_out.exists())

            r2 = common.run_child([str(headless), "--isolated", "--output", str(existing_out), "--renderer", "/nonexistent/renderer"], cwd=ROOT)
            self.assertEqual(r2.returncode, 1)
            self.assertEqual(existing_out.read_bytes(), b"KEEP_EXISTING_BYTES")

            # Desktop missing renderer -> desktop: renderer_failed:spawn, exit 1.
            rd = common.run_child([str(desktop), "--baseline-probe", "--renderer", "/nonexistent/renderer"], cwd=ROOT)
            self.assertEqual(rd.returncode, 1)
            self.assertEqual(rd.stdout, b"")
            self.assertIn(b"desktop: renderer_failed:spawn", rd.stderr)
            self.assertNotIn(b"sandbox_refused", rd.stderr)

            # Real refusal (lying unconfined renderer) -> sandbox_refused:<cause>, exit 3, existing file unchanged.
            liar = tmp_path / "liar"
            liar.write_text(f'#!/bin/sh\nexec "{unconfined}" "$1" liar\n')
            liar.chmod(0o755)
            r3 = common.run_child([str(headless), "--isolated", "--output", str(existing_out), "--renderer", str(liar)], cwd=ROOT)
            self.assertEqual(r3.returncode, 3)
            self.assertEqual(r3.stdout, b"")
            self.assertIn(b"headless: sandbox_refused:", r3.stderr)
            self.assertEqual(existing_out.read_bytes(), b"KEEP_EXISTING_BYTES")

    def test_desktop_detects_renderer_death_after_ready(self):
        os_key = common.os_key()
        if os_key == "linux" and not shutil.which("xvfb-run"):
            self.skipTest("xvfb-run not available")
        desktop = self._ensure_bin("browser.desktop.main", ROOT / "out" / "bin" / "baseline-desktop")
        renderer = self._ensure_bin("browser.renderer.main", ROOT / "out" / "bin" / "baseline-renderer")
        script = (
            "import json, os, signal, sys\n"
            f"sys.path.insert(0, {str(ROOT / 'tools')!r})\n"
            "import baseline_runs as br, common\n"
            "env = br._desktop_env(common.os_key())\n"
            f"app = br.BaselineApp([{str(desktop)!r}, '--baseline-probe', '--renderer', {str(renderer)!r}], env)\n"
            "try:\n"
            "    ready = app.next_event('ready', timeout=15)\n"
            "    assert ready is not None, 'missing ready'\n"
            "    os.kill(ready['renderer_pid'], signal.SIGKILL)\n"
            "    close = app.next_event('close', timeout=5)\n"
            "    rc, no_left, no_leaks = app.finish(timeout=5)\n"
            "    print(json.dumps({'rc': rc, 'close': close, 'err': app.err_lines, 'no_left': no_left, 'no_leaks': no_leaks}))\n"
            "finally:\n"
            "    app.kill()\n"
        )
        cmd = (["xvfb-run", "-a", "-s", baseline.XVFB_SCREEN, sys.executable, "-c", script]
               if os_key == "linux" else [sys.executable, "-c", script])
        res = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout.strip())
        self.assertEqual(data["rc"], 1)
        self.assertIsNotNone(data["close"])
        self.assertEqual(data["close"]["reason"], "renderer_lost")
        self.assertIn("desktop: renderer_lost", data["err"])
        self.assertTrue(data["no_left"])
        self.assertTrue(data["no_leaks"])


if __name__ == "__main__":
    unittest.main()
