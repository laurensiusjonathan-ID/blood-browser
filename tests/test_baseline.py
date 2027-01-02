"""Unit and real-harness negative tests for E00-S8 (E00-REQ-22 to E00-REQ-26).

Covers every required negative case:
- sandbox refused / inactive
- unconfined renderer (external /proc and strace overrule lying app JSON)
- frame not coming from the isolated child (desktop /proc io & PNG strace)
- skipped controller sandbox check
- one wrong pixel (PNG and desktop)
- claimed hash differing from decoded pixels or across modes
- 29 valid runs (incomplete, never passed; max-3 replacement cap)
- tampered statistics (recomputed strictly from raw_samples)
- slow valid run that must stay in statistics (dropping it fails verification)
- helper process included in combined memory sum (live process tree + validation)
- dirty worktree / missing pin not eligible as baseline
- substituted unconfined renderer in the real baseline.py harness -> 0 valid runs
"""

import copy
import json
import os
import shutil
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

import baseline  # noqa: E402
import baseline_runs as br  # noqa: E402
import baseline_stats as bs  # noqa: E402
import baseline_sys as bsys  # noqa: E402
import common  # noqa: E402
import frame_checks as fc  # noqa: E402
import pngread  # noqa: E402

W, H = 448, 284
EXPECTED_BYTES = fc.expected_pattern_bytes(W, H)
EXPECTED_SHA = fc.fnv1a64(EXPECTED_BYTES)


def _valid_sample(kind, os_key="linux", attempt=0, **overrides):
    ext = {"verified": True, "child_of_desktop": True, "reasons": []}
    s = {
        "attempt": attempt,
        "exit_code": 0,
        "sandbox": "verified",
        "sandbox_error": None,
        "sandbox_os": bs.EXPECTED_OS_CODE[os_key],
        "sandbox_layers": bs.EXPECTED_LAYERS[os_key],
        "sandbox_abi": 4 if os_key == "linux" else 0,
        "renderer_pid": 2000 + attempt,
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
            startup_to_input_ms=310.0 + attempt,
            harness_ready_ms=270.0,
            app_ready_ms=265.0,
            app_first_char_ms=305.0,
            harness_input_tool_ms=20.0,
        )
    elif kind == "desktop_memory":
        s.update(
            no_log_leaks=True,
            combined_memory_bytes=130_000_000 + attempt * 4096,
            combined_rss_bytes=170_000_000 + attempt * 4096,
            process_count=2,
            all_processes_measured=True,
            renderer_in_memory_sum=True,
            idle_cpu_s=0.02,
            idle_cpu_pct=0.067,
            idle_interval_s=30.0,
        )
    elif kind == "png_duration":
        s.update(output_written=True, decoded_png_sha=EXPECTED_SHA, duration_ms=25.0 + attempt * 0.1)
    elif kind == "png_memory":
        s.update(output_written=True, decoded_png_sha=EXPECTED_SHA, peak_rss_bytes=4_456_448)
    s.update(overrides)
    return s


def _build_complete_report(n=30, settle=30, git_dirty=False, pin_valid=True,
                           desktop_startup=None, desktop_memory=None,
                           png_duration=None, png_memory=None):
    ds = desktop_startup if desktop_startup is not None else [_valid_sample("desktop_startup", attempt=i) for i in range(n)]
    dm = desktop_memory if desktop_memory is not None else [_valid_sample("desktop_memory", attempt=i) for i in range(n)]
    pd = png_duration if png_duration is not None else [_valid_sample("png_duration", attempt=i) for i in range(n)]
    pm = png_memory if png_memory is not None else [_valid_sample("png_memory", attempt=i) for i in range(n)]

    for arr, kind in ((ds, "desktop_startup"), (dm, "desktop_memory"), (pd, "png_duration"), (pm, "png_memory")):
        for s in arr:
            ok, reasons = bs.validate_sample(s, kind, "linux", EXPECTED_SHA, (W, H))
            s["valid"] = ok
            s["invalid_reasons"] = reasons

    ds_st = bs.summarize_series(ds, "desktop_startup", "linux", EXPECTED_SHA, (W, H))
    dm_st = bs.summarize_series(dm, "desktop_memory", "linux", EXPECTED_SHA, (W, H), settle_s=settle)
    pd_st = bs.summarize_series(pd, "png_duration", "linux", EXPECTED_SHA, (W, H))
    pm_st = bs.summarize_series(pm, "png_memory", "linux", EXPECTED_SHA, (W, H))

    d_comp = ds_st["complete"] and dm_st["complete"]
    p_comp = pd_st["complete"] and pm_st["complete"]
    all_comp = d_comp and p_comp
    eligible = (not git_dirty) and pin_valid
    status = "complete" if (all_comp and eligible) else "incomplete"
    outcome = "passed" if status == "complete" else "failed"
    return {
        "schema": 1,
        "check": "baseline",
        "outcome": outcome,
        "baseline_status": status,
        "platform": {"os": "linux", "arch": "x86_64", "os_version": "test"},
        "provenance": {"git_dirty": git_dirty, "pin_valid": pin_valid, "baseline_eligible": eligible},
        "frame": {"width": W, "height": H, "expected_sha": EXPECTED_SHA},
        "requested": {"runs": n, "settle_s": settle, "modes": ["desktop", "png"], "overrides": [], "both_modes": True},
        "cases": [
            {"id": "frame-origin-desktop", "outcome": "passed"},
            {"id": "frame-origin-png", "outcome": "passed"},
        ],
        "groups": {
            "linux_desktop": {
                "config": {"mode": "desktop", "settle_s": settle},
                "raw_samples": {"startup": ds, "memory": dm},
                "statistics": {"startup": ds_st, "memory": dm_st},
                "status": "complete" if d_comp else "incomplete",
            },
            "linux_png": {
                "config": {"mode": "png"},
                "raw_samples": {"duration": pd, "memory": pm},
                "statistics": {"duration": pd_st, "memory": pm_st},
                "status": "complete" if p_comp else "incomplete",
            },
        },
    }


class ValidationNegativeTests(unittest.TestCase):
    def test_sandbox_refused_is_excluded(self):
        for kind in ("desktop_startup", "desktop_memory", "png_duration", "png_memory"):
            s = _valid_sample(kind, exit_code=3, sandbox="refused", sandbox_error="sandbox_refused:no_new_privs")
            ok, reasons = bs.validate_sample(s, kind, "linux", EXPECTED_SHA, (W, H))
            self.assertFalse(ok)
            self.assertIn("nonzero_exit", reasons)
            self.assertIn("sandbox_refused:no_new_privs", reasons)

    def test_unconfined_renderer_from_outside_overrules_lying_json(self):
        desktop_status = "PPid:\t1\nThreads:\t2\nNoNewPrivs:\t0\nSeccomp:\t0\nSeccomp_filters:\t0\n"
        good_io = f"rchar: 6000\nwchar: {52 + 40 + 16 + len(EXPECTED_BYTES)}\n"
        good_status = "PPid:\t100\nThreads:\t1\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n"

        ok, reasons, _ = bs.verify_linux_renderer_proc(good_status, desktop_status, 100, ["0", "1", "2"], good_io, len(EXPECTED_BYTES))
        self.assertTrue(ok, reasons)

        # Each external confinement check independently rejects a lying child.
        bad_cases = [
            ("NoNewPrivs=0", good_status.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0"), desktop_status, ["0", "1", "2"], good_io, "external_no_new_privs_inactive"),
            ("Seccomp=0", good_status.replace("Seccomp:\t2", "Seccomp:\t0"), desktop_status, ["0", "1", "2"], good_io, "external_seccomp_inactive"),
            ("inherited_filter", good_status, desktop_status.replace("Seccomp_filters:\t0", "Seccomp_filters:\t1"), ["0", "1", "2"], good_io, "external_seccomp_not_added"),
            ("extra_fd", good_status, desktop_status, ["0", "1", "2", "3"], good_io, "external_extra_fds"),
            ("wrong_ppid", good_status.replace("PPid:\t100", "PPid:\t999"), desktop_status, ["0", "1", "2"], good_io, "renderer_not_child_of_desktop"),
            ("frame_not_from_child", good_status, desktop_status, ["0", "1", "2"], "rchar: 100\nwchar: 52\n", "frame_not_from_isolated_child"),
        ]
        for label, rstat, dstat, fds, io_txt, want_reason in bad_cases:
            with self.subTest(label=label):
                ok, reasons, _ = bs.verify_linux_renderer_proc(rstat, dstat, 100, fds, io_txt, len(EXPECTED_BYTES))
                self.assertFalse(ok)
                self.assertIn(want_reason, reasons)
                # Even when app JSON claims sandbox="verified", sample is excluded.
                sample = _valid_sample("desktop_startup", external_sandbox={"verified": ok, "reasons": reasons})
                s_ok, s_reasons = bs.validate_sample(sample, "desktop_startup", "linux", EXPECTED_SHA, (W, H))
                self.assertFalse(s_ok)
                self.assertIn(want_reason, s_reasons)

    def test_png_strace_catches_unconfined_skipped_check_and_local_render(self):
        frame_bytes = len(EXPECTED_BYTES)
        good_trace = [
            '100 execve("headless", ...) = 0',
            '101 execve("renderer", ...) = 0',
            '101 prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) = 0',
            '101 landlock_restrict_self(3, 0) = 0',
            '101 seccomp(SECCOMP_SET_MODE_FILTER, 1, 0x1) = 0',
            '101 write(1, "BBI1...", 52) = 52',
            '101 read(0, "BBI1...", 40) = 40',
            '100 openat(AT_FDCWD, "/proc/101/status", O_RDONLY) = 5',
            '100 openat(AT_FDCWD, "/proc/101/fd", O_RDONLY) = 5',
            '101 write(1, "BBI1...", 56) = 56',
            f'101 write(1, "pixels", {frame_bytes} <unfinished ...>',
            f'101 <... write resumed>) = {frame_bytes}',
        ]
        ok, reasons, _ = bs.verify_linux_png_strace(good_trace, frame_bytes, expected_renderer_pid=101)
        self.assertTrue(ok, reasons)

        # No child spawned (rendered in-process).
        ok, reasons, _ = bs.verify_linux_png_strace(good_trace[:1], frame_bytes)
        self.assertFalse(ok)
        self.assertIn("no_renderer_child_traced", reasons)

        # Sandbox check skipped by controller.
        no_check = [l for l in good_trace if "/proc/101/" not in l]
        ok, reasons, _ = bs.verify_linux_png_strace(no_check, frame_bytes, expected_renderer_pid=101)
        self.assertFalse(ok)
        self.assertIn("controller_sandbox_check_skipped", reasons)

        # Child did not install seccomp / Landlock.
        no_seccomp = [l for l in good_trace if "seccomp(" not in l]
        ok, reasons, _ = bs.verify_linux_png_strace(no_seccomp, frame_bytes, expected_renderer_pid=101)
        self.assertFalse(ok)
        self.assertIn("external_seccomp_missing", reasons)

        # Stdin read before confinement.
        early_read = good_trace[:2] + ['101 read(0, "x", 1) = 1'] + good_trace[2:]
        ok, reasons, _ = bs.verify_linux_png_strace(early_read, frame_bytes, expected_renderer_pid=101)
        self.assertFalse(ok)
        self.assertIn("stdin_read_before_confinement", reasons)

        # Child confined, but never wrote frame bytes (headless rendered locally).
        no_frame = good_trace[:-2]
        ok, reasons, _ = bs.verify_linux_png_strace(no_frame, frame_bytes, expected_renderer_pid=101)
        self.assertFalse(ok)
        self.assertIn("frame_not_from_isolated_child", reasons)

    def test_one_wrong_pixel_and_claimed_hash_rejected(self):
        # One pixel off by 1 channel in grab comparison.
        rgb = bytearray()
        for i in range(0, len(EXPECTED_BYTES), 4):
            rgb.extend(EXPECTED_BYTES[i:i + 3])
        rgb[0] ^= 1
        cmp = fc.compare_rect(bytes(rgb), W, (0, 0, W, H), EXPECTED_BYTES, tol=0)
        self.assertFalse(cmp["matches"])
        self.assertEqual(cmp["bad_count"], 1)

        s = _valid_sample("desktop_startup", pixels_matched=False, mismatched_pixels=1)
        ok, reasons = bs.validate_sample(s, "desktop_startup", "linux", EXPECTED_SHA, (W, H))
        self.assertFalse(ok)
        self.assertIn("pixel_mismatch", reasons)

        # PNG claims expected hash in JSON, but independent decode gives a different hash.
        s_png = _valid_sample("png_duration", frame_sha=EXPECTED_SHA, decoded_png_sha=EXPECTED_SHA ^ 1)
        ok, reasons = bs.validate_sample(s_png, "png_duration", "linux", EXPECTED_SHA, (W, H))
        self.assertFalse(ok)
        self.assertIn("claimed_hash_mismatch", reasons)

    def test_different_hash_between_modes_fails(self):
        report = _build_complete_report(n=30)
        # Corrupt desktop's frame hash across all desktop runs while keeping PNG at EXPECTED_SHA.
        for s in report["groups"]["linux_desktop"]["raw_samples"]["startup"]:
            s["frame_sha"] = EXPECTED_SHA ^ 0xFF
        ok, _, problems = bs.check_cross_mode_hashes(report["groups"], EXPECTED_SHA)
        self.assertFalse(ok)
        self.assertTrue(any("mode hash mismatch" in p or "frame_sha" in p for p in problems))
        self.assertTrue(bs.verify_report_stats(report))

    def test_29_valid_runs_is_incomplete_never_passed_and_replacement_capped_at_3(self):
        # 29 valid + 4 invalid -> budget caps replacements at 3 -> 29 valid -> incomplete.
        results = [_valid_sample("png_duration", attempt=i) for i in range(29)]
        for i in range(29, 35):
            results.append(_valid_sample("png_duration", attempt=i, pixels_matched=False, mismatched_pixels=1))
        idx = {"i": 0}

        def runner(_attempt):
            item = results[idx["i"]]
            idx["i"] += 1
            return item

        budget = {"remaining": bs.MAX_REPLACEMENTS, "used": 0}
        raw = br.run_series("png_duration", 30, "linux", runner, lambda: EXPECTED_SHA, lambda: (W, H), budget)
        self.assertEqual(budget["used"], 3)
        self.assertEqual(budget["remaining"], 0)
        self.assertEqual(len(raw), 33)  # 29 valid + 3 replaced + 1 unreplaced
        summary = bs.summarize_series(raw, "png_duration", "linux", EXPECTED_SHA, (W, H))
        self.assertEqual(summary["valid_runs"], 29)
        self.assertEqual(summary["excluded_runs"], 4)
        self.assertFalse(summary["complete"])
        self.assertEqual(summary["status"], "incomplete")

        # Even if a report with 29 valid runs tries to claim passed/complete, integrity rejects it.
        report = _build_complete_report(n=29)
        self.assertEqual(report["baseline_status"], "incomplete")
        self.assertEqual(report["outcome"], "failed")
        self.assertEqual(bs.verify_report_stats(report), [])
        tampered = copy.deepcopy(report)
        tampered["outcome"] = "passed"
        tampered["baseline_status"] = "complete"
        problems = bs.verify_report_stats(tampered)
        self.assertTrue(any("fewer than 30" in p for p in problems))
        self.assertTrue(any("claims complete" in p for p in problems))

    def test_tampered_statistics_detected_from_raw(self):
        report = _build_complete_report(n=30)
        self.assertEqual(bs.verify_report_stats(report), [])

        for mut_name, mutator in (
            ("p95_startup", lambda r: r["groups"]["linux_desktop"]["statistics"]["startup"].__setitem__("p95_startup_to_input_ms", 1.0)),
            ("median_memory", lambda r: r["groups"]["linux_desktop"]["statistics"]["memory"].__setitem__("median_combined_memory_bytes", 1234)),
            ("p95_png_duration", lambda r: r["groups"]["linux_png"]["statistics"]["duration"].__setitem__("p95_duration_ms", 0.5)),
            ("p95_png_rss", lambda r: r["groups"]["linux_png"]["statistics"]["memory"].__setitem__("p95_peak_rss_bytes", 1024)),
            ("valid_count", lambda r: r["groups"]["linux_png"]["statistics"]["duration"].__setitem__("valid_runs", 29)),
        ):
            with self.subTest(mut=mut_name):
                bad = copy.deepcopy(report)
                mutator(bad)
                problems = bs.verify_report_stats(bad)
                self.assertTrue(problems, f"tampering {mut_name} went undetected")

    def test_slow_run_must_stay_in_statistics(self):
        samples = [_valid_sample("desktop_startup", attempt=i, startup_to_input_ms=300.0 + i) for i in range(29)]
        samples.append(_valid_sample("desktop_startup", attempt=29, startup_to_input_ms=9500.0))
        summary = bs.summarize_series(samples, "desktop_startup", "linux", EXPECTED_SHA, (W, H))
        self.assertEqual(summary["valid_runs"], 30)
        self.assertEqual(summary["excluded_runs"], 0)
        self.assertEqual(summary["max_startup_to_input_ms"], 9500.0)
        # Nearest rank: ceil(0.95 * 30) = 29 -> index 28 (328.0); if two slow runs, p95 is slow.
        samples2 = copy.deepcopy(samples)
        samples2[28]["startup_to_input_ms"] = 8000.0
        summary2 = bs.summarize_series(samples2, "desktop_startup", "linux", EXPECTED_SHA, (W, H))
        self.assertEqual(summary2["p95_startup_to_input_ms"], 8000.0)

        # Dropping a slow valid run by marking it invalid fails integrity verification.
        report = _build_complete_report(n=30, desktop_startup=samples2)
        self.assertEqual(bs.verify_report_stats(report), [])
        dropped = copy.deepcopy(report)
        dropped["groups"]["linux_desktop"]["raw_samples"]["startup"][29]["valid"] = False
        dropped["groups"]["linux_desktop"]["raw_samples"]["startup"][29]["invalid_reasons"] = ["slow_outlier"]
        problems = bs.verify_report_stats(dropped)
        self.assertTrue(any("disagrees with raw validation" in p for p in problems))

    def test_helper_process_must_be_included_in_memory_sum(self):
        # Missing helper / unread process / renderer omitted all invalidate the memory sample.
        for label, patch in (
            ("process_count_1", {"process_count": 1}),
            ("unreadable_proc", {"all_processes_measured": False}),
            ("renderer_omitted", {"renderer_in_memory_sum": False}),
        ):
            with self.subTest(label=label):
                s = _valid_sample("desktop_memory", **patch)
                ok, _ = bs.validate_sample(s, "desktop_memory", "linux", EXPECTED_SHA, (W, H))
                self.assertFalse(ok)

        # Live OS process tree test: parent + renderer-like child + extra helper grandchild
        # must ALL be discovered and summed into combined_memory_bytes.
        os_key = common.os_key()
        helper_code = (
            "import subprocess, sys, time\n"
            "c1 = subprocess.Popen([sys.executable, '-c', 'import time; b=bytearray(2<<20); time.sleep(10)'])\n"
            "c2 = subprocess.Popen([sys.executable, '-c', 'import time; b=bytearray(4<<20); time.sleep(10)'])\n"
            "print(c1.pid, c2.pid, flush=True)\n"
            "time.sleep(10)\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", helper_code],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, start_new_session=True,
        )
        try:
            line = proc.stdout.readline().strip()
            rpid, hpid = map(int, line.split())
            time.sleep(0.2)
            mem = bsys.measure_tree_memory(proc.pid, rpid, None, os_key)
            self.assertTrue(mem["all_processes_measured"])
            self.assertTrue(mem["renderer_in_memory_sum"])
            self.assertGreaterEqual(mem["process_count"], 3)
            pids = {p["pid"]: p for p in mem["processes"]}
            self.assertIn(proc.pid, pids)
            self.assertIn(rpid, pids)
            self.assertIn(hpid, pids)
            self.assertEqual(pids[hpid]["role"], "helper")
            without_helper = sum(
                (p["pss_bytes"] if os_key == "linux" else p["rss_bytes"])
                for p in mem["processes"] if p["pid"] != hpid
            )
            self.assertGreater(mem["combined_memory_bytes"], without_helper)
        finally:
            try:
                os.killpg(proc.pid, 9)
            except (ProcessLookupError, PermissionError):
                pass
            proc.wait()
            proc.stdout.close()

    def test_dirty_tree_and_missing_pin_not_baseline(self):
        for label, dirty, pin in (("dirty", True, True), ("missing_pin", False, False)):
            with self.subTest(label=label):
                report = _build_complete_report(n=30, git_dirty=dirty, pin_valid=pin)
                self.assertEqual(report["baseline_status"], "incomplete")
                report["baseline_status"] = "complete"
                report["outcome"] = "passed"
                problems = bs.verify_report_stats(report)
                self.assertTrue(any("dirty tree or missing pin" in p for p in problems))

    def test_macos_parsers_and_log_leak_rejection(self):
        self.assertAlmostEqual(bs.parse_macos_ps_time("0:01.25"), 1.25)
        self.assertAlmostEqual(bs.parse_macos_ps_time("12:34.50"), 754.5)
        self.assertAlmostEqual(bs.parse_macos_ps_time("1:02:03"), 3723.0)
        self.assertAlmostEqual(bs.parse_macos_ps_time("2-01:00:00"), 176400.0)
        self.assertIsNone(bs.parse_macos_ps_time("garbage"))

        good_line = json.dumps({"event": "first_char", "t_ms": 10, "t_us": 10500, "input_us": 10000, "len": 1})
        self.assertIsNotNone(bs.parse_desktop_event(good_line))
        self.assertEqual(bs.desktop_log_leaks([good_line], ["ui linux: ok"], "a"), [])
        bad_line = json.dumps({"event": "first_char", "t_ms": 10, "t_us": 10500, "input_us": 10000, "len": 1, "text": "a"})
        self.assertIsNone(bs.parse_desktop_event(bad_line))
        self.assertTrue(bs.desktop_log_leaks([bad_line], [], "a"))


class StartupTimingOrderTest(unittest.TestCase):
    """The typed key must be the next thing after ready: our own external
    renderer check and pattern computation may not delay startup_to_input_ms."""

    def _run_startup_once_recording(self):
        events = []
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
                self.proc = SimpleNamespace(pid=999_999)
                self.mark = "fake_mark"
                self.lines = []
                self.err_lines = []

            def next_event(self, name, timeout=15.0, predicate=None):
                events.append(f"wait:{name}")
                if name == "ready":
                    return dict(ready)
                if name == "first_char":
                    return dict(first_char)
                return None

            def finish(self, timeout=10.0, typed=""):
                events.append("finish")
                return 0, True, True

            def kill(self):
                events.append("kill")

        fake_x11 = SimpleNamespace(
            wait_for_window=lambda pid, timeout=10.0: events.append("find_window") or 77,
            type_key=lambda ch: events.append("type_key"),
            screen_size=lambda: (1280, 800),
            grab_rgb=lambda *a: b"\x00" * (W * H * 3),
        )

        class FakeConn:
            def move_window(self, wid, x, y):
                events.append("move_window")

            def focus_window(self, wid):
                events.append("focus_window")

            def send_wm_delete(self, wid):
                events.append("wm_delete")

        def fake_grab(*_a, **_k):
            events.append("grab_compare")
            return True, 0, True, "none"

        with mock.patch.object(br, "BaselineApp", FakeApp), \
                mock.patch.dict(sys.modules, {"x11": fake_x11}), \
                mock.patch.object(br, "_grab_and_compare_desktop", fake_grab), \
                mock.patch.object(
                    fc, "expected_pattern_bytes",
                    side_effect=lambda w, h: (events.append("pattern"), EXPECTED_BYTES)[1],
                ), \
                mock.patch.object(
                    bsys, "verify_desktop_renderer_external",
                    side_effect=lambda *a, **k: (
                        events.append("external_check"),
                        {"verified": True, "child_of_desktop": True, "reasons": []},
                    )[1],
                ), \
                mock.patch.object(bsys, "discover_run_pids", return_value=([], set())):
            sample = br.run_desktop_startup_once(
                0,
                {
                    "desktop": ROOT / "out" / "bin" / "baseline-desktop",
                    "renderer": ROOT / "out" / "bin" / "baseline-renderer",
                },
                "linux",
                FakeConn(),
                ROOT / "out",
                {},
                {"size": None, "scale_milli": 1000, "titlebar_milli": 0},
            )
        return sample, events

    def test_external_check_and_pattern_run_after_first_char(self):
        sample, events = self._run_startup_once_recording()
        idx = events.index
        self.assertTrue(sample["first_char_accepted"])
        self.assertTrue(sample["external_sandbox"]["verified"])
        # Between ready and first_char: only finding, moving, focusing and typing.
        self.assertLess(idx("wait:ready"), idx("find_window"))
        self.assertLess(idx("find_window"), idx("move_window"))
        self.assertLess(idx("move_window"), idx("focus_window"))
        self.assertLess(idx("focus_window"), idx("type_key"))
        self.assertLess(idx("type_key"), idx("wait:first_char"))
        # Our own work happens after the first_char wait and while the window
        # (and with it the renderer) is still open.
        self.assertGreater(idx("pattern"), idx("wait:first_char"))
        self.assertGreater(idx("external_check"), idx("wait:first_char"))
        self.assertLess(idx("pattern"), idx("wm_delete"))
        self.assertLess(idx("external_check"), idx("wm_delete"))
        self.assertIsInstance(sample["startup_to_input_ms"], float)
        self.assertIsInstance(sample["harness_ready_ms"], float)


class PngAuditEvidenceTest(unittest.TestCase):
    """macOS has no audit outside the app: the report must not claim one."""

    MACOS_AUDIT = {
        "available": False,
        "verified": None,
        "method": "macos_controller_sandbox_check_only",
        "reasons": ["no_external_audit_on_macos"],
    }

    @staticmethod
    def _contains_verified_true(value):
        if isinstance(value, dict):
            if value.get("verified") is True:
                return True
            return any(PngAuditEvidenceTest._contains_verified_true(v) for v in value.values())
        if isinstance(value, list):
            return any(PngAuditEvidenceTest._contains_verified_true(v) for v in value)
        return False

    def test_macos_png_sample_valid_on_controller_verdict_linux_invalid(self):
        mac = _valid_sample("png_duration", os_key="macos", external_sandbox=dict(self.MACOS_AUDIT))
        ok, reasons = bs.validate_sample(mac, "png_duration", "macos", EXPECTED_SHA, (W, H))
        self.assertTrue(ok, reasons)

        lin = _valid_sample("png_duration", external_sandbox=dict(self.MACOS_AUDIT))
        ok, reasons = bs.validate_sample(lin, "png_duration", "linux", EXPECTED_SHA, (W, H))
        self.assertFalse(ok)
        self.assertIn("no_external_audit_on_macos", reasons)

    def test_png_cases_carry_sandbox_evidence_field(self):
        for os_key, audit, want in (
            ("linux", {"available": True, "verified": True, "method": "linux_strace_f_audit"}, "external_strace_audit"),
            ("macos", dict(self.MACOS_AUDIT), "controller_only"),
        ):
            with self.subTest(os_key=os_key):
                duration = [_valid_sample("png_duration", os_key=os_key, attempt=i) for i in range(3)]
                memory = [_valid_sample("png_memory", os_key=os_key, attempt=i) for i in range(3)]
                group = {
                    "config": {"mode": "png"},
                    "raw_samples": {"duration": duration, "memory": memory},
                    "statistics": {
                        "duration": bs.summarize_series(duration, "png_duration", os_key, EXPECTED_SHA, (W, H)),
                        "memory": bs.summarize_series(memory, "png_memory", os_key, EXPECTED_SHA, (W, H)),
                    },
                }
                cases = []
                baseline._append_cases(
                    cases, {f"{os_key}_png": group}, ["png"], os_key,
                    SimpleNamespace(runs=3, settle=2, modes="png"), True,
                    {
                        "revision": "0" * 40, "git_dirty": False, "pin_valid": True,
                        "pin_version": "0.0.30", "baseline_eligible": True,
                    },
                    EXPECTED_SHA, None, audit, "gnu_time_%M", 1024,
                )
                by_id = {c["id"]: c for c in cases}
                self.assertEqual(by_id["png-duration"]["sandbox_evidence"], want)
                self.assertEqual(by_id["png-memory"]["sandbox_evidence"], want)
                if os_key == "macos":
                    self.assertFalse(self._contains_verified_true(cases))

    def test_macos_png_run_reports_no_external_audit(self):
        """The real run_baseline macOS branch: no verified external check anywhere."""
        canned = {
            "png_duration": [_valid_sample("png_duration", os_key="macos", attempt=i, external_sandbox=dict(self.MACOS_AUDIT)) for i in range(3)],
            "png_memory": [_valid_sample("png_memory", os_key="macos", attempt=i, external_sandbox=dict(self.MACOS_AUDIT)) for i in range(3)],
        }

        def fake_run_series(kind, *_a, **_k):
            return canned[kind]

        fake_bins = {
            "renderer": ROOT / "out" / "bin" / "baseline-renderer",
            "altered": ROOT / "out" / "bin" / "baseline-altered-renderer",
            "headless": ROOT / "out" / "bin" / "baseline-headless",
        }
        fake_origin = {"id": "frame-origin-png", "requirement": "E00-REQ-22", "expected": "ok", "observed": {}, "outcome": "passed"}
        with tempfile.TemporaryDirectory(prefix="baseline-macos-") as tmp:
            with mock.patch.object(common, "os_key", return_value="macos"), \
                    mock.patch.object(common, "platform_info", return_value={"os": "macos", "arch": "arm64", "os_version": "15.0"}), \
                    mock.patch.object(baseline, "build_binaries", return_value=fake_bins), \
                    mock.patch.object(br, "run_frame_origin_png", return_value=fake_origin), \
                    mock.patch.object(br, "run_series", side_effect=fake_run_series), \
                    mock.patch("builtins.print"):
                code = baseline.run_baseline(SimpleNamespace(
                    modes="png", runs=3, settle=2, out=tmp,
                    renderer=None, desktop_bin=None, headless_bin=None,
                ))
            self.assertEqual(code, 0)
            report = json.loads((Path(tmp) / "baseline.json").read_text())
        self.assertEqual(report["baseline_status"], "incomplete")
        self.assertEqual(report["outcome"], "untested")
        group = report["groups"]["macos_png"]
        self.assertEqual(group["external_audit"], self.MACOS_AUDIT)
        for series in group["raw_samples"].values():
            for s in series:
                self.assertTrue(s["valid"], s.get("invalid_reasons"))
                self.assertIsNone(s["external_sandbox"]["verified"])
        self.assertFalse(self._contains_verified_true(group))
        self.assertFalse(self._contains_verified_true(report["cases"]))
        by_id = {c["id"]: c for c in report["cases"]}
        self.assertEqual(by_id["png-duration"]["outcome"], "passed")
        self.assertEqual(by_id["png-memory"]["outcome"], "passed")
        self.assertEqual(by_id["png-duration"]["sandbox_evidence"], "controller_only")
        self.assertEqual(by_id["png-memory"]["sandbox_evidence"], "controller_only")


class LiveProcessesOfTest(unittest.TestCase):
    PS_SAMPLE = (
        "  100 Ss   /usr/bin/sleep 30\n"
        "  101 Z    /usr/bin/sleeper 30\n"
        "  102 S    /tmp/dir/tool --flag value\n"
        "  103 S    /tmp/dir/tool-longer arg\n"
        "  104 RN   /tmp/dir/tool\n"
        "  105 S    /tmp/other/tool arg\n"
    )

    def test_parser_live_zombie_prefix_and_failure(self):
        with mock.patch.object(bsys, "_run_text", return_value=(0, self.PS_SAMPLE)):
            self.assertEqual(bsys.live_processes_of(["/tmp/dir/tool"]), [102, 104])
            self.assertEqual(bsys.live_processes_of(["/tmp/dir/tool", "/tmp/other/tool"]), [102, 104, 105])
            self.assertEqual(bsys.live_processes_of(["/usr/bin/sleep"]), [100])
            # The zombie is skipped even when it is the only match.
            self.assertEqual(bsys.live_processes_of(["/usr/bin/sleeper"]), [])
        with mock.patch.object(bsys, "_run_text", return_value=(1, "")):
            self.assertIsNone(bsys.live_processes_of(["/tmp/dir/tool"]))
        with mock.patch.object(bsys, "_run_text", return_value=(-1, "")):
            self.assertIsNone(bsys.live_processes_of(["/tmp/dir/tool"]))

    def test_copied_executable_reported_while_running_not_after(self):
        source = shutil.which("sleep")
        if not source:
            self.skipTest("no sleep binary available")
        with tempfile.TemporaryDirectory(prefix="baseline-leftover-") as tmp:
            exe = Path(tmp) / "sleeper"
            shutil.copyfile(source, exe)
            exe.chmod(0o755)
            proc = subprocess.Popen(
                [str(exe), "10"], stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            try:
                found = []
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    found = bsys.live_processes_of([str(exe)]) or []
                    if proc.pid in found:
                        break
                    time.sleep(0.05)
                self.assertEqual(found, [proc.pid])
            finally:
                proc.kill()
                proc.wait()
            gone = ["still there"]
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                gone = bsys.live_processes_of([str(exe)]) or []
                if not gone:
                    break
                time.sleep(0.05)
            self.assertEqual(gone, [])


class RealHarnessUnconfinedRendererTest(unittest.TestCase):
    """Real end-to-end negative test: substituted unconfined renderer -> 0 valid runs."""

    def setUp(self):
        compiler = common.TOOLCHAIN_DIR / common.load_pin()["version"] / "blood"
        if not compiler.is_file():
            self.skipTest("pinned compiler not installed")
        self.compiler = compiler

    def _ensure_bin(self, entry, path):
        if path.is_file() and os.access(path, os.X_OK):
            return path
        path.parent.mkdir(parents=True, exist_ok=True)
        res = common.run_child([self.compiler, "build", "--release", entry, "-o", str(path)], cwd=ROOT)
        self.assertEqual(res.returncode, 0, res.stderr.decode("utf-8", "replace"))
        return path

    def test_substituted_unconfined_renderer_yields_zero_valid_runs(self):
        unconfined = self._ensure_bin("testchild.unconfined.main", ROOT / "out" / "bin" / "test-unconfined-neg")
        headless = self._ensure_bin("browser.headless.main", ROOT / "out" / "bin" / "baseline-headless")
        desktop = self._ensure_bin("browser.desktop.main", ROOT / "out" / "bin" / "baseline-desktop")

        with tempfile.TemporaryDirectory(prefix="baseline-neg-") as tmp:
            tmp_path = Path(tmp)
            # Wrapper makes testchild.unconfined send a forged Ready claim ("liar")
            # while remaining genuinely unconfined!
            liar = tmp_path / "unconfined-liar"
            liar.write_text(f'#!/bin/sh\nexec "{unconfined}" "$1" liar\n')
            liar.chmod(0o755)

            # 1. Direct headless --isolated and desktop --baseline-probe refusal:
            #    exit nonzero (3), empty stdout, no PNG file created, no window opened.
            bad_png = tmp_path / "should_not_exist.png"
            direct = common.run_child(
                [str(headless), "--isolated", "--output", str(bad_png), "--renderer", str(liar)],
                cwd=ROOT,
            )
            self.assertEqual(direct.returncode, 3)
            self.assertEqual(direct.stdout, b"")
            self.assertIn(b"headless: sandbox_refused:", direct.stderr)
            self.assertFalse(bad_png.exists())

            direct_desk = common.run_child(
                [str(desktop), "--baseline-probe", "--renderer", str(liar)],
                cwd=ROOT,
            )
            self.assertEqual(direct_desk.returncode, 3)
            self.assertEqual(direct_desk.stdout, b"")
            self.assertIn(b"desktop: sandbox_refused:", direct_desk.stderr)

            # 2. Full real baseline.py harness with substituted unconfined renderer.
            out_dir = tmp_path / "out"
            os_key = common.os_key()
            modes = "desktop,png" if (os_key != "linux" or shutil.which("xvfb-run")) else "png"
            argv = [
                sys.executable, str(ROOT / "tools" / "baseline.py"),
                "--runs", "3", "--settle", "1", "--modes", modes,
                "--out", str(out_dir),
                "--renderer", str(liar),
                "--headless-bin", str(headless),
                "--desktop-bin", str(desktop),
            ]
            res = subprocess.run(argv, cwd=str(ROOT), capture_output=True, text=True, timeout=180)
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)

            report = json.loads((out_dir / "baseline.json").read_text())
            self.assertEqual(report["outcome"], "failed")
            self.assertNotEqual(report["baseline_status"], "complete")
            problems = bs.verify_report_stats(report)
            self.assertEqual([p for p in problems if "exceeds MAX_REPLACEMENTS" not in p], [])

            png_group = report["groups"][f"{os_key}_png"]
            self.assertEqual(png_group["statistics"]["duration"]["valid_runs"], 0)
            self.assertGreater(png_group["statistics"]["duration"]["excluded_runs"], 0)
            self.assertEqual(png_group["statistics"]["memory"]["valid_runs"], 0)
            for sample in png_group["raw_samples"]["duration"]:
                self.assertFalse(sample["valid"])
                self.assertFalse(sample["output_written"])

            if "desktop" in modes:
                d_group = report["groups"][f"{os_key}_desktop"]
                self.assertEqual(d_group["statistics"]["startup"]["valid_runs"], 0)
                self.assertGreater(d_group["statistics"]["startup"]["excluded_runs"], 0)
                self.assertEqual(d_group["statistics"]["memory"]["valid_runs"], 0)
                for sample in d_group["raw_samples"]["startup"]:
                    self.assertFalse(sample["valid"])


if __name__ == "__main__":
    unittest.main()
