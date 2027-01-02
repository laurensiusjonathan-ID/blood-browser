"""Screen geometry, timing, profile selection and report integrity without a display."""

import contextlib
import io
import json
import os
import struct
import sys
import tempfile
import threading
import time
import unittest
import zlib
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import frame_checks as fc
import frame_platforms as platforms
import frame_probe as probe
from window_checks import write_png


class ReferenceTests(unittest.TestCase):
    def test_rect_in_device_pixels(self):
        self.assertEqual(fc.expected_page_rect(480, 360, 1000), [16, 60, 448, 284])
        self.assertEqual(fc.expected_page_rect(480, 360, 2000), [32, 120, 896, 568])
        self.assertEqual(fc.expected_page_rect(480, 360, 2000, 28000), [32, 176, 896, 512])
        self.assertEqual(fc.expected_page_rect(480, 360, 1000, 22500), [16, 83, 448, 261])

    def test_real_count_and_maximum_after_sample_limit(self):
        expected = bytes([0, 0, 0, 255]) * 100
        rgb = bytes([1, 0, 0]) * 99 + bytes([0, 0, 253])
        result = fc.compare_rect(rgb, 10, (0, 0, 10, 10), expected)
        self.assertEqual(result["bad_count"], 100)
        self.assertEqual(len(result["bad"]), 10)
        self.assertEqual(result["max_diff"], 253)

    def test_no_wrapping_across_scanlines(self):
        with self.assertRaises(ValueError):
            fc.compare_rect(bytes(24), 2, (1, 0, 3, 2), bytes(16))

    def test_only_display_p3_is_converted(self):
        for profile in ("DISPLAY P3", "display-p3", "Display P3.icc"):
            self.assertIs(fc.profile_converter(profile), fc.p3_to_srgb)
        for profile in ("sRGB IEC61966-2.1", "none", "DCI-P3", "Not Display P3", "Adobe RGB"):
            self.assertIsNone(fc.profile_converter(profile))

    def test_real_icc_description_takes_priority_over_keyword(self):
        def name(keyword, desc):
            text = desc.encode("utf-16-be")
            tag = b"mluc" + bytes(4) + struct.pack(">II4sII", 1, 12, b"enUS", len(text), 28) + text
            profile = bytes(128) + struct.pack(">I4sII", 1, b"desc", 144, len(tag)) + tag
            body = keyword + bytes(2) + zlib.compress(profile)
            png = b"\x89PNG\r\n\x1a\n" + struct.pack(">I", len(body)) + b"iCCP" + body + bytes(4)
            return fc.png_profile_name(png)

        self.assertEqual(name(b"ICC Profile", "Display P3"), "display p3")
        self.assertEqual(name(b"Display P3", "sRGB"), "srgb")

    def test_retries_use_the_profile_of_the_actual_matching_grab(self):
        conn = Mock(tolerance=2)
        rgb = bytes([100, 60, 90])
        conn.grab.side_effect = [platforms.Capture(1, 1, rgb, "display p3"),
                                 platforms.Capture(1, 1, rgb, "srgb")]
        with patch.object(probe.time, "sleep"):
            shot, result, count, settled = probe.grab_until_match(conn, [0, 0, 1, 1], rgb + b"\xff")
        self.assertEqual(count, 2)
        self.assertEqual(shot.profile, "srgb")
        self.assertEqual(result["max_diff"], 0)
        self.assertGreaterEqual(settled, 0.0)

    def test_no_retry_after_deadline(self):
        conn = Mock(tolerance=0)
        conn.grab.return_value = platforms.Capture(1, 1, bytes(3))
        with patch.object(probe.time, "monotonic", side_effect=[0, 2, 2, 2]):
            _, result, count, settled = probe.grab_until_match(conn, [0, 0, 1, 1], b"\x01\0\0\xff")
        self.assertEqual(count, 1)
        self.assertEqual(result["bad_count"], 1)
        self.assertEqual(settled, 2000.0)


class FakeMacWin:
    def __init__(self, density, extra=0):
        self.bounds = (50, 79, 480, 360 + extra)
        self.density = density

    def window_bounds(self, pid):
        return self.bounds

    def resize_window(self, pid, w, h):
        self.bounds = (*self.bounds[:2], w, h)

    def capture_region(self, x, y, w, h, path):
        self.region = x, y, w, h
        width, height = w * self.density, h * self.density
        write_png(path, width, height, bytes(width * height * 3))


def pattern_row(width):
    """Checkerboard columns: a one-pixel shift changes every pixel."""
    return bytes(v for c in range(width) for v in ((c % 2) * 3,) * 3)


class FakeWatchMacWin:
    """Bounds lookups are counted; grabs flip to a different image once gone.

    While gone is set, window_bounds raises (only reachable when the watch
    still looks up per grab) and capture_region returns different pixels
    (only reachable when the watch uses a fixed area), so exactly one of the
    two code paths can observe the disappearance. While moved is set, a
    capture that is not at the window's current position shows a
    one-pixel-shifted pattern (first_moved_grab, then second_moved_grab):
    the fixed-area watch always captures stale positions, while per-grab
    lookups keep up with the move and can shift at most the one grab that
    was already in flight.
    """

    def __init__(self):
        self.bounds = (50, 79, 480, 360)
        self.home = (50, 79)
        self.density = 1
        self.gone = threading.Event()
        self.first_gone_grab = threading.Event()
        self.gone_raised = threading.Event()
        self.moved = threading.Event()
        self.first_moved_grab = threading.Event()
        self.second_moved_grab = threading.Event()
        self.arm_event = None  # set by a test to hold a watch capture until it is done
        self.settle = threading.Event()
        self.lookups = 0
        self.grabs = 0

    def window_bounds(self, pid):
        self.lookups += 1
        if self.gone.is_set():
            self.gone_raised.set()
            raise RuntimeError("window disappeared")
        return self.bounds

    def capture_region(self, x, y, w, h, path):
        self.grabs += 1
        if self.arm_event is not None and self.grabs >= 2:
            self.arm_event.wait(5)
        row = pattern_row(w)
        shifted = bytes(v for c in range(w) for v in (((c + 1) % 2) * 3,) * 3)
        stale = self.moved.is_set() and (x, y) != tuple(self.bounds[:2])
        if self.gone.is_set():
            pixels = b"\x09" * (w * h * 3)
        elif stale:
            pixels = shifted * h
            if self.first_moved_grab.is_set():
                self.second_moved_grab.set()
            else:
                self.first_moved_grab.set()
        else:
            pixels = row * h
        write_png(path, w, h, pixels)
        if self.gone.is_set():
            self.first_gone_grab.set()
        if self.grabs >= 4:  # the construction grab is the first one
            self.settle.set()


class SimpleApp:
    def __init__(self):
        self.proc = Mock()
        self.proc.poll.return_value = None
        self.sent = []

    def send(self, line):
        self.sent.append(line)

    def event(self, name, action=None, timeout=5):
        return {"event": name, "action": action, "reason": "",
                "frame_id": 7, "frame_sha": 11, "rect": [4, 4, 8, 8]}


class MacTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.screens = Path(tmp.name)

    def test_retina_capture_and_resize_use_points_for_system_events(self):
        mac = FakeMacWin(2)
        conn = platforms.MacGrabber(mac, 3, self.screens, "retina")
        self.assertEqual(conn.scale, 2)
        self.assertEqual(mac.region, (50, 79, 480, 360))
        scenario = probe.Scenario(None, conn, {"titlebar_milli": 28000}, "", self.screens)
        self.assertEqual(scenario.page(480, 360), [32, 176, 896, 512])
        conn.resize(1000, 740)
        self.assertEqual(mac.bounds, (50, 79, 500, 370))
        shot = conn.grab()
        self.assertEqual((shot.width, shot.height), (1000, 740))
        self.assertEqual(scenario.page(500, 370), [32, 176, 936, 532])

    def test_outer_decoration_and_content_inset_are_applied_once(self):
        mac = FakeMacWin(1, extra=20)
        conn = platforms.MacGrabber(mac, 3, self.screens, "standard")
        self.assertEqual(mac.region, (50, 99, 480, 360))
        scenario = probe.Scenario(None, conn, {"titlebar_milli": 24000}, "", self.screens)
        self.assertEqual(scenario.page(480, 360), [16, 84, 448, 260])
        conn.resize(500, 370)
        self.assertEqual(mac.bounds, (50, 79, 500, 390))

    def test_zoom_halves_logical_size_without_resampling(self):
        mac = FakeMacWin(1)
        conn = platforms.MacGrabber(mac, 3, self.screens, "zoom", ui_scale=2)
        scenario = probe.Scenario(None, conn, {"titlebar_milli": 14000}, "", self.screens)
        self.assertEqual(scenario.page(480, 360), [32, 148, 416, 180])
        conn.resize(500, 370)
        self.assertEqual(mac.bounds, (50, 79, 500, 370))
        self.assertEqual(scenario.page(500, 370), [32, 148, 436, 190])
        mac.density = 2
        with self.assertRaises(platforms.CaptureScaleError):
            conn.grab()

    def test_unavailable_zoom_is_untested_and_nonzero_exit_is_failed(self):
        mac = FakeMacWin(1)
        mac.focus_app = Mock()
        for rc, outcome in [(0, "untested"), (1, "failed")]:
            app = Mock()
            app.event.return_value = {"scale_milli": 1000}
            app.wait_exit.return_value = rc
            with patch.dict(sys.modules, macwin=mac), patch.object(
                platforms, "application", side_effect=lambda *args: contextlib.nullcontext(app)
            ):
                cases, _ = platforms.macos_run(self.screens, lambda *args: ([], []))
            self.assertEqual(cases[0]["outcome"], outcome)
            self.assertIn("untested_reason", cases[0]["observed"])

    def test_watch_reports_a_window_that_disappears(self):
        mac = FakeWatchMacWin()
        conn = platforms.MacGrabber(mac, 3, self.screens, "gone")
        before = platforms.Capture(480, 360, pattern_row(480) * 360)
        with conn.watch([4, 4, 8, 8]) as watch:
            mac.gone.set()
            deadline = time.monotonic() + 5
            while not (mac.first_gone_grab.is_set() or mac.gone_raised.is_set()):
                if time.monotonic() >= deadline:
                    raise AssertionError("recorder never observed the disappearance")
                time.sleep(0.01)
        mac.gone.clear()
        after = conn.grab()
        # The steady check Scenario.unchanged applies to the recorded frames.
        steady = (watch.frames >= conn.watch_min_frames and watch.changed_frames == 0
                  and not probe.watched_changes(watch.first, before, [4, 4, 8, 8]))
        self.assertGreaterEqual(watch.frames, conn.watch_min_frames)
        self.assertFalse(steady)
        self.assertGreaterEqual(watch.changed_frames, 1)
        self.assertEqual(probe.changes(before, after, [4, 4, 8, 8]), [])

    def test_watch_looks_up_the_window_once(self):
        mac = FakeWatchMacWin()
        conn = platforms.MacGrabber(mac, 3, self.screens, "once")
        lookups = mac.lookups
        with conn.watch([4, 4, 8, 8]) as watch:
            if not mac.settle.wait(5):
                raise AssertionError("recorder never made three grabs")
        self.assertGreaterEqual(watch.frames, 3)
        self.assertEqual(mac.lookups - lookups, 1)

    def test_untouched_window_still_passes(self):
        mac = FakeWatchMacWin()
        conn = platforms.MacGrabber(mac, 3, self.screens, "steady")
        lookups = mac.lookups
        app = SimpleApp()
        scenario = probe.Scenario(app, conn, {"titlebar_milli": 0}, "t", self.screens)
        scenario.step = "check"
        before = platforms.Capture(480, 360, pattern_row(480) * 360)
        previous = app.event("present")

        def send_and_wait():
            app.send("bad short")
            if not mac.settle.wait(5):
                raise AssertionError("recorder never made three grabs")
            return app.event("rejected")

        with patch.object(probe.time, "sleep"):
            scenario.unchanged(before, [4, 4, 8, 8], previous, "", send_and_wait)
        self.assertEqual(scenario.cases[-1]["outcome"], "passed")
        # One lookup for the watch and one for the live grab unchanged makes afterwards.
        self.assertEqual(mac.lookups - lookups, 2)

    def test_watch_reports_a_window_that_moves(self):
        mac = FakeWatchMacWin()
        conn = platforms.MacGrabber(mac, 3, self.screens, "moved")
        with conn.watch([4, 4, 8, 8]) as watch:
            mac.bounds = (51, 79, 480, 360)
            mac.moved.set()
            deadline = time.monotonic() + 5
            while not mac.second_moved_grab.is_set():
                if time.monotonic() >= deadline:
                    raise AssertionError("recorder never grabbed the moved window twice")
                time.sleep(0.01)
        self.assertGreaterEqual(watch.frames, conn.watch_min_frames)
        self.assertGreaterEqual(watch.changed_frames, 1)


class FailureTests(unittest.TestCase):
    def test_exception_is_filtered_and_next_scale_still_writes_report(self):
        def broken():
            raise RuntimeError("synthetic private input")

        def driver(*args):
            cases, events = [], []
            platforms.run_plan(cases, events, "scale1", broken)
            platforms.run_plan(cases, events, "scale2", lambda: ([{"id": "ok", "outcome": "passed"}], []))
            return cases, events

        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {probe.XVFB_GUARD: "1"}), \
                patch.object(probe.common, "os_key", return_value="linux"), \
                patch.object(probe.common, "exit_on_signals"), patch.object(probe.window_probe, "build_app"), \
                patch.object(platforms, "linux_run", driver), contextlib.redirect_stderr(io.StringIO()) as err, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            path = Path(tmp) / "result.json"
            self.assertEqual(probe.main(["--out", str(path)]), 1)
            data = path.read_text()
            self.assertNotIn("synthetic private input", data + err.getvalue() + out.getvalue())
            report = json.loads(data)
            self.assertEqual(report["outcome"], "failed")
            self.assertEqual([c["outcome"] for c in report["cases"]], ["failed", "passed"])


class MacLikeError(Exception):
    def __init__(self, errclass, detail):
        super().__init__(f"{errclass}: {detail}")
        self.errclass = errclass
        self.detail = detail


class FailedCaseTests(unittest.TestCase):
    """A failed case names the helper and why it failed, without leaking text."""

    def test_helper_error_names_class_and_detail(self):
        observed = platforms.failed_case(
            "t", MacLikeError("capture_failed", "could not create image from rect"))["observed"]
        self.assertEqual(observed["error"], "MacLikeError")
        self.assertEqual(observed["error_class"], "capture_failed")
        self.assertEqual(observed["error_detail"], "could not create image from rect")

    def test_paths_in_the_detail_are_replaced(self):
        error = MacLikeError("window_bounds", "unparsable output: /Users/agent/private/shot.png")
        detail = platforms.failed_case("t", error)["observed"]["error_detail"]
        self.assertIn("<path>", detail)
        self.assertNotIn("/Users", detail)
        self.assertNotIn("agent", detail)

    def test_long_or_multiline_detail_is_one_line_of_at_most_120(self):
        long = platforms.failed_case("t", MacLikeError("capture_failed", "y" * 300))["observed"]["error_detail"]
        multiline = platforms.failed_case(
            "t", MacLikeError("capture_failed", "/tmp/one/" + "b" * 200 + "\nsecond line"))["observed"]["error_detail"]
        self.assertEqual(long, "y" * 120)
        self.assertEqual(multiline, "<path>")
        self.assertNotIn("\n", long + multiline)

    def test_empty_detail_leaves_the_key_out(self):
        observed = platforms.failed_case("t", MacLikeError("capture_failed", "  \n "))["observed"]
        self.assertEqual(observed, {"error": "MacLikeError", "error_class": "capture_failed"})

    def test_plain_value_error_has_only_error(self):
        observed = platforms.failed_case("t", ValueError("boom"))["observed"]
        self.assertEqual(observed, {"error": "ValueError"})

    def test_failure_line_prints_name_and_class_never_the_detail(self):
        def broken():
            raise MacLikeError("capture_failed", "could not create image from rect")

        def driver(*args):
            cases, events = [], []
            platforms.run_plan(cases, events, "scale1", broken)
            return cases, events

        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {probe.XVFB_GUARD: "1"}), \
                patch.object(probe.common, "os_key", return_value="linux"), \
                patch.object(probe.common, "exit_on_signals"), patch.object(probe.window_probe, "build_app"), \
                patch.object(platforms, "linux_run", driver), contextlib.redirect_stderr(io.StringIO()) as err, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            path = Path(tmp) / "result.json"
            self.assertEqual(probe.main(["--out", str(path)]), 1)
            detail_in_report = json.loads(path.read_text())["cases"][0]["observed"]["error_detail"]
        self.assertIn("FAIL scale1 MacLikeError capture_failed", err.getvalue())
        self.assertNotIn("could not create image from rect", err.getvalue() + out.getvalue())
        self.assertEqual(detail_in_report, "could not create image from rect")


class FakeWatchConn:
    tolerance = 0
    ui_scale = 1
    scale = 1
    watch_min_frames = 10
    watch_max_gap_ms = 100

    def __init__(self, watch, grab, gap_limit=100):
        self.watch_result = watch
        self.grab_shot = grab
        self.watch_max_gap_ms = gap_limit
        self.watched_rect = None
        self.watching = False

    @contextlib.contextmanager
    def watch(self, rect):
        self.watched_rect = rect
        self.watching = True
        try:
            yield self.watch_result
        finally:
            self.watching = False

    def grab(self):
        return self.grab_shot


class FakeWatchApp:
    def __init__(self, conn):
        self.conn = conn
        self.proc = Mock()
        self.proc.poll.return_value = None
        self.sent_during_watch = []

    def send(self, line):
        self.sent_during_watch.append(self.conn.watching)

    def event(self, name, action=None, timeout=5):
        return {"event": name, "action": action, "reason": "",
                "frame_id": 7, "frame_sha": 11, "rect": [4, 4, 8, 8]}


class UnchangedTests(unittest.TestCase):
    """A refused frame visible for a moment must fail the case (E00-REQ-08)."""

    SIZE = 20
    RECT = [4, 4, 8, 8]

    def make(self, watch, gap_limit=100):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        rgb = bytes(self.SIZE * self.SIZE * 3)
        conn = FakeWatchConn(watch, platforms.Capture(self.SIZE, self.SIZE, rgb), gap_limit)
        app = FakeWatchApp(conn)
        scenario = probe.Scenario(app, conn, {"titlebar_milli": 0}, "t", Path(tmp.name))
        scenario.step = "check"
        return scenario, app

    @staticmethod
    def steady_watch(frames=40, changed=0):
        first = bytes(8 * 8 * 3)
        return platforms.Watch(frames=frames, changed_frames=changed, first=first,
                               first_changed=b"\x09" * len(first) if changed else b"")

    def run_unchanged(self, watch, gap_limit=100):
        scenario, app = self.make(watch, gap_limit)
        before = platforms.Capture(self.SIZE, self.SIZE, bytes(self.SIZE * self.SIZE * 3))
        previous = app.event("present")

        def send_and_wait():
            app.send("bad short")
            return app.event("rejected")

        with patch.object(probe.time, "sleep"):
            scenario.unchanged(before, self.RECT, previous, "", send_and_wait)
        return scenario, app

    def test_command_is_sent_inside_the_watch(self):
        scenario, app = self.run_unchanged(self.steady_watch())
        conn = scenario.conn
        self.assertEqual(conn.watched_rect, self.RECT)
        self.assertTrue(app.sent_during_watch)
        self.assertFalse(conn.watching)

    def test_one_changed_frame_among_many_fails(self):
        scenario, _ = self.run_unchanged(self.steady_watch(changed=1))
        case = scenario.cases[-1]
        self.assertEqual(case["outcome"], "failed")
        self.assertEqual(case["observed"]["frames_watched"], 40)
        self.assertEqual(case["observed"]["changed_frames"], 1)

    def test_no_change_passes(self):
        scenario, _ = self.run_unchanged(self.steady_watch())
        case = scenario.cases[-1]
        self.assertEqual(case["outcome"], "passed")
        self.assertEqual(case["observed"]["frames_watched"], 40)
        self.assertEqual(case["observed"]["changed_frames"], 0)
        self.assertEqual(case["observed"]["first_frame_changes"], [])

    def test_too_few_frames_fails(self):
        scenario, _ = self.run_unchanged(self.steady_watch(frames=5))
        case = scenario.cases[-1]
        self.assertEqual(case["outcome"], "failed")
        self.assertEqual(case["observed"]["frames_watched"], 5)

    def test_first_frame_differing_from_before_fails(self):
        watch = self.steady_watch()
        watch.first = b"\x01" * len(watch.first)
        scenario, _ = self.run_unchanged(watch)
        self.assertEqual(scenario.cases[-1]["outcome"], "failed")

    def test_gap_over_the_limit_fails(self):
        watch = self.steady_watch()
        watch.max_gap_ms = 150.0
        scenario, _ = self.run_unchanged(watch)
        case = scenario.cases[-1]
        self.assertEqual(case["outcome"], "failed")
        self.assertEqual(case["observed"]["max_gap_ms"], 150.0)
        self.assertEqual(case["observed"]["watch_max_gap_ms"], 100)

    def test_gap_passes_when_the_grabber_has_no_limit(self):
        watch = self.steady_watch()
        watch.max_gap_ms = 375.0
        scenario, _ = self.run_unchanged(watch, gap_limit=None)
        case = scenario.cases[-1]
        self.assertEqual(case["outcome"], "passed")
        self.assertEqual(case["observed"]["max_gap_ms"], 375.0)
        self.assertIsNone(case["observed"]["watch_max_gap_ms"])


class BodyError(Exception):
    pass


class FakeRecorder:
    """A process whose stdout hands out raw rgb24 frames.

    poll() answers `poll_result` from the start; the stream hands out its
    frames and then ends, so the reader sees EOF while poll_result still says
    the process runs.
    """

    def __init__(self, frames, poll_result=None, stream=None):
        self.stdout = stream if stream is not None else io.BytesIO(frames)
        self.poll_result = poll_result
        self.terminated = False
        self.killed = False

    def poll(self):
        return self.poll_result

    def terminate(self):
        self.terminated = True

    def wait(self, timeout=None):
        return 0

    def kill(self):
        self.killed = True


class PausedStream:
    """BytesIO that stalls once before handing out its second read."""

    def __init__(self, frames, pause_s):
        self.buf = io.BytesIO(frames)
        self.reads = 0
        self.pause_s = pause_s

    def read(self, n):
        if self.reads == 1:
            time.sleep(self.pause_s)
        data = self.buf.read(n)
        if data:
            self.reads += 1
        return data

    def close(self):
        pass


class LinuxWatchTests(unittest.TestCase):
    def test_watch_stops_its_process_when_the_body_raises(self):
        size = 4 * 4 * 3
        recorder = FakeRecorder(bytes(size) + b"\x11" * size + bytes(size))
        grabber = platforms.LinuxGrabber.__new__(platforms.LinuxGrabber)
        with patch.dict(os.environ, {"DISPLAY": ":99"}), \
                patch.object(platforms.subprocess, "Popen", return_value=recorder) as popen:
            with self.assertRaises(BodyError):
                with grabber.watch([0, 0, 4, 4]) as watch:
                    deadline = time.monotonic() + 2
                    while watch.frames < 3 and time.monotonic() < deadline:
                        time.sleep(0.01)
                    self.assertEqual(watch.frames, 3)
                    self.assertEqual(watch.changed_frames, 1)
                    self.assertEqual(watch.first_changed, b"\x11" * size)
                    raise BodyError
        self.assertTrue(recorder.terminated)
        self.assertFalse(recorder.killed)
        argv = popen.call_args[0][0]
        self.assertIn("-video_size", argv)
        self.assertIn("4x4", argv)
        self.assertEqual(argv[argv.index("-i") + 1], ":99+0,0")

    def test_recorder_ended_while_the_body_still_runs_raises(self):
        size = 4 * 4 * 3
        recorder = FakeRecorder(bytes(size) * 10, poll_result=0)
        grabber = platforms.LinuxGrabber.__new__(platforms.LinuxGrabber)
        with patch.dict(os.environ, {"DISPLAY": ":99"}), \
                patch.object(platforms.subprocess, "Popen", return_value=recorder):
            with self.assertRaises(RuntimeError) as caught:
                with grabber.watch([0, 0, 4, 4]) as watch:
                    deadline = time.monotonic() + 2
                    while watch.frames < 10 and time.monotonic() < deadline:
                        time.sleep(0.01)
                    self.assertEqual(watch.frames, 10)
                    time.sleep(0.05)
        self.assertIn("recorder stopped early", str(caught.exception))
        self.assertTrue(recorder.terminated)

    def test_time_after_the_last_frame_counts_into_the_gap(self):
        size = 4 * 4 * 3
        recorder = FakeRecorder(bytes(size) * 2)
        grabber = platforms.LinuxGrabber.__new__(platforms.LinuxGrabber)
        with patch.dict(os.environ, {"DISPLAY": ":99"}), \
                patch.object(platforms.subprocess, "Popen", return_value=recorder):
            with grabber.watch([0, 0, 4, 4]) as watch:
                deadline = time.monotonic() + 2
                while watch.frames < 2 and time.monotonic() < deadline:
                    time.sleep(0.01)
                time.sleep(0.12)
        self.assertEqual(watch.frames, 2)
        self.assertGreaterEqual(watch.max_gap_ms, 120.0)

    def test_a_pause_between_frames_shows_even_when_frames_come_in_a_burst(self):
        size = 4 * 4 * 3
        recorder = FakeRecorder(bytes(size), stream=PausedStream(bytes(size) * 3, 0.08))
        grabber = platforms.LinuxGrabber.__new__(platforms.LinuxGrabber)
        with patch.dict(os.environ, {"DISPLAY": ":99"}), \
                patch.object(platforms.subprocess, "Popen", return_value=recorder):
            with grabber.watch([0, 0, 4, 4]) as watch:
                deadline = time.monotonic() + 2
                while watch.frames < 3 and time.monotonic() < deadline:
                    time.sleep(0.01)
        self.assertEqual(watch.frames, 3)
        self.assertGreaterEqual(watch.max_gap_ms, 75.0)
        self.assertLess(watch.max_gap_ms, 200.0)


if __name__ == "__main__":
    unittest.main()
