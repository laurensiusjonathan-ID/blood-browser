"""Offline tests for macwin's window lookup retry: no osascript, no real waiting."""

import contextlib
import io
import subprocess
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import macwin

MISSING_WINDOW = (
    "99:115: execution error: System Events got an error: "
    "Can\u2019t get window 1 of application process 1 whose unix id = 16122. (-1719)"
)


def ok(stdout=""):
    return types.SimpleNamespace(returncode=0, stdout=stdout, stderr="")


def fail(stderr):
    return types.SimpleNamespace(returncode=1, stdout="", stderr=stderr)


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class WindowLookupRetryTests(unittest.TestCase):
    def window_bounds(self, run_mock, clock):
        with mock.patch.object(macwin.subprocess, "run", run_mock), \
                mock.patch.object(macwin, "time", clock), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            try:
                result, error = macwin.window_bounds(4242), None
            except macwin.MacWinError as e:
                result, error = None, e
        return result, error, err.getvalue()

    def test_window_bounds_retries_a_short_lookup_gap(self):
        run = mock.Mock(side_effect=[fail(MISSING_WINDOW), fail(MISSING_WINDOW), ok("10, 20, 640, 480")])
        result, error, err = self.window_bounds(run, FakeClock())
        self.assertIsNone(error)
        self.assertEqual(result, (10, 20, 640, 480))
        self.assertEqual(run.call_count, 3)
        self.assertIn("macwin: window lookup retried 2 times (window_bounds)", err)

    def test_window_bounds_gives_up_after_the_lookup_timeout(self):
        run = mock.Mock(side_effect=lambda *args, **kwargs: fail(MISSING_WINDOW))
        _, error, err = self.window_bounds(run, FakeClock())
        self.assertEqual(error.errclass, "window_bounds")
        self.assertEqual(error.detail, MISSING_WINDOW)
        self.assertEqual(str(error), f"window_bounds: {MISSING_WINDOW}")
        self.assertGreaterEqual(run.call_count, 20)
        self.assertLessEqual(run.call_count, 22)
        self.assertRegex(err, r"macwin: window lookup retried (20|21|22) times \(window_bounds\)")

    def test_give_up_stops_near_the_timeout(self):
        clock = FakeClock()
        run = mock.Mock(side_effect=lambda *args, **kwargs: fail(MISSING_WINDOW))
        self.window_bounds(run, clock)
        self.assertGreaterEqual(clock.now, macwin.WINDOW_LOOKUP_TIMEOUT_S)
        self.assertLessEqual(clock.now, macwin.WINDOW_LOOKUP_TIMEOUT_S + 2 * macwin.WINDOW_LOOKUP_POLL_S)

    def test_other_window_errors_raise_at_once(self):
        cases = (
            ("tcc", fail("execution error: You can\u2019t assistive access this. (1002)"), "tcc_accessibility"),
            ("other_text", fail("execution error: System Events got an error: AppleEvent timed out. (-1712)"),
             "window_bounds"),
            ("missing_process",
             fail("execution error: System Events got an error: Can\u2019t get application process 1 whose "
                  "unix id = 16122. Invalid index."), "window_bounds"),
            ("missing_button",
             fail("execution error: System Events got an error: Can\u2019t get button 1 of window 1 of "
                  "application process 1 whose unix id = 16122. (-1719)"), "window_bounds"),
        )
        for label, result, want_class in cases:
            with self.subTest(label):
                run = mock.Mock(return_value=result)
                _, error, err = self.window_bounds(run, FakeClock())
                self.assertEqual(run.call_count, 1, label)
                self.assertEqual(error.errclass, want_class, label)
                self.assertNotIn("macwin:", err, label)

    def test_timeout_raises_at_once(self):
        run = mock.Mock(side_effect=subprocess.TimeoutExpired(["osascript"], 30))
        _, error, err = self.window_bounds(run, FakeClock())
        self.assertEqual(run.call_count, 1)
        self.assertEqual(error.errclass, "window_bounds_failed")
        self.assertNotIn("macwin:", err)

    def test_resize_and_close_window_retry_a_short_lookup_gap(self):
        for what, call in (
            ("resize_window", lambda: macwin.resize_window(4242, 500, 370)),
            ("close_window", lambda: macwin.close_window(4242)),
        ):
            with self.subTest(what):
                run = mock.Mock(side_effect=[fail(MISSING_WINDOW), ok()])
                clock = FakeClock()
                with mock.patch.object(macwin.subprocess, "run", run), \
                        mock.patch.object(macwin, "time", clock), \
                        contextlib.redirect_stderr(io.StringIO()) as err:
                    call()
                self.assertEqual(run.call_count, 2)
                self.assertIn(f"macwin: window lookup retried 1 times ({what})", err.getvalue())

    def test_missing_first_button_is_not_retried(self):
        run = mock.Mock(return_value=fail(
            "execution error: System Events got an error: Can\u2019t get first button of window 1 of "
            "application process 1 whose unix id = 16122. (-1719)"))
        clock = FakeClock()
        with mock.patch.object(macwin.subprocess, "run", run), \
                mock.patch.object(macwin, "time", clock), \
                contextlib.redirect_stderr(io.StringIO()) as err, \
                self.assertRaises(macwin.MacWinError):
            macwin.close_window(4242)
        self.assertEqual(run.call_count, 1)
        self.assertNotIn("macwin:", err.getvalue())

    def test_success_on_the_first_try_prints_nothing(self):
        run = mock.Mock(return_value=ok("10, 20, 640, 480"))
        result, error, err = self.window_bounds(run, FakeClock())
        self.assertEqual(result, (10, 20, 640, 480))
        self.assertIsNone(error)
        self.assertEqual(run.call_count, 1)
        self.assertEqual(err, "")

    def test_other_error_class_with_matching_text_is_not_retried(self):
        error = macwin.MacWinError("window_bounds_failed", "Can\u2019t get window 1 of application process 1")
        with mock.patch.object(macwin, "_run", side_effect=error) as run, \
                contextlib.redirect_stderr(io.StringIO()) as err, \
                self.assertRaises(macwin.MacWinError) as caught:
            macwin.window_bounds(4242)
        self.assertIs(caught.exception, error)
        self.assertEqual(run.call_count, 1)
        self.assertNotIn("macwin:", err.getvalue())

    def test_retry_stops_by_elapsed_time_not_by_call_count(self):
        clock = FakeClock()

        def slow_fail(*args, **kwargs):
            clock.sleep(0.7)
            return fail(MISSING_WINDOW)

        run = mock.Mock(side_effect=slow_fail)
        _, error, err = self.window_bounds(run, clock)
        self.assertEqual(error.errclass, "window_bounds")
        self.assertEqual(run.call_count, 3)
        self.assertGreaterEqual(clock.now, macwin.WINDOW_LOOKUP_TIMEOUT_S)
        self.assertIn("macwin: window lookup retried 2 times (window_bounds)", err)

    def test_focus_app_is_not_retried(self):
        error = macwin.MacWinError("focus_app", "Can\u2019t get window 1 of application process 1")
        with mock.patch.object(macwin, "_run", side_effect=error) as run, \
                contextlib.redirect_stderr(io.StringIO()) as err, \
                self.assertRaises(macwin.MacWinError) as caught:
            macwin.focus_app(4242)
        self.assertIs(caught.exception, error)
        self.assertEqual(run.call_count, 1)
        self.assertNotIn("macwin:", err.getvalue())


if __name__ == "__main__":
    unittest.main()
