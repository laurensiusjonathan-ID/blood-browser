"""Unit tests for the pure parts of tools/window_probe.py (E00-S3).

Pixel diff inside a rectangle, event-line parsing, the typed-text log leak
rejection, and the PNG round trip. Pure Python: no compiler, no display.
"""

import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import window_probe  # noqa: E402

TYPED_CHAR = "a"


def rgb_screen(width, height, color):
    return bytes(color) * (width * height)


class DiffPixelsTestCase(unittest.TestCase):
    def test_diff_inside_rectangle_only(self):
        w, h = 16, 12
        a = rgb_screen(w, h, (10, 20, 30))
        b = bytearray(a)
        # One changed pixel inside the rect, one outside.
        inside = (5 * 3) + (6 * w * 3)
        outside = (1 * 3) + (1 * w * 3)
        b[inside:inside + 3] = bytes((200, 200, 200))
        b[outside:outside + 3] = bytes((1, 2, 3))
        changed = window_probe.diff_pixels(a, bytes(b), w, (2, 2, 10, 10))
        self.assertEqual(changed, [(5, 6)])

    def test_empty_rect_has_no_diffs(self):
        a = rgb_screen(8, 8, (0, 0, 0))
        self.assertEqual(window_probe.diff_pixels(a, a, 8, (3, 3, 3, 3)), [])

    def test_all_pixels_changed_inside(self):
        w, h = 4, 4
        a = rgb_screen(w, h, (0, 0, 0))
        b = rgb_screen(w, h, (255, 255, 255))
        changed = window_probe.diff_pixels(a, b, w, (0, 0, w, h))
        self.assertEqual(len(changed), w * h)


class ParseEventLineTestCase(unittest.TestCase):
    def test_parses_event_and_t_ms(self):
        ev = window_probe.parse_event_line('{"event":"first_char","t_ms":12,"len":1}')
        self.assertEqual(ev, {"event": "first_char", "t_ms": 12, "len": 1})

    def test_rejects_garbage(self):
        self.assertIsNone(window_probe.parse_event_line("event=open t_ms=1"))
        self.assertIsNone(window_probe.parse_event_line("not json {"))
        self.assertIsNone(window_probe.parse_event_line('{"t_ms":5}'))
        self.assertIsNone(window_probe.parse_event_line('{"event":"","t_ms":5}'))
        self.assertIsNone(window_probe.parse_event_line('{"event":"open"}'))
        self.assertIsNone(window_probe.parse_event_line('{"event":"open","t_ms":-1}'))
        self.assertIsNone(window_probe.parse_event_line("[1,2]"))


class TypedTextLeakTestCase(unittest.TestCase):
    def test_clean_json_events_do_not_leak(self):
        lines = [
            '{"event":"open","t_ms":0,"w":640,"h":480,"scale_milli":1000}',
            '{"event":"first_frame","t_ms":46,"focused":true,"field_pt":[16,16,608,32]}',
            '{"event":"first_char","t_ms":120,"len":1}',
            '{"event":"resize","t_ms":200,"w":600,"h":440,"scale_milli":1000}',
            '{"event":"close","t_ms":300,"reason":"closed"}',
            "ui linux: some diagnostic",
        ]
        self.assertEqual(window_probe.log_leaks_typed_text(lines, TYPED_CHAR), [])

    def test_value_key_rejected_even_for_single_char(self):
        lines = ['{"event":"changed","t_ms":1,"value":"a"}']
        self.assertEqual(window_probe.log_leaks_typed_text(lines, TYPED_CHAR), lines)

    def test_multichar_typed_text_rejected_anywhere(self):
        lines = ["ui: user typed secret", '{"event":"x","t_ms":1}']
        self.assertEqual(window_probe.log_leaks_typed_text(lines, "secret"), lines)

    def test_multichar_absent_passes(self):
        lines = ['{"event":"first_char","t_ms":1,"len":6}']
        self.assertEqual(window_probe.log_leaks_typed_text(lines, "secret"), [])

    def test_app_text_on_stderr_or_in_the_close_reason_is_rejected(self):
        for line in ("desktop: field text is a", "typed: a",
                     '{"event":"close","t_ms":1,"reason":"a"}',
                     '{"event":"first_frame","t_ms":1,"gpu_us":"a"}',
                     '{"event":"first_frame","t_ms":1,"field_pt":[1,2,3,"a"]}',
                     '{"event":"first_char","t_ms":1,"len":true}'):
            self.assertEqual(window_probe.log_leaks_typed_text([line], TYPED_CHAR), [line])
        # The no-display case types nothing and needs this diagnostic.
        self.assertEqual(window_probe.log_leaks_typed_text(["desktop: window_unavailable"], ""), [])

    def test_only_known_event_keys_are_safe_for_both_inputs(self):
        for typed in ("a", "W"):
            lines = [
                '{"event":"first_char","t_ms":1,"len":1,"ch":"' + typed + '"}',
                '{"event":"unknown","t_ms":1}',
                '{"event":"first_frame","t_ms":2,"len":0}',
                '{"event":"open","t_ms":3,"extra":null}',
                typed,
            ]
            self.assertEqual(window_probe.log_leaks_typed_text(lines, typed), lines)
            self.assertEqual(window_probe.log_leaks_typed_text(
                ['{"event":"first_frame","t_ms":1,"gpu_us":34,"focused":true}'], typed), [])


class WindowCaseTests(unittest.TestCase):
    def test_native_sizes_and_report_must_agree(self):
        event = {"w": 640, "h": 480}
        for scale in (1, 2):
            size = (640 * scale, 480 * scale)
            self.assertTrue(window_probe.sizes_match(event, size, (600, 440), scale))
            self.assertFalse(window_probe.sizes_match(event, (500, 300), (600, 440), scale))
            self.assertFalse(window_probe.sizes_match(event, size, size, scale))
            self.assertFalse(window_probe.sizes_match({}, size, (600, 440), scale))

    def test_resized_field_preserves_padding_in_points(self):
        field = window_probe.resized_field((16, 44, 608, 32), -40)
        self.assertEqual(field, (16, 44, 568, 32))
        self.assertEqual(window_probe.field_rect_px(2, 4, field, 2000), (34, 92, 1170, 156))

    def test_crop_ignores_position_and_requires_wider_reopen(self):
        cases = [{"id": name, "outcome": "passed"} for name in ("window_open", "window_reopen")]
        first = {x: [1, 2] for x in range(4, 10)}
        for width, rows, expected, different in [
            (6, [1, 2], "failed", False),
            (10, [1, 2], "failed", True),  # w for W: wider, but no taller
            (6, [3], "failed", True),
            (5, [3], "failed", True),
            (10, [1, 2, 3], "passed", True),
        ]:
            second = {x: rows for x in range(width)}
            case = window_probe.typed_characters_differ(cases, {"open": first, "reopen": second})
            self.assertEqual(case["outcome"], expected)
            self.assertEqual(case["observed"]["different"], different)

    def test_comparison_requires_both_window_runs(self):
        for outcome in ("untested", "failed"):
            for tag in ("window_open", "window_reopen"):
                cases = [{"id": tag, "outcome": outcome}]
                result = window_probe.typed_characters_differ(cases, {})
                self.assertEqual(result["outcome"], outcome)

    def test_exit_requires_native_evidence_but_allows_no_server_untested(self):
        names = ["window_open", "window_reopen", "typed_characters_differ"]
        cases = [{"id": name, "outcome": "passed"} for name in names]
        cases.append({"id": "req06_no_window_server", "outcome": "untested"})
        self.assertEqual(window_probe.exit_code(cases), 0)
        for case in cases[:3]:
            case["outcome"] = "untested"
            self.assertEqual(window_probe.exit_code(cases), 3)
            case["outcome"] = "failed"
            self.assertEqual(window_probe.exit_code(cases), 1)
            case["outcome"] = "passed"
        self.assertEqual(window_probe.exit_code([]), 3)

    def test_mac_permission_denial_propagates_to_report_and_exit(self):
        import json
        import macwin

        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(window_probe.common, "os_key", return_value="macos"), \
                mock.patch.object(window_probe.common, "exit_on_signals"), \
                mock.patch.object(window_probe, "build_app"), \
                mock.patch.object(window_probe, "App") as app, \
                mock.patch.object(window_probe, "extra_argument", return_value={
                    "id": "extra_argument", "outcome": "passed"}), \
                mock.patch.object(macwin, "focus_app", side_effect=macwin.MacWinError(
                    "tcc_accessibility", "not allowed assistive access")), \
                mock.patch("builtins.print"):
            app.return_value.wait_event.return_value = (0, {"focused": True})
            self.assertEqual(window_probe.main(["--out", d]), 3)
            report = json.loads((Path(d) / "window.json").read_text())
            self.assertEqual(report["outcome"], "untested")
            self.assertEqual([case["outcome"] for case in report["cases"]],
                             ["untested"] * 3 + ["passed", "untested"])
            self.assertEqual(app.return_value.kill.call_count, 2)

    def test_build_failure_removes_only_previous_window_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            (out / "screens").mkdir()
            files = [out / "window.json", out / "screens/old.png", out / "other.json"]
            for path in files:
                path.touch()
            with mock.patch.object(window_probe.common, "os_key", return_value="macos"), \
                    mock.patch.object(window_probe.common, "exit_on_signals"), \
                    mock.patch.object(window_probe, "build_app", side_effect=SystemExit(2)), \
                    self.assertRaises(SystemExit):
                window_probe.main(["--out", d])
            self.assertEqual([path.exists() for path in files], [False, False, True])

    def test_either_output_pipe_left_open_fails(self):
        for which in ("_t_out", "_t_err"):
            app = mock.Mock()
            app._t_out.is_alive.return_value = app._t_err.is_alive.return_value = False
            getattr(app, which).is_alive.return_value = True
            with self.assertRaisesRegex(RuntimeError, "a process still holds the app's output"):
                window_probe.App.wait_exit(app)


    def test_failed_xvfb_run_leaves_no_old_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            (out / "screens").mkdir()
            files = [out / "window.json", out / "screens/old.png"]
            for path in files:
                path.touch()
            with mock.patch.object(window_probe.common, "os_key", return_value="linux"), \
                    mock.patch.object(window_probe.common, "exit_on_signals"), \
                    mock.patch.dict(os.environ, {window_probe.XVFB_GUARD: ""}), \
                    mock.patch.object(window_probe, "reexec_under_xvfb", return_value=3):
                self.assertEqual(window_probe.main(["--out", d]), 3)
            self.assertEqual([path.exists() for path in files], [False, False])

    def test_detached_child_without_our_output_fails_and_is_stopped(self):
        # Python, because macOS hides the environment of its own /bin/sleep.
        script = ("import subprocess, sys; n = subprocess.DEVNULL; subprocess.Popen([sys.executable, '-c', "
                  "'import time; time.sleep(30)'], stdin=n, stdout=n, stderr=n, start_new_session=True)")
        app = window_probe.App([sys.executable, "-c", script], window_probe.common.child_env())
        try:
            with self.assertRaisesRegex(RuntimeError, "still running"):
                app.wait_exit()
        finally:
            app.kill()
            app.proc.stdout.close()
            app.proc.stderr.close()
        deadline = time.monotonic() + 5
        while window_probe.processes_with_mark(app.mark) and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(window_probe.processes_with_mark(app.mark), [])


class ClearScreensTestCase(unittest.TestCase):
    def test_cleanup_keeps_frame_probe_screenshots(self):
        with tempfile.TemporaryDirectory() as d:
            screens = Path(d)
            window = screens / "open_initial.png"
            frame = screens / "frame_initial.png"
            for path in (window, frame):
                path.touch()
            window_probe.clear_window_screens(screens)
            self.assertFalse(window.exists())
            self.assertTrue(frame.exists())


class ChangedColumnBandTestCase(unittest.TestCase):
    def test_empty_change_has_no_band(self):
        self.assertIsNone(window_probe.changed_column_band([]))

    def test_band_measures_caret_like_column(self):
        band = window_probe.changed_column_band([(10, 5), (11, 6), (10, 7)])
        self.assertEqual(window_probe.band_width(band), 2)
        self.assertLessEqual(
            window_probe.band_width(band), window_probe.CARET_MAX_BAND_PX
        )

    def test_glyph_band_is_wider_than_caret(self):
        band = window_probe.changed_column_band([(16, y) for y in range(4, 20)] + [(20, y) for y in range(6, 18)])
        self.assertEqual(window_probe.band_width(band), 5)
        self.assertGreater(
            window_probe.band_width(band), window_probe.CARET_MAX_BAND_PX
        )


class InkColumnsTestCase(unittest.TestCase):
    """Erasing the placeholder changes many pixels but leaves only the caret."""

    RECT = (0, 0, 60, 20)

    def field(self, columns):
        rgb = bytearray(rgb_screen(60, 20, (38, 38, 43)))
        for x in columns:
            for y in range(6, 14):
                at = (y * 60 + x) * 3
                rgb[at:at + 3] = bytes((249, 249, 249))
        return bytes(rgb)

    def test_erased_placeholder_with_only_a_caret_is_not_a_character(self):
        before, after = self.field(range(8, 50)), self.field((8, 9))
        band = window_probe.changed_column_band(window_probe.diff_pixels(before, after, 60, self.RECT))
        self.assertGreater(window_probe.band_width(band), window_probe.caret_limit(1))
        self.assertLessEqual(
            window_probe.ink_columns(after, 60, self.RECT, 1), window_probe.caret_limit(1)
        )

    def test_drawn_character_leaves_ink(self):
        after = self.field((9, 10, 11, 12, 13, 14, 16, 17))
        self.assertGreater(
            window_probe.ink_columns(after, 60, self.RECT, 1), window_probe.caret_limit(1)
        )

    def test_caret_limit_follows_the_display_scale(self):
        self.assertEqual(window_probe.caret_limit(2), 6)

    def test_glyph_survives_resize_but_black_wrong_and_clipped_frames_fail(self):
        rect = (0, 0, 44, 32)

        def frame(field_width=44, glyph_width=8, caret=False):
            data = bytearray()
            for y in range(32):
                for x in range(60):
                    ink = (8 <= x < 8 + glyph_width and 12 <= y < 20)
                    ink |= caret and x == 13 and 8 <= y < 24
                    data.extend(bytes([255 if ink else (38 if x < field_width else 25)]) * 3)
            return bytes(data)

        typed = window_probe.field_ink(frame(caret=True), 60, rect, 1)
        self.assertEqual(len(typed), 7)
        self.assertNotIn(13 - 4, typed)
        self.assertEqual(window_probe.check_resize(frame(), 60, rect, 1, typed), (8, True))
        for bad in (bytes(60 * 32 * 3), frame(60), frame(glyph_width=15),
                    frame(glyph_width=0, caret=True)):
            self.assertFalse(window_probe.check_resize(bad, 60, rect, 1, typed)[1])


class PngRoundTripTestCase(unittest.TestCase):
    def test_rgb_round_trip(self):
        w, h = 7, 5
        px = bytearray()
        for y in range(h):
            for x in range(w):
                px += bytes(((x * 30) % 256, (y * 40) % 256, 128))
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "t.png"
            window_probe.write_png(path, w, h, bytes(px))
            w2, h2, back = window_probe.read_png(path)
        self.assertEqual((w2, h2), (w, h))
        self.assertEqual(back, bytes(px))

    def test_read_png_decodes_grab_like_image(self):
        w, h = 32, 24
        a = rgb_screen(w, h, (1, 2, 3))
        b = bytearray(a)
        b[(10 * w + 15) * 3:(10 * w + 15) * 3 + 3] = bytes((9, 9, 9))
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "t.png"
            window_probe.write_png(path, w, h, bytes(b))
            _, _, back = window_probe.read_png(path)
        self.assertEqual(
            window_probe.diff_pixels(a, back, w, (0, 0, w, h)),
            [(15, 10)],
        )


if __name__ == "__main__":
    unittest.main()
