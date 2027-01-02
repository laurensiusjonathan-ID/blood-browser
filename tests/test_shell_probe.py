"""Unit tests for tools/shell_probe.py without requiring a display."""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import shell_probe as sp


def _make_rgb(width, height, fill=(255, 255, 255)):
    return bytearray(bytes(fill) * (width * height))


def _paint_box(rgb, stride, box, color):
    x0, y0, x1, y1 = box
    for y in range(y0, y1):
        for x in range(x0, x1):
            o = (y * stride + x) * 3
            rgb[o:o + 3] = bytes(color)


class ShellProbePureTests(unittest.TestCase):
    def test_expected_shell_page_rect(self):
        self.assertEqual(sp.expected_shell_page_rect(480, 360, 1000, 0), [0, 49, 480, 311])
        self.assertEqual(sp.expected_shell_page_rect(480, 360, 2000, 0), [0, 98, 960, 622])
        self.assertEqual(sp.expected_shell_page_rect(480, 360, 2000, 28000), [0, 154, 960, 566])
        self.assertEqual(sp.expected_shell_page_rect(300, 40, 1000, 0), [0, 49, 300, 0])

    def test_crop_rgba_top_left(self):
        # 4x3 image where pixel (x, y) is (x, y, 0, 255).
        buf = bytearray()
        for y in range(3):
            for x in range(4):
                buf.extend((x, y, 0, 255))
        cropped = sp.crop_rgba(bytes(buf), 4, 2, 2)
        self.assertEqual(
            cropped,
            bytes([0, 0, 0, 255, 1, 0, 0, 255, 0, 1, 0, 255, 1, 1, 0, 255]),
        )

    def test_parse_shell_event_strict_schema(self):
        valid = [
            {"event": "open", "t_ms": 10, "w": 480, "h": 360, "scale_milli": 1000,
             "titlebar_milli": 0, "theme": "light", "generation": 1, "page_rect": [0, 49, 480, 311]},
            {"event": "first_frame", "t_ms": 12, "focused": True, "gpu_us": 500,
             "toolbar_pt": [0, 0, 480, 48], "ring_pt": [8, 4, 464, 40],
             "field_pt": [12, 8, 456, 32], "divider_pt": [0, 48, 480, 1],
             "page_pt": [0, 49, 480, 311], "page_rect": [0, 49, 480, 311]},
            {"event": "first_char", "t_ms": 50, "len": 1},
            {"event": "address_changed", "t_ms": 55, "len": 0},
            {"event": "resize", "t_ms": 90, "generation": 2, "w": 580, "h": 440,
             "scale_milli": 1000, "titlebar_milli": 0, "page_rect": [0, 49, 580, 391]},
            {"event": "page", "t_ms": 110, "generation": 2, "shown_generation": 2,
             "status": "shown", "w": 580, "h": 391, "frame_sha": 42, "page_rect": [0, 49, 580, 391]},
            {"event": "message", "t_ms": 120, "generation": 2, "shown_generation": 2,
             "code": "outside_directory", "status": "shown"},
            {"event": "loading", "t_ms": 130, "generation": 2, "shown_generation": 2, "status": "shown"},
            {"event": "close", "t_ms": 200, "reason": "closed"},
        ]
        for ev in valid:
            self.assertIsNotNone(sp.parse_shell_event(json.dumps(ev)), ev)

        # Any unexpected field (such as leaked typed text) must be rejected.
        leaked = {"event": "first_char", "t_ms": 50, "len": 1, "text": "secret"}
        self.assertIsNone(sp.parse_shell_event(json.dumps(leaked)))
        bad_code = {"event": "message", "t_ms": 120, "generation": 2, "shown_generation": 2,
                    "code": "freeform text", "status": "shown"}
        self.assertIsNone(sp.parse_shell_event(json.dumps(bad_code)))
        bad_theme = {**valid[0], "theme": "sepia"}
        self.assertIsNone(sp.parse_shell_event(json.dumps(bad_theme)))

    def test_shell_log_leaks_catches_bad_lines_and_secrets(self):
        good_out = [json.dumps({"event": "first_char", "t_ms": 10, "len": 6})]
        good_err = ["ui linux init", "desktop: bad_command"]
        self.assertEqual(sp.shell_log_leaks(good_out, good_err, ("secret",)), [])
        self.assertTrue(sp.shell_log_leaks(good_out, ["desktop: typed secret"], ("secret",)))
        self.assertTrue(sp.shell_log_leaks(["plain stdout line"], [], ()))

    def test_toolbar_untouched_allows_caret_only_and_rejects_bleed(self):
        w, h = 100, 60
        before = _make_rgb(w, h, sp.LIGHT_SURFACE)
        after = bytearray(before)
        toolbar_box = (0, 0, 100, 49)
        field_box = (12, 8, 88, 40)

        # Caret blink (2px column inside field) passes.
        _paint_box(after, w, (20, 12, 22, 30), (32, 32, 34))
        res = sp.check_toolbar_untouched(bytes(before), bytes(after), w, toolbar_box, field_box, 1.0)
        self.assertTrue(res["ok"])

        # 1px magenta bleed into divider (y=48) fails immediately.
        bleed = bytearray(before)
        _paint_box(bleed, w, (50, 48, 51, 49), sp.MAGENTA)
        res_bleed = sp.check_toolbar_untouched(bytes(before), bytes(bleed), w, toolbar_box, field_box, 1.0)
        self.assertFalse(res_bleed["ok"])
        self.assertEqual(res_bleed["changed_outside_field"], 1)
        self.assertEqual(res_bleed["forbidden_color_hits"], 1)

        # Magenta inside the field also fails even in a narrow column.
        bleed_field = bytearray(before)
        _paint_box(bleed_field, w, (20, 12, 21, 14), sp.MAGENTA)
        res_mf = sp.check_toolbar_untouched(bytes(before), bytes(bleed_field), w, toolbar_box, field_box, 1.0)
        self.assertFalse(res_mf["ok"])
        self.assertGreater(res_mf["forbidden_color_hits"], 0)

    def test_check_focus_ring_pixels(self):
        w, h = 100, 60
        rgb = _make_rgb(w, h, sp.LIGHT_SURFACE)
        ring_box = (8, 4, 92, 44)
        field_box = (12, 8, 88, 40)
        # Paint 2px accent border on ring_box outer edge, leaving 2px surface gap around field_box.
        _paint_box(rgb, w, (8, 4, 92, 6), sp.LIGHT_ACCENT)
        _paint_box(rgb, w, (8, 42, 92, 44), sp.LIGHT_ACCENT)
        _paint_box(rgb, w, field_box, (241, 241, 240))
        ok = sp.check_focus_ring_pixels(bytes(rgb), w, ring_box, field_box, sp.LIGHT_ACCENT, sp.LIGHT_SURFACE, 1.0)
        self.assertTrue(ok["ok"])

        # Wrong ring color fails.
        bad = sp.check_focus_ring_pixels(bytes(rgb), w, ring_box, field_box, sp.DARK_ACCENT, sp.LIGHT_SURFACE, 1.0)
        self.assertFalse(bad["ok"])

    def test_analyze_page_ink_counts_span_and_distinguishes_patterns(self):
        w, h = 80, 80
        a = _make_rgb(w, h, sp.LIGHT_SURFACE)
        b = _make_rgb(w, h, sp.LIGHT_SURFACE)
        _paint_box(a, w, (10, 20, 30, 30), (32, 32, 34))
        _paint_box(b, w, (10, 20, 30, 55), (32, 32, 34))
        ia = sp.analyze_page_ink(bytes(a), w, [0, 10, 80, 70], sp.LIGHT_SURFACE)
        ib = sp.analyze_page_ink(bytes(b), w, [0, 10, 80, 70], sp.LIGHT_SURFACE)
        self.assertEqual(ia["ink_pixels"], 200)
        self.assertEqual(ia["ink_height_px"], 10)
        self.assertEqual(ib["ink_height_px"], 35)
        self.assertNotEqual(ia["digest"], ib["digest"])


if __name__ == "__main__":
    unittest.main()
