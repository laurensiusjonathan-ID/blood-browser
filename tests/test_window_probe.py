"""Unit tests for the pure parts of tools/window_probe.py (E00-S3).

Pixel diff inside a rectangle, event-line parsing, the typed-text log leak
rejection, and the PNG round trip. Pure Python: no compiler, no display.
"""

import sys
import unittest
from pathlib import Path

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
            '{"event":"close","t_ms":300,"reason":"wm_delete"}',
            "ui linux: some diagnostic",
        ]
        self.assertEqual(window_probe.log_leaks_typed_text(lines, TYPED_CHAR), [])

    def test_value_key_rejected_even_for_single_char(self):
        lines = ['{"event":"changed","t_ms":1,"value":"a"}']
        self.assertEqual(window_probe.log_leaks_typed_text(lines, TYPED_CHAR), lines)

    def test_multichar_typed_text_rejected_anywhere(self):
        lines = ["ui: user typed secret", '{"event":"x","t_ms":1}']
        self.assertEqual(window_probe.log_leaks_typed_text(lines, "secret"), [lines[0]])

    def test_multichar_absent_passes(self):
        lines = ['{"event":"first_char","t_ms":1,"len":6}']
        self.assertEqual(window_probe.log_leaks_typed_text(lines, "secret"), [])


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


class PngRoundTripTestCase(unittest.TestCase):
    def test_rgb_round_trip(self):
        import tempfile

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
        import tempfile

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
