"""Unit tests for the pure parts of tools/frame_checks.py (E00-S4).

The comparison code must catch swapped channels, flipped rows and one wrong
pixel; the expected bytes must follow the fixtures and the documented
nearest-neighbour rule; and frame events must survive only the agreed
schema. Pure Python: no compiler, no display.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import frame_checks as fc  # noqa: E402
from window_checks import write_png  # noqa: E402


def rgb_from_rgba(data):
    return bytes(b for i, b in enumerate(data) if i % 4 != 3)


class FnvTestCase(unittest.TestCase):
    def test_published_vectors(self):
        self.assertEqual(fc.fnv1a64(b""), 0xCBF29CE484222325)
        self.assertEqual(fc.fnv1a64(b"a"), 0xAF63DC4C8601EC8C)
        self.assertEqual(fc.fnv1a64(bytes([1, 2, 3])), 15035938162879559083)


class PatternBytesTestCase(unittest.TestCase):
    def test_two_by_two_is_the_reference_itself(self):
        data = fc.expected_pattern_bytes(2, 2)
        self.assertEqual(tuple(data[:4]), (255, 0, 0, 255))
        self.assertEqual(tuple(data[4:8]), (0, 255, 0, 255))
        self.assertEqual(tuple(data[8:12]), (0, 0, 255, 255))
        self.assertEqual(tuple(data[12:16]), (255, 255, 255, 255))

    def test_scaled_blocks_repeat_each_source_pixel(self):
        data = fc.expected_pattern_bytes(4, 4)
        for y in range(4):
            for x in range(4):
                o = (y * 4 + x) * 4
                want = {(0, 0): (255, 0, 0, 255), (0, 1): (0, 255, 0, 255),
                        (1, 0): (0, 0, 255, 255), (1, 1): (255, 255, 255, 255)}[(y // 2, x // 2)]
                self.assertEqual(tuple(data[o:o + 4]), want, (x, y))

    def test_odd_size_takes_the_pixel_under_the_centre(self):
        data = fc.expected_pattern_bytes(3, 1)
        self.assertEqual(tuple(data[0:4]), (0, 0, 255, 255))
        self.assertEqual(tuple(data[4:8]), (255, 255, 255, 255))
        self.assertEqual(tuple(data[8:12]), (255, 255, 255, 255))

    def test_override_lands_on_the_scaled_texel(self):
        data = fc.expected_pattern_bytes(4, 4, [(3, 1, 0x00FFFFFF)])
        self.assertEqual(tuple(data[(1 * 4 + 3) * 4:(1 * 4 + 3) * 4 + 4]), (0, 255, 255, 255))
        # A texel outside the frame is ignored.
        data = fc.expected_pattern_bytes(4, 4, [(99, 99, 0x00000000)])
        self.assertEqual(len(data), 4 * 4 * 4)


class AlphaBytesTestCase(unittest.TestCase):
    def test_matches_the_composite_fixture_rows(self):
        self.assertIsNone(fc.check_composite_fixture())
        black = fc.expected_alpha_bytes(2, 2, over_white=False)
        self.assertEqual(tuple(black[0:4]), (0, 0, 0, 255))
        self.assertEqual(tuple(black[4:8]), (0, 1, 0, 255))
        self.assertEqual(tuple(black[8:12]), (0, 0, 128, 255))
        self.assertEqual(tuple(black[12:16]), (255, 255, 255, 255))
        white = fc.expected_alpha_bytes(2, 2, over_white=True)
        self.assertEqual(tuple(white[0:4]), (255, 255, 255, 255))
        self.assertEqual(tuple(white[4:8]), (254, 255, 254, 255))
        self.assertEqual(tuple(white[8:12]), (127, 127, 255, 255))

    def test_scaled_alpha_blocks(self):
        data = fc.expected_alpha_bytes(4, 4, over_white=True)
        self.assertEqual(tuple(data[(0 * 4 + 3) * 4:(0 * 4 + 3) * 4 + 4]), (254, 255, 254, 255))
        self.assertEqual(tuple(data[(2 * 4 + 0) * 4:(2 * 4 + 0) * 4 + 4]), (127, 127, 255, 255))


def screen_from_rgba(w, h, data):
    """An rgb24 grab of the RGBA bytes, plus mutant versions of it."""
    rgb = rgb_from_rgba(data)
    return w, h, rgb


class CompareRectTestCase(unittest.TestCase):
    def setUp(self):
        self.w, self.h = 8, 6
        self.expected = fc.expected_pattern_bytes(self.w, self.h)
        self.rgb = rgb_from_rgba(self.expected)
        self.rect = (0, 0, self.w, self.h)

    def test_exact_match_passes_and_reports_corners(self):
        result = fc.compare_rect(self.rgb, self.w, self.rect, self.expected)
        self.assertTrue(result["matches"])
        self.assertEqual(result["max_diff"], 0)
        self.assertEqual(result["corners"]["tl"], [255, 0, 0])
        self.assertEqual(result["corners"]["br"], [255, 255, 255])
        self.assertEqual(result["total"], self.w * self.h)

    def test_one_wrong_pixel_is_reported(self):
        bad = bytearray(self.rgb)
        bad[(2 * self.w + 5) * 3] = 1  # one channel of one pixel, by 1
        result = fc.compare_rect(bytes(bad), self.w, self.rect, self.expected)
        self.assertFalse(result["matches"])
        self.assertEqual(len(result["bad"]), 1)
        self.assertEqual(result["bad"][0]["x"], 5)
        self.assertEqual(result["bad"][0]["y"], 2)
        self.assertEqual(result["max_diff"], 1)

    def test_swapped_channels_are_caught(self):
        swapped = bytearray()
        for i in range(self.w * self.h):
            swapped += bytes((self.rgb[i * 3 + 2], self.rgb[i * 3 + 1], self.rgb[i * 3]))
        result = fc.compare_rect(bytes(swapped), self.w, self.rect, self.expected)
        self.assertFalse(result["matches"])
        self.assertGreaterEqual(result["max_diff"], 255)

    def test_flipped_rows_are_caught(self):
        flipped = b"".join(
            self.rgb[(self.h - 1 - y) * self.w * 3:(self.h - y) * self.w * 3]
            for y in range(self.h))
        result = fc.compare_rect(flipped, self.w, self.rect, self.expected)
        self.assertFalse(result["matches"])
        self.assertEqual(len(result["bad"]), fc.MAX_REPORTED)

    def test_comparison_is_limited_to_the_rectangle(self):
        noisy = bytearray(self.rgb)
        noisy[0] = 0  # pixel (0, 0), outside the rect below
        rect = (2, 2, self.w - 2, self.h - 2)
        result = fc.compare_rect(bytes(noisy), self.w, rect, fc.expected_pattern_bytes(4, 2))
        self.assertTrue(result["matches"])

    def test_tolerance_and_conversion(self):
        # A conversion that maps every grabbed color to itself keeps the match.
        result = fc.compare_rect(self.rgb, self.w, self.rect, self.expected,
                                 tol=2, convert=lambda r, g, b: (r, g, b))
        self.assertTrue(result["matches"])
        # A constant offset within the tolerance passes, beyond it fails.
        off = bytes(min(255, b + 2) for b in self.rgb)
        self.assertTrue(fc.compare_rect(off, self.w, self.rect, self.expected, tol=2)["matches"])
        self.assertFalse(fc.compare_rect(off, self.w, self.rect, self.expected, tol=1)["matches"])


class P3ConversionTestCase(unittest.TestCase):
    def test_shared_white_and_grays_are_unchanged(self):
        self.assertEqual(fc.p3_to_srgb(255, 255, 255), (255, 255, 255))
        self.assertEqual(fc.p3_to_srgb(128, 128, 128), (128, 128, 128))
        self.assertEqual(fc.p3_to_srgb(0, 0, 0), (0, 0, 0))

    def test_out_of_gamut_primaries_clip(self):
        self.assertEqual(fc.p3_to_srgb(255, 0, 0), (255, 0, 0))
        self.assertEqual(fc.p3_to_srgb(0, 0, 255), (0, 0, 255))

    def test_converted_comparison_catches_a_channel_swap(self):
        w, h = 4, 4
        expected = fc.expected_pattern_bytes(w, h)
        rgb = rgb_from_rgba(expected)
        self.assertTrue(fc.compare_rect(rgb, w, (0, 0, w, h), expected, tol=2,
                                        convert=fc.p3_to_srgb)["matches"])
        swapped = bytes(b for i in range(w * h) for b in (rgb[i * 3 + 2], rgb[i * 3 + 1], rgb[i * 3]))
        self.assertFalse(fc.compare_rect(swapped, w, (0, 0, w, h), expected, tol=2,
                                         convert=fc.p3_to_srgb)["matches"])


class PngProfileTestCase(unittest.TestCase):
    def test_plain_png_has_no_profile(self):
        path = Path(__file__).parent / "out_test_frame.png"
        write_png(path, 2, 1, bytes(6))
        self.assertEqual(fc.png_profile_name(path.read_bytes()), "none")
        path.unlink()

    def test_iccp_profile_names_are_detected(self):
        import struct
        import zlib

        def chunk(tag, data):
            return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        ihdr = chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
        iccp = chunk(b"iCCP", b"Display P3\x00\x00" + zlib.compress(b"x" * 32))
        png = b"\x89PNG\r\n\x1a\n" + ihdr + iccp + chunk(b"IEND", b"")
        self.assertEqual(fc.png_profile_name(png), "display p3")
        srgb = b"\x89PNG\r\n\x1a\n" + ihdr + chunk(b"iCCP", b"sRGB IEC61966-2.1\x00\x00" + zlib.compress(b"x" * 32)) + chunk(b"IEND", b"")
        self.assertEqual(fc.png_profile_name(srgb), "srgb iec61966-2.1")


class FrameEventTestCase(unittest.TestCase):
    def event_line(self, **over):
        ev = {
            "event": "present", "action": "pixel", "reason": "", "t_ms": 12,
            "rect": [16, 60, 448, 284], "scale_milli": 1000, "titlebar_milli": 0,
            "frame_id": 3,
            "frame_sha": 5789306780637011796, "upload_us": 900, "resize_us": 2904,
            "counters": {"copies": 1, "live_bytes": 508928, "peak_bytes": 508928,
                         "pool_bytes": 1017856, "peak_pool_bytes": 1017856,
                         "allocations": 2, "reuses": 1, "buffers": 2},
            "held": [[3, 5789306780637011796]],
        }
        ev.update(over)
        import json
        return json.dumps(ev)

    def test_well_formed_events_parse(self):
        for event in ("open", "present", "rejected", "held", "released", "close"):
            self.assertIsNotNone(fc.parse_frame_event(self.event_line(event=event)), event)

    def test_extra_key_is_rejected(self):
        self.assertIsNone(fc.parse_frame_event(self.event_line(extra=1)))

    def test_missing_key_is_rejected(self):
        line = self.event_line().replace('"frame_id": 3, ', "")
        self.assertIsNone(fc.parse_frame_event(line))

    def test_bad_values_are_rejected(self):
        self.assertIsNone(fc.parse_frame_event(self.event_line(t_ms=-1)))
        self.assertIsNone(fc.parse_frame_event(self.event_line(rect=[1, 2, 3])))
        self.assertIsNone(fc.parse_frame_event(self.event_line(scale_milli="1000")))
        self.assertIsNone(fc.parse_frame_event(self.event_line(counters={})))
        self.assertIsNone(fc.parse_frame_event(self.event_line(held=[[1, 2, 3]])))
        self.assertIsNone(fc.parse_frame_event(self.event_line(event="mystery")))

    def test_leaks_collect_non_event_lines(self):
        lines = [self.event_line(), "not an event", ""]
        leaks = fc.event_leaks(lines)
        self.assertEqual(leaks, ["not an event", ""])


class DiffPixelsTestCase(unittest.TestCase):
    def test_only_inside_the_rectangle(self):
        a = bytes(9 * 3 * 3)
        b = bytearray(a)
        b[0] = 1                # (0, 0), inside
        b[(1 * 9 + 8) * 3] = 1  # (8, 1), outside the rect
        changed = fc.diff_pixels(a, bytes(b), 9, (0, 0, 8, 2))
        self.assertEqual(changed, [(0, 0)])


if __name__ == "__main__":
    unittest.main()
