"""Unit tests for tools/shell_probe.py without requiring a display."""

import json
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import frame_checks as fc  # noqa: E402
import shell_checks as sc  # noqa: E402
import shell_probe as sp


def _make_rgb(width, height, fill=(255, 255, 255)):
    return bytearray(bytes(fill) * (width * height))


def _paint_box(rgb, stride, box, color):
    x0, y0, x1, y1 = box
    for y in range(y0, y1):
        for x in range(x0, x1):
            o = (y * stride + x) * 3
            rgb[o:o + 3] = bytes(color)


def _paint_pixel(rgb, stride, x, y, color):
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


class ComparePageRectTests(unittest.TestCase):
    """compare_page_rect tolerates exactly the macOS window decoration."""

    W, H = 480, 360
    BOX = (0, 77, 480, 360)  # page area touching left, right and bottom edges
    BASE = (10, 20, 30)

    def solid(self, scale=1):
        w = (self.BOX[2] - self.BOX[0]) * scale
        h = (self.BOX[3] - self.BOX[1]) * scale
        return sc.solid_rgba(w, h, self.BASE)

    def pattern(self, scale=1):
        w = (self.BOX[2] - self.BOX[0]) * scale
        h = (self.BOX[3] - self.BOX[1]) * scale
        return bytes(v for c in range(w) for v in ((c % 2) * 50 + 10, 20, 30, 255)) * h

    def compare(self, rgb, expected, macos=True, scale=1):
        box = tuple(v * scale for v in self.BOX)
        if macos:
            return sc.compare_page_rect(rgb, self.W * scale, box, expected,
                                        (self.W * scale, self.H * scale), scale, tol=2)
        return fc.compare_rect(rgb, self.W * scale, box, expected, tol=2)

    def paint_decoration(self, rgb, scale=1):
        """Edge lines blended by 64 per channel, rounded corners painted over."""
        w, h = self.W * scale, self.H * scale
        blend = tuple(c + 64 for c in self.BASE)
        _paint_box(rgb, w, (0, self.BOX[1] * scale, s := scale, h), blend)
        _paint_box(rgb, w, (w - s, self.BOX[1] * scale, w, h), blend)
        _paint_box(rgb, w, (0, h - s, w, h), blend)
        corner, inner = 12 * scale, 11 * scale
        for cx in (0, w - 1):
            left = cx == 0
            for y in range(h - corner, h):
                for x in range(max(0, cx - corner + 1), min(w, cx + corner)):
                    px = 12 * scale if left else w - 12 * scale
                    d = ((x - px) ** 2 + (y - (h - corner)) ** 2) ** 0.5
                    if d >= inner:
                        _paint_pixel(rgb, w, x, y, (255, 0, 0))

    def test_edge_line_and_rounded_corners_pass_on_macos_fail_on_linux(self):
        rgb = _make_rgb(self.W, self.H, self.BASE)
        self.paint_decoration(rgb)
        res = self.compare(rgb, self.solid())
        self.assertTrue(res["matches"])
        self.assertEqual(res["bad_count"], 0)
        self.assertGreater(res["decoration_pixels"], 0)
        self.assertEqual(res["decoration_max_diff"], 64)
        self.assertGreater(self.compare(rgb, self.solid(), macos=False)["bad_count"], 0)

    def test_wrong_pixel_two_points_from_the_edge_fails(self):
        rgb = _make_rgb(self.W, self.H, self.BASE)
        _paint_pixel(rgb, self.W, 2, 150, (255, 0, 0))
        res = self.compare(rgb, self.solid())
        self.assertFalse(res["matches"])
        self.assertEqual(res["bad_count"], 1)

    def test_edge_line_difference_of_65_fails(self):
        rgb = _make_rgb(self.W, self.H, self.BASE)
        _paint_box(rgb, self.W, (0, self.BOX[1], 1, self.H),
                   tuple(c + 65 for c in self.BASE))
        res = self.compare(rgb, self.solid())
        self.assertFalse(res["matches"])
        # 283 rows minus the 12 that fall into the bottom corner squares.
        self.assertEqual(res["bad_count"], self.H - self.BOX[1] - 12)
        self.assertEqual(res["decoration_max_diff"], 0)

    def test_wrong_pixel_inside_the_corner_circle_fails(self):
        rgb = _make_rgb(self.W, self.H, self.BASE)
        _paint_pixel(rgb, self.W, 6, self.H - 6, (255, 0, 0))
        res = self.compare(rgb, self.solid())
        self.assertFalse(res["matches"])
        self.assertEqual(res["bad_count"], 1)

    def test_page_shifted_by_one_pixel_fails(self):
        expected = self.pattern()
        rgb = bytearray(self.W * self.H * 3)
        _paint_box(rgb, self.W, self.BOX, (10, 20, 30))
        for y in range(self.BOX[1], self.H):
            for x in range(1, self.W):
                o = (y * self.W + x) * 3
                src = ((y - self.BOX[1]) * (self.W // 1) + x - 1) * 4
                rgb[o:o + 3] = expected[src:src + 3]
        res = self.compare(bytes(rgb), expected)
        self.assertFalse(res["matches"])
        self.assertGreater(res["bad_count"], 1)

    def test_page_one_pixel_too_small_at_the_right_fails(self):
        expected = self.pattern()
        rgb = bytearray(bytes(self.BASE) * (self.W * self.H))
        for y in range(self.BOX[1], self.H):
            for x in range(0, self.W - 2):
                o = (y * self.W + x) * 3
                src = ((y - self.BOX[1]) * (self.W - self.BOX[0]) + x) * 4
                rgb[o:o + 3] = expected[src:src + 3]
        _paint_box(rgb, self.W, (self.W - 2, self.BOX[1], self.W - 1, self.H), (200, 30, 30))
        res = self.compare(bytes(rgb), expected)
        self.assertFalse(res["matches"])
        # 283 rows minus the 12 that fall into the bottom corner squares.
        self.assertEqual(res["bad_count"], self.H - self.BOX[1] - 12)

    def test_scale_two_window(self):
        s = 2
        rgb = _make_rgb(self.W * s, self.H * s, self.BASE)
        self.paint_decoration(rgb, scale=s)
        res = self.compare(rgb, self.solid(scale=s), scale=s)
        self.assertTrue(res["matches"])
        self.assertEqual(res["bad_count"], 0)
        self.assertGreater(res["decoration_pixels"], 0)
        self.assertEqual(res["decoration_max_diff"], 64)
        _paint_pixel(rgb, self.W * s, 2 * s, 300 * s, (255, 0, 0))
        res = self.compare(rgb, self.solid(scale=s), scale=s)
        self.assertFalse(res["matches"])
        self.assertEqual(res["bad_count"], 1)
        self.assertGreater(self.compare(rgb, self.solid(scale=s), macos=False, scale=s)["bad_count"], 0)

    def test_corner_only_decoration_counts_pixels_not_max_diff(self):
        rgb = _make_rgb(self.W, self.H, self.BASE)
        _paint_pixel(rgb, self.W, 0, self.H - 1, (255, 0, 0))
        _paint_pixel(rgb, self.W, self.W - 1, self.H - 1, (0, 255, 0))
        res = self.compare(rgb, self.solid())
        self.assertTrue(res["matches"])
        self.assertEqual(res["bad_count"], 0)
        self.assertEqual(res["decoration_pixels"], 2)
        self.assertEqual(res["decoration_max_diff"], 0)

    def test_analyze_page_ink_excludes_macos_decoration_only(self):
        rgb = _make_rgb(self.W, self.H, sp.LIGHT_SURFACE)
        # Edge line blended by 40 (> ink threshold 24) and dark rounded corners.
        _paint_box(rgb, self.W, (0, self.BOX[1], 1, self.H), (215, 215, 215))
        _paint_pixel(rgb, self.W, 0, self.H - 1, (0, 0, 0))
        _paint_pixel(rgb, self.W, self.W - 1, self.H - 1, (0, 0, 0))
        rect = [0, self.BOX[1], self.W, self.H - self.BOX[1]]
        # Without decoration exclusion (Linux), edge/corner pixels count as ink.
        linux_ink = sc.analyze_page_ink(bytes(rgb), self.W, rect, sp.LIGHT_SURFACE)
        self.assertGreater(linux_ink["ink_pixels"], 0)
        # With macOS decoration exclusion, an empty page has zero ink.
        macos_ink = sc.analyze_page_ink(
            bytes(rgb), self.W, rect, sp.LIGHT_SURFACE,
            window_px=(self.W, self.H), scale=1,
        )
        self.assertEqual(macos_ink["ink_pixels"], 0)
        self.assertEqual(macos_ink["ink_height_px"], 0)
        self.assertEqual(macos_ink["ink_width_px"], 0)
        # Adding interior ink reports only the interior ink and span.
        _paint_box(rgb, self.W, (30, 100, 40, 110), (32, 32, 34))
        with_ink = sc.analyze_page_ink(
            bytes(rgb), self.W, rect, sp.LIGHT_SURFACE,
            window_px=(self.W, self.H), scale=1,
        )
        self.assertEqual(with_ink["ink_pixels"], 100)
        self.assertEqual(with_ink["ink_height_px"], 10)
        self.assertEqual(with_ink["ink_width_px"], 10)

    def test_grab_until_ink_differs_ignores_decoration_when_requested(self):
        rgb = _make_rgb(self.W, self.H, sp.LIGHT_SURFACE)
        _paint_pixel(rgb, self.W, 0, self.H - 1, (0, 0, 0))
        shot = SimpleNamespace(rgb=bytes(rgb), width=self.W, height=self.H, profile="none")
        conn = SimpleNamespace(grab=lambda: shot, scale=1)
        rect = [0, self.BOX[1], self.W, self.H - self.BOX[1]]
        _, info_lin = sp.grab_until_ink_differs(conn, rect, sp.LIGHT_SURFACE, deadline_s=0.0)
        self.assertGreater(info_lin["ink_pixels"], 0)
        _, info_mac = sp.grab_until_ink_differs(
            conn, rect, sp.LIGHT_SURFACE, deadline_s=0.0, skip_decoration=True,
        )
        self.assertEqual(info_mac["ink_pixels"], 0)


class ShellProbeMacDecorationWiringTests(unittest.TestCase):
    """Grow and dark-theme probes use macOS decoration rules and preserve field names."""

    def _paint_macos_edge_and_corners(self, rgb, w, h, y0, base, delta):
        blend = tuple(min(255, c + delta) for c in base)
        _paint_box(rgb, w, (0, y0, 1, h), blend)
        _paint_box(rgb, w, (w - 1, y0, w, h), blend)
        _paint_box(rgb, w, (0, h - 1, w, h), blend)
        _paint_pixel(rgb, w, 0, h - 1, (0, 0, 0))
        _paint_pixel(rgb, w, w - 1, h - 1, (0, 0, 0))

    def test_grow_case_keeps_old_fields_and_adds_decoration_fields(self):
        old_w, old_h, y0 = 480, 283, 77
        new_w, new_h = 580, 363
        full_h0, full_h1 = y0 + old_h, y0 + new_h

        blue_buf = _make_rgb(old_w, full_h0, sc.LIGHT_SURFACE)
        _paint_box(blue_buf, old_w, (0, y0, old_w, full_h0), sc.BLUE)
        self._paint_macos_edge_and_corners(blue_buf, old_w, full_h0, y0, sc.BLUE, 23)
        blue_shot = SimpleNamespace(rgb=bytes(blue_buf), width=old_w, height=full_h0, profile="none")

        grow_buf = _make_rgb(new_w, full_h1, sc.LIGHT_SURFACE)
        _paint_box(grow_buf, new_w, (0, y0, old_w, full_h0), sc.BLUE)
        self._paint_macos_edge_and_corners(grow_buf, new_w, full_h1, y0, sc.LIGHT_SURFACE, 2)
        _paint_box(grow_buf, new_w, (0, y0, 1, full_h0), tuple(c + 23 for c in sc.BLUE))
        grow_shot = SimpleNamespace(rgb=bytes(grow_buf), width=new_w, height=full_h1, profile="none")

        shots = iter([blue_shot, grow_shot])
        events = iter([
            {"event": "page", "t_ms": 1, "generation": 1, "shown_generation": 1,
             "status": "shown", "w": old_w, "h": old_h, "frame_sha": 1, "page_rect": [0, y0, old_w, old_h]},
            {"event": "resize", "t_ms": 2, "generation": 2, "w": new_w, "h": full_h1,
             "scale_milli": 1000, "titlebar_milli": 28000, "page_rect": [0, y0, new_w, new_h]},
        ])

        class FakeApp:
            def send(self, _line):
                pass

            def event(self, name, timeout=5.0, predicate=None):
                ev = next(events)
                assert ev["event"] == name
                return ev

        class FakeConn:
            scale = 1
            ui_scale = 1
            tolerance = 2

            def grab(self):
                return next(shots)

            def resize(self, _w, _h):
                pass

        opened = {"w": old_w, "h": full_h0, "scale_milli": 1000, "titlebar_milli": 28000,
                  "theme": "light", "generation": 1, "page_rect": [0, y0, old_w, old_h]}
        first_frame = {"focused": True, "toolbar_pt": [0, 0, old_w, 76], "field_pt": [12, 36, old_w - 24, 32],
                       "divider_pt": [0, 76, old_w, 1]}
        with tempfile.TemporaryDirectory() as tmp:
            scenario = sp.ShellScenario(FakeApp(), FakeConn(), opened, first_frame, "macos", Path(tmp))
            scenario.case_grow_shows_background()
        self.assertEqual(len(scenario.cases), 1)
        case = scenario.cases[0]
        obs = case["observed"]
        self.assertEqual(case["outcome"], "passed")
        self.assertTrue(obs["old_frame_kept_1to1"])
        self.assertTrue(obs["right_strip_background"])
        self.assertTrue(obs["bottom_strip_background"])
        for prefix in ("kept", "right", "bottom"):
            self.assertEqual(obs[f"{prefix}_mismatches"], 0)
            self.assertGreater(obs[f"{prefix}_decoration_pixels"], 0)
            self.assertIsNotNone(obs[f"{prefix}_decoration_max_diff"])
        self.assertTrue(sc.consistent(case, "macos"))

    def test_dark_theme_uses_compare_page_on_macos_and_exact_on_linux(self):
        w, h, y0 = 480, 360, 77
        rgb = _make_rgb(w, h, sc.DARK_SURFACE)
        # Paint dark rose focus ring inside the toolbar.
        _paint_box(rgb, w, (8, 32, w - 8, 34), sc.DARK_ACCENT)
        _paint_box(rgb, w, (8, 70, w - 8, 72), sc.DARK_ACCENT)
        _paint_box(rgb, w, (12, 36, w - 12, 68), (40, 40, 44))
        self._paint_macos_edge_and_corners(rgb, w, h, y0, sc.DARK_SURFACE, 46)
        dark_shot = SimpleNamespace(rgb=bytes(rgb), width=w, height=h, profile="none")

        class FakeApp:
            proc = SimpleNamespace(pid=1234)
            lines = [json.dumps({"event": "close", "t_ms": 5, "reason": "closed"})]

            def event(self, name, timeout=5.0):
                if name == "open":
                    return {"event": "open", "t_ms": 1, "w": w, "h": h, "scale_milli": 1000,
                            "titlebar_milli": 28000, "theme": "dark", "generation": 1,
                            "page_rect": [0, y0, w, h - y0]}
                return {"event": "first_frame", "t_ms": 2, "focused": True}

            def wait_exit(self):
                return 0

        @contextmanager
        def fake_shell_app(_args, _env):
            yield FakeApp()

        class FakeGrabber:
            def __init__(self, *_a, **_kw):
                self.scale = 1
                self.tolerance = 2
                self.wid = 1

            def grab(self):
                return dark_shot

        fake_macwin = SimpleNamespace(
            focus_app=lambda _pid: None,
            close_window=lambda _pid: None,
            processes_in_group=lambda _pid: [],
        )
        with tempfile.TemporaryDirectory() as tmp:
            with (
                mock.patch.object(sp, "shell_application", fake_shell_app),
                mock.patch.object(sp.platforms, "MacGrabber", FakeGrabber),
                mock.patch.dict(sys.modules, {"macwin": fake_macwin}),
                mock.patch.object(sp, "grab_until_rect_matches", wraps=sp.grab_until_rect_matches) as grab_spy,
            ):
                mac_case = sp.run_dark_and_native_close("macos", None, Path(tmp))
                # Avoid a 2s wait on Linux by asserting deadline_s stays normal with a patched grabber check:
                self.assertEqual(mac_case["outcome"], "passed")
                self.assertTrue(mac_case["observed"]["dark_surface_matches"])
                self.assertEqual(mac_case["observed"]["dark_surface_mismatches"], 0)
                self.assertGreater(mac_case["observed"]["dark_surface_decoration_pixels"], 0)
                self.assertEqual(mac_case["observed"]["dark_surface_decoration_max_diff"], 46)
                self.assertTrue(sc.consistent(mac_case, "macos"))
                self.assertIsNotNone(grab_spy.call_args.kwargs.get("compare"))
                linux_cmp = sp._page_comparer("linux", FakeGrabber())
                linux_res = linux_cmp(
                    dark_shot, (0, y0, w, h),
                    sc.solid_rgba(w, h - y0, sc.DARK_SURFACE),
                )
                self.assertFalse(linux_res["matches"])
                self.assertGreater(linux_res["bad_count"], 0)


if __name__ == "__main__":
    unittest.main()
