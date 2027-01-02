"""Pure geometry, pixel and event-schema checks for the desktop shell probe (E01-S4).

Standard library only; exercised directly by tests/test_shell_probe.py without
a display and reused by tools/shell_probe.py on both Linux and macOS.
"""

import hashlib

import frame_checks as fc
import window_checks as wc

MESSAGE_CODES = (
    "outside_directory",
    "not_a_file",
    "too_large",
    "sandbox",
    "other",
    "load_failed",
)
LIGHT_SURFACE = (255, 255, 255)
LIGHT_ACCENT = (172, 33, 65)
DARK_SURFACE = (25, 25, 28)
DARK_ACCENT = (255, 131, 153)
MAGENTA = (255, 0, 255)
BLUE = (34, 102, 204)

LIBRARY_STDERR_PREFIXES = ("ui ", "libEGL warning: ", "Vulkan ", "vk_")


def _count(value):
    return type(value) is int and value >= 0


def _rect4(value):
    return isinstance(value, list) and len(value) == 4 and all(_count(v) for v in value)


SHELL_EVENT_SCHEMAS = {
    "open": {
        "w": _count, "h": _count, "scale_milli": _count, "titlebar_milli": _count,
        "theme": lambda v: v in ("light", "dark"), "generation": _count, "page_rect": _rect4,
    },
    "first_frame": {
        "focused": lambda v: type(v) is bool, "gpu_us": _count,
        "toolbar_pt": _rect4, "ring_pt": _rect4, "field_pt": _rect4,
        "divider_pt": _rect4, "page_pt": _rect4, "page_rect": _rect4,
    },
    "first_char": {"len": _count},
    "address_changed": {"len": _count},
    "resize": {
        "generation": _count, "w": _count, "h": _count,
        "scale_milli": _count, "titlebar_milli": _count, "page_rect": _rect4,
    },
    "page": {
        "generation": _count, "shown_generation": _count,
        "status": lambda v: v in ("shown", "ignored", "rejected"),
        "w": _count, "h": _count, "frame_sha": _count, "page_rect": _rect4,
    },
    "message": {
        "generation": _count, "shown_generation": _count,
        "code": lambda v: v in MESSAGE_CODES, "status": lambda v: v in ("shown", "ignored"),
    },
    "loading": {
        "generation": _count, "shown_generation": _count,
        "status": lambda v: v in ("shown", "ignored"),
    },
    "empty": {
        "generation": _count, "shown_generation": _count,
        "status": lambda v: v in ("shown", "ignored"),
    },
    "close": {"reason": lambda v: v in ("closed", "display_lost")},
}


def parse_shell_event(line):
    """Parse one stdout line as a strictly typed shell event, or None."""
    obj = wc.parse_event_line(line)
    if not obj:
        return None
    schema = SHELL_EVENT_SCHEMAS.get(obj["event"])
    if schema is None or set(obj) != (set(schema) | {"event", "t_ms"}):
        return None
    return obj if all(check(obj[k]) for k, check in schema.items()) else None


def shell_log_leaks(out_lines, err_lines, typed_tokens=()):
    """Reject any non-schema stdout line, unexpected stderr line, or leaked text."""
    leaks = [line for line in out_lines if parse_shell_event(line) is None]
    for line in err_lines:
        s = line.strip()
        if not s or s.startswith(LIBRARY_STDERR_PREFIXES):
            continue
        if s == "desktop: bad_command" or s.startswith("desktop: frame_rejected:"):
            continue
        leaks.append(line)
    for tok in typed_tokens:
        if len(tok) > 1:
            leaks.extend(line for line in out_lines + err_lines if tok in line)
    return leaks


def expected_shell_page_rect(w_pt, h_pt, scale_milli, titlebar_milli=0):
    """Independently computed device-pixel page area below titlebar + 48pt toolbar + 1pt divider."""
    def dev(milli):
        return (milli * scale_milli + 500000) // 1000000

    y_px = dev(titlebar_milli + 49000)
    total_w = dev(w_pt * 1000)
    total_h = dev(h_pt * 1000)
    return [0, y_px, total_w, max(0, total_h - y_px)]


def solid_rgba(w, h, rgb):
    """Opaque RGBA8 bytes for a solid w x h rectangle."""
    return bytes((rgb[0], rgb[1], rgb[2], 255)) * (w * h)


def crop_rgba(rgba, src_w, crop_w, crop_h):
    """Top-left crop_w x crop_h RGBA8 crop of a src_w-wide RGBA8 buffer."""
    row_bytes = src_w * 4
    out_row = crop_w * 4
    return b"".join(rgba[y * row_bytes:y * row_bytes + out_row] for y in range(crop_h))


def rect_to_box(rect):
    x, y, w, h = rect
    return x, y, x + w, y + h


def pt_rect_to_px_box(rect_pt, scale):
    x, y, w, h = rect_pt
    return (round(x * scale), round(y * scale), round((x + w) * scale), round((y + h) * scale))


def _rgb_dist(a, b):
    return max(abs(a[0] - b[0]), abs(a[1] - b[1]), abs(a[2] - b[2]))


def check_toolbar_untouched(before_rgb, after_rgb, stride_px, toolbar_box, field_box, scale,
                            forbidden_rgb=MAGENTA, tol=0, convert=None):
    """Verify toolbar + divider pixels did not change outside a possible caret blink inside field_box
    and contain zero pixels near `forbidden_rgb`."""
    tx0, ty0, tx1, ty1 = toolbar_box
    fx0, fy0, fx1, fy1 = field_box
    changed_outside, changed_inside, forbidden_hits = [], [], []
    for y in range(ty0, ty1):
        for x in range(tx0, tx1):
            p_before = fc.pixel_at(before_rgb, stride_px, x, y)
            p_after = fc.pixel_at(after_rgb, stride_px, x, y)
            if convert is not None:
                p_before, p_after = convert(*p_before), convert(*p_after)
            if _rgb_dist(p_after, forbidden_rgb) <= max(tol, 10) and len(forbidden_hits) < fc.MAX_REPORTED:
                forbidden_hits.append([x, y])
            if _rgb_dist(p_before, p_after) > tol:
                if fx0 <= x < fx1 and fy0 <= y < fy1:
                    changed_inside.append((x, y))
                elif len(changed_outside) < fc.MAX_REPORTED:
                    changed_outside.append([x, y])
    band_w = wc.band_width(wc.changed_column_band(changed_inside))
    limit = wc.caret_limit(scale)
    return {
        "ok": (not changed_outside) and (not forbidden_hits) and (band_w <= limit),
        "changed_outside_field": len(changed_outside),
        "sample_outside_changes": changed_outside,
        "changed_inside_field": len(changed_inside),
        "field_changed_band_px": band_w,
        "caret_limit_px": limit,
        "forbidden_color_hits": len(forbidden_hits),
    }


def check_focus_ring_pixels(rgb, stride_px, ring_box, field_box, accent_rgb, surface_rgb,
                            scale, tol=0, convert=None):
    """Sample straight top/bottom ring border and 2px offset gap to verify accent + offset."""
    _, ry0, _, ry1 = ring_box
    fx0, fy0, fx1, fy1 = field_box
    mid_x = (fx0 + fx1) // 2
    border_px = max(1, round(2 * scale))
    gap_px = max(1, round(2 * scale))

    def sample(x, y):
        p = fc.pixel_at(rgb, stride_px, x, y)
        return convert(*p) if convert is not None else p

    top_b = sample(mid_x, ry0 + border_px // 2)
    bot_b = sample(mid_x, ry1 - 1 - border_px // 2)
    top_g = sample(mid_x, fy0 - max(1, gap_px // 2))
    bot_g = sample(mid_x, fy1 + gap_px // 2)
    ring_ok = _rgb_dist(top_b, accent_rgb) <= tol and _rgb_dist(bot_b, accent_rgb) <= tol
    gap_ok = _rgb_dist(top_g, surface_rgb) <= tol and _rgb_dist(bot_g, surface_rgb) <= tol
    return {
        "ok": ring_ok and gap_ok,
        "top_border_rgb": list(top_b),
        "bottom_border_rgb": list(bot_b),
        "top_gap_rgb": list(top_g),
        "bottom_gap_rgb": list(bot_g),
        "expected_accent": list(accent_rgb),
        "expected_surface": list(surface_rgb),
    }


def analyze_page_ink(rgb, stride_px, rect, bg_rgb, threshold=24, convert=None,
                     window_px=None, scale=None):
    """Measure non-background ink pixels inside `rect`, their vertical span, and a stable digest.

    When `window_px` and `scale` are given (macOS), pixels in the window's
    decoration zone are ignored so an empty decorated page reports zero ink.
    """
    if (window_px is None) != (scale is None):
        raise ValueError("window_px and scale must both be set or both omitted")
    x0, y0, w, h = rect
    x1, y1 = x0 + w, y0 + h
    if window_px is not None and not (0 <= x0 <= x1 <= window_px[0] and 0 <= y0 <= y1 <= window_px[1]):
        raise ValueError("invalid ink bounds")
    count, min_y, max_y, min_x, max_x = 0, y1, -1, x1, -1
    hasher = hashlib.sha256()
    for y in range(y0, y1):
        row_bits = bytearray()
        for x in range(x0, x1):
            if window_px is not None and _decoration_region(x, y, window_px, scale) is not None:
                row_bits.append(0)
                continue
            p = fc.pixel_at(rgb, stride_px, x, y)
            if convert is not None:
                p = convert(*p)
            if _rgb_dist(p, bg_rgb) > threshold:
                count += 1
                min_y, max_y = min(min_y, y), max(max_y, y)
                min_x, max_x = min(min_x, x), max(max_x, x)
                row_bits.append(1)
            else:
                row_bits.append(0)
        hasher.update(bytes(row_bits))
    return {
        "ink_pixels": count,
        "ink_height_px": (max_y - min_y + 1) if max_y >= min_y else 0,
        "ink_width_px": (max_x - min_x + 1) if max_x >= min_x else 0,
        "digest": hasher.hexdigest()[:16],
    }


SHELL_CASE_IDS = (
    "shell_clean_exit_no_process_left",
    "shell_cli_validation",
    "shell_dark_theme_and_native_close",
    "shell_enter_and_escape",
    "shell_first_char_without_click",
    "shell_grow_shows_background",
    "shell_late_old_frame_ignored",
    "shell_loading_state",
    "shell_messages_and_typing",
    "shell_page_pixels_match_frame",
    "shell_repeated_resize_newest_generation",
    "shell_toolbar_clipped_magenta",
)

DECORATION_EDGE_PT = 1
DECORATION_CORNER_PT = 12
DECORATION_CIRCLE_MARGIN_PT = 1
DECORATION_MAX_DIFF = 64


def _decoration_region(x, y, window_px, scale):
    """Classify a window pixel as 'corner', 'edge', or None (interior page)."""
    w_px, h_px = window_px
    edge_px = DECORATION_EDGE_PT * scale
    corner_px = DECORATION_CORNER_PT * scale
    circle_px = (DECORATION_CORNER_PT - DECORATION_CIRCLE_MARGIN_PT) * scale
    if y > h_px - 1 - corner_px and (x < corner_px or x > w_px - 1 - corner_px):
        cx = corner_px if x < corner_px else w_px - 1 - corner_px
        cy = h_px - 1 - corner_px
        if ((x - cx) ** 2 + (y - cy) ** 2) ** 0.5 >= circle_px:
            return "corner"
        return None
    if min(x, w_px - 1 - x, h_px - 1 - y) < edge_px:
        return "edge"
    return None


def compare_page_rect(rgb, stride_px, rect, expected_rgba, window_px, scale, tol=0, convert=None):
    """Compare page pixels, tolerating exactly the macOS window decoration.

    `rect` is (x0, y0, x1, y1) in window pixels and `window_px` the window
    size in pixels. Interior pixels use `tol` and count as mismatches.
    Decoration exists only where the rectangle touches the window's left,
    right or bottom edge: pixels within 1pt of such an edge, outside the two
    bottom 12pt corner squares, may differ from the expected color by up to
    64 per channel; a larger difference is a mismatch. Inside a corner square,
    pixels more than 1pt inside the circle of radius 12pt around the square's
    inner corner use the interior tolerance; nearer the rounded outer corner
    any color is accepted. `decoration_pixels` counts differing pixels in both
    the edge line and the outer corner zone, while `decoration_max_diff` is
    the largest edge-line difference only. A rectangle that does not touch an
    edge simply contains no decoration pixels for it.
    """
    x0, y0, x1, y1 = rect
    w, h = x1 - x0, y1 - y0
    w_px, h_px = window_px
    total = w * h
    if (not (0 <= x0 <= x1 <= w_px and 0 <= y0 <= y1 <= h_px)
            or y1 * stride_px * 3 > len(rgb) or len(expected_rgba) != total * 4):
        raise ValueError("invalid comparison bounds")
    bad_count, bad = 0, []
    decoration, decoration_max = 0, 0
    for y in range(y0, y1):
        for x in range(x0, x1):
            r, g, b = fc.pixel_at(rgb, stride_px, x, y)
            if convert is not None:
                r, g, b = convert(r, g, b)
            o = ((y - y0) * w + (x - x0)) * 4
            d = max(abs(r - expected_rgba[o]), abs(g - expected_rgba[o + 1]),
                    abs(b - expected_rgba[o + 2]), 255 - expected_rgba[o + 3])
            zone = _decoration_region(x, y, window_px, scale)
            if zone == "corner":
                if d:
                    decoration += 1
                continue
            if zone == "edge":
                if d > DECORATION_MAX_DIFF:
                    bad_count += 1
                    if len(bad) < fc.MAX_REPORTED:
                        bad.append({"x": x, "y": y, "expected": list(expected_rgba[o:o + 3]),
                                    "observed": [r, g, b]})
                    continue
                if d:
                    decoration += 1
                    decoration_max = max(decoration_max, d)
                continue
            if d > tol:
                bad_count += 1
                if len(bad) < fc.MAX_REPORTED:
                    bad.append({"x": x, "y": y, "expected": list(expected_rgba[o:o + 3]),
                                "observed": [r, g, b]})
    return {"total": total, "bad_count": bad_count, "bad": bad, "matches": not bad_count,
            "decoration_pixels": decoration, "decoration_max_diff": decoration_max}


def _toolbar_report_ok(toolbar):
    return (isinstance(toolbar, dict) and toolbar.get("ok") is True
            and toolbar.get("changed_outside_field") == 0
            and toolbar.get("forbidden_color_hits") == 0)


def _decoration_ok(obs, os_name):
    for key, value in obs.items():
        if key.endswith("_mismatches"):
            if type(value) is not int or value != 0:
                return False
        elif key.endswith("_decoration_max_diff"):
            if value is not None:
                if not _count(value) or value > DECORATION_MAX_DIFF:
                    return False
                if os_name == "linux" and value > 0:
                    return False
        elif key.endswith("_decoration_pixels"):
            if value is not None:
                if not _count(value):
                    return False
                if os_name == "linux" and value > 0:
                    return False
    return True


def consistent(case, os_name):
    """A passed shell case's own numbers must not contradict its verdict.

    Only the fields the probe itself writes are checked (rectangles,
    mismatched pixel counts, decoration bounds, generation numbers, lengths);
    missing optional detail is not a contradiction, and non-passed cases carry
    no numbers.
    """
    if not isinstance(case, dict) or case.get("outcome") != "passed":
        return True
    name = case.get("id")
    obs = case.get("observed")
    if os_name not in ("linux", "macos") or name not in SHELL_CASE_IDS or not isinstance(obs, dict):
        return False
    if not _decoration_ok(obs, os_name):
        return False
    if name == "shell_first_char_without_click":
        limit = obs.get("caret_limit_px")
        return (obs.get("layout_ok") is True and obs.get("empty_surface_matches") is True
                and isinstance(obs.get("focus_ring"), dict) and obs["focus_ring"].get("ok") is True
                and obs.get("first_char_len") == 1 and _count(limit)
                and _count(obs.get("field_changed_band_px")) and obs["field_changed_band_px"] > limit
                and _count(obs.get("ink_columns")) and obs["ink_columns"] > limit)
    if name == "shell_enter_and_escape":
        return (obs.get("enter_noop") is True and obs.get("revert_empty_len") == 0
                and obs.get("committed_len") == 12 and obs.get("edited_len") == 13
                and obs.get("reverted_len") == 12 and obs.get("reverted_pixels_match") is True)
    if name == "shell_toolbar_clipped_magenta":
        return (_rect4(obs.get("page_rect"))
                and obs.get("page_matches_magenta") is True and obs.get("page_mismatches") == 0
                and _toolbar_report_ok(obs.get("toolbar")))
    if name == "shell_page_pixels_match_frame":
        return (obs.get("exact_matches") is True and obs.get("exact_mismatches") == 0
                and obs.get("sha_matches") is True
                and obs.get("oversized_clipped_matches") is True and obs.get("oversized_mismatches") == 0
                and obs.get("toolbar_untouched") is True)
    if name == "shell_grow_shows_background":
        return (_count(obs.get("old_gen")) and _count(obs.get("new_gen"))
                and obs["new_gen"] > obs["old_gen"]
                and obs.get("old_frame_kept_1to1") is True
                and obs.get("right_strip_background") is True
                and obs.get("bottom_strip_background") is True)
    if name == "shell_late_old_frame_ignored":
        return (_count(obs.get("stale_gen")) and _count(obs.get("current_gen"))
                and obs["current_gen"] > obs["stale_gen"]
                and obs.get("ignored_before_new_frame") == "ignored"
                and obs.get("ignored_after_new_frame") == "ignored"
                and obs.get("shown_generation") == obs.get("current_gen")
                and obs.get("changed_pixels") == 0 and obs.get("changed_frames") == 0
                and _count(obs.get("frames_watched")) and obs["frames_watched"] >= 2)
    if name == "shell_repeated_resize_newest_generation":
        return (_count(obs.get("start_gen")) and _count(obs.get("burst_gen"))
                and _count(obs.get("final_gen")) and obs["burst_gen"] > obs["start_gen"]
                and obs["final_gen"] > obs["burst_gen"]
                and obs.get("intermediate_ignored") == "ignored"
                and obs.get("final_matches") is True and obs.get("final_mismatches") == 0
                and _rect4(obs.get("final_page_rect")))
    if name == "shell_loading_state":
        ink = obs.get("ink")
        return (obs.get("status") == "shown" and isinstance(ink, dict)
                and _count(ink.get("ink_pixels")) and ink["ink_pixels"] > 0
                and obs.get("toolbar_untouched") is True)
    if name == "shell_messages_and_typing":
        codes = obs.get("codes")
        return (obs.get("all_codes_shown") is True and obs.get("distinct_message_renders") is True
                and _count(obs.get("wrapped_ink_height_px")) and obs["wrapped_ink_height_px"] > 0
                and obs.get("wrapped_multiline") is True and obs.get("typing_after_message_ok") is True
                and _count(obs.get("typed_field_band_px")) and obs["typed_field_band_px"] > 0
                and isinstance(codes, dict) and set(codes) == set(MESSAGE_CODES)
                and all(isinstance(v, dict) and v.get("ok") is True for v in codes.values()))
    if name == "shell_clean_exit_no_process_left":
        return (obs.get("exit_rc") == 0 and obs.get("close_reasons") == ["closed"]
                and obs.get("processes_left") == [])
    if name == "shell_dark_theme_and_native_close":
        return (obs.get("theme") == "dark" and obs.get("dark_surface_matches") is True
                and isinstance(obs.get("dark_focus_ring"), dict)
                and obs["dark_focus_ring"].get("ok") is True
                and obs.get("exit_rc") == 0 and obs.get("close_reasons") == ["closed"]
                and obs.get("processes_left") == [])
    if name == "shell_cli_validation":
        return bool(obs) and all(
            isinstance(v, dict) and v.get("exit_rc") == 2 and v.get("usage") is True
            for v in obs.values())
    return False
