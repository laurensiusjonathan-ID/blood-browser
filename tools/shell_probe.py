"""Desktop window shell probe (E01-S4).

Builds browser.desktop and exercises `--shell-probe` on real screen grabs:
- first character typed without a click (plus Enter no-op and Escape restore)
- toolbar and divider pixels identical before and after an oversized magenta page
- page pixels equal the sent frame (exact and oversized 1:1 clipped)
- window growth before the new frame shows page background, not stale pixels
- a late old frame is ignored and never replaces a newer frame
- repeated resizing settles on the newest generation
- loading and all fixed Indonesian message codes appear, wrap, and typing still works
- light and dark theme roles, clean exit and no process left

Linux runs under its own `xvfb-run`; macOS uses the same helpers as
tools/frame_probe.py. Writes its JSON report in the shared schema to
`out/<os>/shell.json` (or `--out`).
"""

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import common  # noqa: E402
import frame_checks as fc  # noqa: E402
import frame_platforms as platforms  # noqa: E402
from shell_checks import (  # noqa: E402, F401
    BLUE, DARK_ACCENT, DARK_SURFACE, LIGHT_ACCENT, LIGHT_SURFACE, MAGENTA,
    MESSAGE_CODES, analyze_page_ink, check_focus_ring_pixels,
    check_toolbar_untouched, compare_page_rect, crop_rgba,
    expected_shell_page_rect, parse_shell_event, pt_rect_to_px_box, rect_to_box,
    shell_log_leaks, solid_rgba,
)
import window_checks as wc  # noqa: E402
import window_probe  # noqa: E402

XVFB_GUARD = "SHELL_PROBE_UNDER_XVFB"
XVFB_SCREEN = window_probe.XVFB_SCREEN
OPEN = platforms.OPEN  # (480, 360) so MacGrabber works directly


class ShellApp(window_probe.App):
    def __init__(self, args, env):
        super().__init__([str(window_probe.BIN_PATH), *args], env, stdin=subprocess.PIPE)
        self.cursor = 0

    def send(self, line):
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()

    def event(self, name, timeout=5.0, predicate=None):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.lock:
                for i in range(self.cursor, len(self.lines)):
                    ev = parse_shell_event(self.lines[i])
                    if ev and ev["event"] == name and (predicate is None or predicate(ev)):
                        self.cursor = i + 1
                        return ev
            if self.proc.poll() is not None:
                break
            time.sleep(0.01)
        raise RuntimeError(f"timed out waiting for shell event={name} after cursor {self.cursor}")

    def has_event_since_cursor(self, name):
        with self.lock:
            for i in range(self.cursor, len(self.lines)):
                ev = parse_shell_event(self.lines[i])
                if ev and ev["event"] == name:
                    return True
        return False

    def wait_exit(self, timeout=10.0, typed_tokens=()):
        rc = self.proc.wait(timeout=timeout)
        for thread in (self._t_out, self._t_err):
            thread.join(timeout=2.0)
            if thread.is_alive():
                raise RuntimeError("output pipe still open")
        if window_probe.processes_with_mark(self.mark):
            raise RuntimeError("app left a running process")
        leaks = shell_log_leaks(self.lines, self.err_lines, typed_tokens)
        if leaks:
            raise RuntimeError(f"log leak or invalid output: {len(leaks)} line(s)")
        return rc


@contextmanager
def shell_application(args, env):
    app = ShellApp(args, env)
    try:
        yield app
    finally:
        app.kill()
        for pipe in (app.proc.stdin, app.proc.stdout, app.proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass


def send_special_key(os_key, key_name):
    """Send Return or Escape natively on Linux (xdotool) or macOS (System Events)."""
    if os_key == "linux":
        subprocess.run(["xdotool", "key", key_name], check=True, timeout=5)
        return
    import macwin

    code = {"Return": 36, "Escape": 53}[key_name]
    macwin._run(
        ["osascript", "-e", f'tell application "System Events" to key code {code}'],
        f"key_{key_name.lower()}",
    )


def type_native_char(os_key, ch):
    if os_key == "linux":
        import x11

        x11.type_key(ch)
    else:
        import macwin

        macwin.type_text(ch)


def focus_native_window(os_key, conn, pid):
    if os_key == "linux":
        conn.conn.focus_window(conn.wid)
        time.sleep(0.1)
    else:
        import macwin

        macwin.focus_app(pid)
        time.sleep(0.1)


def grab_until_rect_matches(conn, rect, expected_rgba, deadline_s=2.0, compare=None):
    end = time.monotonic() + deadline_s
    tries, result, shot = 0, None, None
    compare = compare or (lambda shot, box, expected: fc.compare_rect(
        shot.rgb, shot.width, box, expected, tol=conn.tolerance,
        convert=fc.profile_converter(shot.profile)))
    while not tries or time.monotonic() < end:
        shot = conn.grab()
        tries += 1
        if rect[0] + rect[2] <= shot.width and rect[1] + rect[3] <= shot.height:
            result = compare(shot, rect_to_box(rect), expected_rgba)
            if result["matches"]:
                break
        else:
            result = None
        time.sleep(min(0.05, max(0.0, end - time.monotonic())))
    if result is None:
        raise ValueError("capture smaller than expected rectangle")
    return shot, result, tries


def _page_comparer(os_key, conn):
    """macOS tolerates exactly the window decoration on page edges; Linux is exact."""
    if os_key == "macos":
        return lambda shot, box, expected: compare_page_rect(
            shot.rgb, shot.width, box, expected, (shot.width, shot.height),
            conn.scale, tol=conn.tolerance,
            convert=fc.profile_converter(shot.profile),
        )
    return lambda shot, box, expected: fc.compare_rect(
        shot.rgb, shot.width, box, expected,
        tol=conn.tolerance, convert=fc.profile_converter(shot.profile),
    )


def grab_until_ink_differs(conn, rect, bg_rgb, prev_digest=None, deadline_s=2.0, skip_decoration=False):
    end = time.monotonic() + deadline_s
    shot, info = None, None
    while True:
        shot = conn.grab()
        conv = fc.profile_converter(shot.profile)
        extra = {"window_px": (shot.width, shot.height), "scale": conn.scale} if skip_decoration else {}
        info = analyze_page_ink(shot.rgb, shot.width, rect, bg_rgb, convert=conv, **extra)
        if info["ink_pixels"] > 0 and (prev_digest is None or info["digest"] != prev_digest):
            break
        if time.monotonic() >= end:
            break
        time.sleep(0.05)
    return shot, info


class ShellScenario:
    def __init__(self, app, conn, opened, first_frame, os_key, screens_dir):
        self.app, self.conn = app, conn
        self.opened, self.first_frame = opened, first_frame
        self.os_key, self.screens_dir = os_key, screens_dir
        self.scale = conn.scale
        self.native = self.scale // conn.ui_scale
        self.inset = opened["titlebar_milli"] if os_key == "macos" else 0
        self.cases, self.typed_tokens = [], []
        self.gen = opened["generation"]
        self.page_rect = opened["page_rect"]
        self.win_pt = (opened["w"], opened["h"])

    def record(self, case_id, requirement, expected, ok, observed):
        self.cases.append({
            "id": case_id, "requirement": requirement, "expected": expected,
            "observed": observed, "outcome": "passed" if ok else "failed",
        })

    def save(self, name, shot):
        path = self.screens_dir / f"shell_{name}.png"
        wc.write_png(path, shot.width, shot.height, shot.rgb)
        return os.path.relpath(path, common.ROOT)

    def toolbar_box(self):
        return (0, 0, self.page_rect[2], self.page_rect[1])

    def field_box(self):
        tb_pt = self.inset / 1000.0
        return pt_rect_to_px_box([12, tb_pt + 8, self.win_pt[0] - 24, 32], self.scale)

    def ring_box(self):
        tb_pt = self.inset / 1000.0
        return pt_rect_to_px_box([8, tb_pt + 4, self.win_pt[0] - 16, 40], self.scale)

    def resize_to(self, w_pt, h_pt):
        self.conn.resize(w_pt * self.native, h_pt * self.native)
        exp_rect = expected_shell_page_rect(w_pt, h_pt, self.scale * 1000, self.inset)
        ev = self.app.event("resize", timeout=5.0, predicate=lambda e: e["page_rect"] == exp_rect)
        self.gen, self.page_rect, self.win_pt = ev["generation"], ev["page_rect"], (ev["w"], ev["h"])
        return ev

    def compare_page(self, shot, box, expected_rgba):
        """macOS tolerates exactly the window decoration on page edges; Linux is exact."""
        return _page_comparer(self.os_key, self.conn)(shot, box, expected_rgba)

    def run(self):
        self.case_first_char_without_click()
        self.case_enter_and_escape()
        self.case_toolbar_clipped_magenta()
        self.case_page_pixels_match_frame()
        self.case_grow_shows_background()
        self.case_late_old_frame_ignored()
        self.case_repeated_resize_newest_generation()
        self.case_loading_state()
        self.case_messages_and_typing()

    def case_first_char_without_click(self):
        exp_rect = expected_shell_page_rect(*OPEN, self.scale * 1000, self.inset)
        shot_empty, bg_res, _ = grab_until_rect_matches(
            self.conn, exp_rect, solid_rgba(exp_rect[2], exp_rect[3], LIGHT_SURFACE),
            compare=self.compare_page,
        )
        ring_check = check_focus_ring_pixels(
            shot_empty.rgb, shot_empty.width, self.ring_box(), self.field_box(),
            LIGHT_ACCENT, LIGHT_SURFACE, self.scale,
            tol=self.conn.tolerance, convert=fc.profile_converter(shot_empty.profile),
        )
        layout_ok = (
            self.first_frame["focused"] is True
            and self.opened["theme"] == "light"
            and self.opened["page_rect"] == exp_rect
            and self.first_frame["toolbar_pt"][3] == round(48 + self.inset / 1000.0)
            and self.first_frame["field_pt"][3] == 32
            and self.first_frame["divider_pt"][3] == 1
        )
        focus_native_window(self.os_key, self.conn, self.app.proc.pid)
        type_native_char(self.os_key, "a")
        self.typed_tokens.append("a")
        fc_ev = self.app.event("first_char", timeout=5.0, predicate=lambda e: e["len"] == 1)
        self.app.event("address_changed", timeout=5.0, predicate=lambda e: e["len"] == 1)
        time.sleep(0.2)
        shot_typed = self.conn.grab()
        fbox = self.field_box()
        band_w = wc.band_width(wc.changed_column_band(
            wc.diff_pixels(shot_empty.rgb, shot_typed.rgb, shot_typed.width, fbox)
        ))
        ink_cols = wc.ink_columns(shot_typed.rgb, shot_typed.width, fbox, self.scale)
        limit = wc.caret_limit(self.scale)
        ok = layout_ok and bg_res["matches"] and ring_check["ok"] and fc_ev["len"] == 1 and band_w > limit and ink_cols > limit
        self.record(
            "shell_first_char_without_click", "E01-REQ-23",
            "empty light shell opens focused with 48pt toolbar, 32pt field, 1pt divider, 2px accent focus ring, and first typed character appears without clicking",
            ok,
            {
                "layout_ok": layout_ok, "empty_surface_matches": bg_res["matches"],
                "empty_mismatches": bg_res["bad_count"],
                "empty_decoration_pixels": bg_res.get("decoration_pixels"),
                "empty_decoration_max_diff": bg_res.get("decoration_max_diff"),
                "focus_ring": ring_check, "first_char_len": fc_ev["len"],
                "field_changed_band_px": band_w, "ink_columns": ink_cols, "caret_limit_px": limit,
                "screens": [self.save("empty_light", shot_empty), self.save("typed", shot_typed)],
            },
        )

    def case_enter_and_escape(self):
        send_special_key(self.os_key, "Return")
        time.sleep(0.15)
        enter_noop = (self.app.proc.poll() is None) and (not self.app.has_event_since_cursor("address_changed"))
        send_special_key(self.os_key, "Escape")
        rev0 = self.app.event("address_changed", timeout=5.0, predicate=lambda e: e["len"] == 0)

        self.app.send("commit_address_sample")
        committed = self.app.event("address_changed", timeout=5.0, predicate=lambda e: e["len"] == 12)
        time.sleep(0.15)
        before_edit = self.conn.grab()
        type_native_char(self.os_key, "q")
        self.typed_tokens.append("q")
        edited = self.app.event("address_changed", timeout=5.0, predicate=lambda e: e["len"] == 13)
        send_special_key(self.os_key, "Escape")
        reverted = self.app.event("address_changed", timeout=5.0, predicate=lambda e: e["len"] == 12)
        time.sleep(0.15)
        after_revert = self.conn.grab()
        tb_cmp = check_toolbar_untouched(
            before_edit.rgb, after_revert.rgb, after_revert.width,
            self.field_box(), self.field_box(), self.scale,
            forbidden_rgb=(0, 255, 0), tol=self.conn.tolerance,
            convert=fc.profile_converter(after_revert.profile),
        )
        ok = enter_noop and rev0["len"] == 0 and committed["len"] == 12 and edited["len"] == 13 and reverted["len"] == 12 and tb_cmp["ok"]
        self.record(
            "shell_enter_and_escape", "E01-REQ-23",
            "Enter does nothing and Escape restores original empty and committed address text",
            ok,
            {
                "enter_noop": enter_noop, "revert_empty_len": rev0["len"],
                "committed_len": committed["len"], "edited_len": edited["len"],
                "reverted_len": reverted["len"], "reverted_pixels_match": tb_cmp["ok"],
            },
        )

    def case_toolbar_clipped_magenta(self):
        before = self.conn.grab()
        big_w, big_h = self.page_rect[2] + 120, self.page_rect[3] + 120
        self.app.send(f"frame {self.gen} solid ff00ffff {big_w} {big_h}")
        ev = self.app.event("page", timeout=5.0)
        after, page_res, _ = grab_until_rect_matches(
            self.conn, self.page_rect, solid_rgba(self.page_rect[2], self.page_rect[3], MAGENTA),
            compare=self.compare_page,
        )
        tb_res = check_toolbar_untouched(
            before.rgb, after.rgb, after.width, self.toolbar_box(), self.field_box(),
            self.scale, forbidden_rgb=MAGENTA, tol=self.conn.tolerance,
            convert=fc.profile_converter(after.profile),
        )
        ok = ev["status"] == "shown" and ev["generation"] == self.gen and page_res["matches"] and tb_res["ok"]
        self.record(
            "shell_toolbar_clipped_magenta", "E01-REQ-25",
            "oversized solid magenta page paints only the page area and leaves toolbar and divider pixels identical",
            ok,
            {
                "frame_sent_px": [big_w, big_h], "page_rect": self.page_rect,
                "page_matches_magenta": page_res["matches"], "page_mismatches": page_res["bad_count"],
                "page_decoration_pixels": page_res.get("decoration_pixels"),
                "page_decoration_max_diff": page_res.get("decoration_max_diff"),
                "toolbar": tb_res, "screen": self.save("magenta", after),
            },
        )

    def case_page_pixels_match_frame(self):
        pw, ph = self.page_rect[2], self.page_rect[3]
        self.app.send(f"frame {self.gen} pattern")
        ev = self.app.event("page", timeout=5.0)
        expected = fc.expected_pattern_bytes(pw, ph)
        shot, res, _ = grab_until_rect_matches(self.conn, self.page_rect, expected, compare=self.compare_page)
        sha_ok = ev["frame_sha"] == fc.fnv1a64(expected)

        big_w, big_h = pw + 100, ph + 100
        self.app.send(f"frame {self.gen} pattern {big_w} {big_h}")
        ev_big = self.app.event("page", timeout=5.0)
        big_cropped = crop_rgba(fc.expected_pattern_bytes(big_w, big_h), big_w, pw, ph)
        shot_big, res_big, _ = grab_until_rect_matches(self.conn, self.page_rect, big_cropped, compare=self.compare_page)
        tb_big = check_toolbar_untouched(
            shot.rgb, shot_big.rgb, shot_big.width, self.toolbar_box(), self.field_box(),
            self.scale, forbidden_rgb=MAGENTA, tol=self.conn.tolerance,
            convert=fc.profile_converter(shot_big.profile),
        )
        ok = ev["status"] == "shown" and sha_ok and res["matches"] and ev_big["status"] == "shown" and res_big["matches"] and tb_big["ok"]
        self.record(
            "shell_page_pixels_match_frame", "E01-REQ-22, E01-REQ-25",
            "page pixels equal the sent pattern frame 1:1 and an oversized frame clips without scaling",
            ok,
            {
                "exact_matches": res["matches"], "exact_mismatches": res["bad_count"],
                "exact_decoration_pixels": res.get("decoration_pixels"),
                "exact_decoration_max_diff": res.get("decoration_max_diff"),
                "sha_matches": sha_ok, "oversized_clipped_matches": res_big["matches"],
                "oversized_mismatches": res_big["bad_count"],
                "oversized_decoration_pixels": res_big.get("decoration_pixels"),
                "oversized_decoration_max_diff": res_big.get("decoration_max_diff"),
                "toolbar_untouched": tb_big["ok"],
                "screens": [self.save("pattern", shot), self.save("oversized_clipped", shot_big)],
            },
        )

    def case_grow_shows_background(self):
        old_w, old_h = self.page_rect[2], self.page_rect[3]
        self.app.send(f"frame {self.gen} solid 2266ccff")
        ev = self.app.event("page", timeout=5.0)
        _, res_blue, _ = grab_until_rect_matches(
            self.conn, self.page_rect, solid_rgba(old_w, old_h, BLUE), compare=self.compare_page
        )
        old_gen = self.gen

        resize_ev = self.resize_to(580, 440)
        nx, ny, nw, nh = self.page_rect
        right_strip = [nx + old_w, ny, nw - old_w, nh]
        bottom_strip = [nx, ny + old_h, nw, nh - old_h]
        shot_grow, right_res, _ = grab_until_rect_matches(
            self.conn, right_strip, solid_rgba(right_strip[2], right_strip[3], LIGHT_SURFACE),
            compare=self.compare_page,
        )
        bottom_res = self.compare_page(
            shot_grow, rect_to_box(bottom_strip),
            solid_rgba(bottom_strip[2], bottom_strip[3], LIGHT_SURFACE),
        )
        kept_res = self.compare_page(
            shot_grow, rect_to_box([nx, ny, old_w, old_h]),
            solid_rgba(old_w, old_h, BLUE),
        )
        ok = ev["status"] == "shown" and res_blue["matches"] and resize_ev["generation"] > old_gen and right_res["matches"] and bottom_res["matches"] and kept_res["matches"]
        self.record(
            "shell_grow_shows_background", "E01-REQ-24",
            "growing the window before the new frame arrives leaves old frame unscaled and fills uncovered space with page background",
            ok,
            {
                "old_gen": old_gen, "new_gen": resize_ev["generation"],
                "old_frame_kept_1to1": kept_res["matches"],
                "kept_mismatches": kept_res["bad_count"],
                "kept_decoration_pixels": kept_res.get("decoration_pixels"),
                "kept_decoration_max_diff": kept_res.get("decoration_max_diff"),
                "right_strip_background": right_res["matches"],
                "right_mismatches": right_res["bad_count"],
                "right_decoration_pixels": right_res.get("decoration_pixels"),
                "right_decoration_max_diff": right_res.get("decoration_max_diff"),
                "bottom_strip_background": bottom_res["matches"],
                "bottom_mismatches": bottom_res["bad_count"],
                "bottom_decoration_pixels": bottom_res.get("decoration_pixels"),
                "bottom_decoration_max_diff": bottom_res.get("decoration_max_diff"),
                "screen": self.save("grow_before_frame", shot_grow),
            },
        )
        self._stale_gen = old_gen

    def case_late_old_frame_ignored(self):
        self.app.send(f"frame {self._stale_gen} solid 00ff00ff")
        ign_before = self.app.event("page", timeout=5.0)

        pw, ph = self.page_rect[2], self.page_rect[3]
        self.app.send(f"frame {self.gen} pattern")
        shown = self.app.event("page", timeout=5.0)
        before, res_cur, _ = grab_until_rect_matches(self.conn, self.page_rect, fc.expected_pattern_bytes(pw, ph),
                                                     compare=self.compare_page)

        with self.conn.watch(self.page_rect) as watch:
            self.app.send(f"frame {self._stale_gen} solid 00ff00ff")
            ign_after = self.app.event("page", timeout=5.0)
            time.sleep(0.25)
        after = self.conn.grab()
        diff = fc.diff_pixels(before.rgb, after.rgb, after.width, rect_to_box(self.page_rect))
        ok = (
            ign_before["status"] == "ignored" and shown["status"] == "shown" and res_cur["matches"]
            and ign_after["status"] == "ignored" and ign_after["shown_generation"] == self.gen
            and not diff and watch.frames >= self.conn.watch_min_frames and watch.changed_frames == 0
        )
        self.record(
            "shell_late_old_frame_ignored", "E01-REQ-24",
            "a late old-generation frame is ignored and never replaces a newer frame or appears after resize",
            ok,
            {
                "stale_gen": self._stale_gen, "current_gen": self.gen,
                "ignored_before_new_frame": ign_before["status"],
                "ignored_after_new_frame": ign_after["status"],
                "shown_generation": ign_after["shown_generation"],
                "current_matches": res_cur["matches"], "current_mismatches": res_cur["bad_count"],
                "current_decoration_pixels": res_cur.get("decoration_pixels"),
                "current_decoration_max_diff": res_cur.get("decoration_max_diff"),
                "changed_pixels": len(diff), "frames_watched": watch.frames,
                "changed_frames": watch.changed_frames, "screen": self.save("stale_ignored", after),
            },
        )

    def case_repeated_resize_newest_generation(self):
        start_gen = self.gen
        for w_pt, h_pt in ((520, 380), (560, 410), (500, 370), (600, 450)):
            self.conn.resize(w_pt * self.native, h_pt * self.native)
            time.sleep(0.01)
        exp_a = expected_shell_page_rect(600, 450, self.scale * 1000, self.inset)
        gen_a = self.app.event("resize", timeout=5.0, predicate=lambda e: e["page_rect"] == exp_a)["generation"]

        gen_b = self.resize_to(540, 400)["generation"]
        self.app.send(f"frame {gen_a} solid ff0000ff")
        ign = self.app.event("page", timeout=5.0)

        pw, ph = self.page_rect[2], self.page_rect[3]
        self.app.send(f"frame {gen_b} pattern")
        shown = self.app.event("page", timeout=5.0)
        shot, res, _ = grab_until_rect_matches(self.conn, self.page_rect, fc.expected_pattern_bytes(pw, ph),
                                               compare=self.compare_page)
        ok = gen_a > start_gen and gen_b > gen_a and ign["status"] == "ignored" and shown["status"] == "shown" and shown["shown_generation"] == gen_b and res["matches"]
        self.record(
            "shell_repeated_resize_newest_generation", "E01-REQ-24",
            "repeated resizing ends with the newest generation, ignores earlier generations, and draws the final size pixel-exact",
            ok,
            {
                "start_gen": start_gen, "burst_gen": gen_a, "final_gen": gen_b,
                "intermediate_ignored": ign["status"], "final_matches": res["matches"],
                "final_mismatches": res["bad_count"],
                "final_decoration_pixels": res.get("decoration_pixels"),
                "final_decoration_max_diff": res.get("decoration_max_diff"),
                "final_page_rect": self.page_rect,
                "screen": self.save("repeated_resize", shot),
            },
        )

    def case_loading_state(self):
        before = self.conn.grab()
        self.app.send(f"loading {self.gen}")
        ev = self.app.event("loading", timeout=5.0)
        shot, ink = grab_until_ink_differs(
            self.conn, self.page_rect, LIGHT_SURFACE, skip_decoration=(self.os_key == "macos")
        )
        tb = check_toolbar_untouched(
            before.rgb, shot.rgb, shot.width, self.toolbar_box(), self.field_box(),
            self.scale, forbidden_rgb=MAGENTA, tol=self.conn.tolerance,
            convert=fc.profile_converter(shot.profile),
        )
        ok = ev["status"] == "shown" and ink["ink_pixels"] > 0 and tb["ok"]
        self.record(
            "shell_loading_state", "E01-REQ-22",
            "loading state renders static muted indicator inside page area without disturbing toolbar",
            ok, {"status": ev["status"], "ink": ink, "toolbar_untouched": tb["ok"], "screen": self.save("loading", shot)},
        )

    def case_messages_and_typing(self):
        before = self.conn.grab()
        digests, per_code, prev_digest, all_shown = {}, {}, None, True
        for code in MESSAGE_CODES:
            self.app.send(f"message {self.gen} {code}")
            ev = self.app.event("message", timeout=5.0)
            shot, ink = grab_until_ink_differs(
                self.conn, self.page_rect, LIGHT_SURFACE, prev_digest=prev_digest,
                skip_decoration=(self.os_key == "macos"),
            )
            tb = check_toolbar_untouched(
                before.rgb, shot.rgb, shot.width, self.toolbar_box(), self.field_box(),
                self.scale, forbidden_rgb=MAGENTA, tol=self.conn.tolerance,
                convert=fc.profile_converter(shot.profile),
            )
            code_ok = ev["status"] == "shown" and ev["code"] == code and ink["ink_pixels"] > 0 and tb["ok"]
            all_shown &= code_ok
            digests[code] = prev_digest = ink["digest"]
            per_code[code] = {
                "ok": code_ok, "ink_pixels": ink["ink_pixels"],
                "ink_height_px": ink["ink_height_px"], "screen": self.save(f"msg_{code}", shot),
            }
        distinct = len(set(digests.values())) == len(MESSAGE_CODES)

        self.resize_to(260, 360)
        self.app.send(f"message {self.gen} outside_directory")
        ev_wrap = self.app.event("message", timeout=5.0)
        shot_wrap, ink_wrap = grab_until_ink_differs(
            self.conn, self.page_rect, LIGHT_SURFACE, skip_decoration=(self.os_key == "macos")
        )
        wrapped_multiline = ink_wrap["ink_height_px"] > round(20 * self.scale)

        self.app.send(f"message {self.gen} load_failed")
        ev_fail = self.app.event("message", timeout=5.0)
        shot_before_type, _ = grab_until_ink_differs(
            self.conn, self.page_rect, LIGHT_SURFACE, prev_digest=ink_wrap["digest"],
            skip_decoration=(self.os_key == "macos"),
        )
        type_native_char(self.os_key, "b")
        self.typed_tokens.append("b")
        typed_ev = self.app.event("address_changed", timeout=5.0)
        time.sleep(0.2)
        shot_after_type = self.conn.grab()
        typed_band = wc.band_width(wc.changed_column_band(
            wc.diff_pixels(shot_before_type.rgb, shot_after_type.rgb, shot_after_type.width, self.field_box())
        ))
        typing_ok = typed_ev["len"] >= 1 and typed_band > wc.caret_limit(self.scale)
        ok = all_shown and distinct and ev_wrap["status"] == "shown" and wrapped_multiline and ev_fail["status"] == "shown" and typing_ok
        self.record(
            "shell_messages_and_typing", "E01-REQ-26, E01-REQ-27",
            "all fixed Indonesian messages appear distinctly, wrap inside narrow page area, and address typing stays usable",
            ok,
            {
                "all_codes_shown": all_shown, "distinct_message_renders": distinct,
                "wrapped_ink_height_px": ink_wrap["ink_height_px"], "wrapped_multiline": wrapped_multiline,
                "typing_after_message_ok": typing_ok, "typed_field_band_px": typed_band,
                "codes": per_code, "wrapped_screen": self.save("msg_wrapped", shot_wrap),
                "typed_screen": self.save("msg_typed", shot_after_type),
            },
        )


def _leftover_pids(os_key, pid):
    if os_key == "linux":
        return window_probe.processes_in_group(pid)
    import macwin

    return macwin.processes_in_group(pid)


def run_shell_scenario(app, conn, opened, first_frame, os_key, screens_dir):
    scenario = ShellScenario(app, conn, opened, first_frame, os_key, screens_dir)
    try:
        scenario.run()
    except Exception as error:
        scenario.cases.append(platforms.failed_case("shell_scenario", error))

    try:
        if app.proc.poll() is None:
            app.send("close")
        rc = app.wait_exit(typed_tokens=scenario.typed_tokens)
        events = [parse_shell_event(line) for line in app.lines]
        closed = [e["reason"] for e in events if e and e["event"] == "close"]
        left = _leftover_pids(os_key, app.proc.pid)
        scenario.record(
            "shell_clean_exit_no_process_left", "E01-REQ-27",
            "close command exits 0 with one close event, no leaked typed text and no leftover processes",
            rc == 0 and closed == ["closed"] and not left,
            {"exit_rc": rc, "close_reasons": closed, "processes_left": left},
        )
    except Exception as error:
        scenario.cases.append(platforms.failed_case("shell_clean_exit_no_process_left", error))
        events = [opened, first_frame]
    return scenario.cases, [e for e in events if e]


def run_dark_and_native_close(os_key, conn, screens_dir):
    """Open dark-themed shell, verify dark surface + accent ring pixels, close via native WM/AX."""
    env = platforms.linux_env() if os_key == "linux" else common.child_env()
    args = ["--shell-probe", "--width", str(OPEN[0]), "--height", str(OPEN[1]), "--theme", "dark"]
    with shell_application(args, env) as app:
        opened = app.event("open", timeout=10.0)
        first_frame = app.event("first_frame", timeout=5.0)
        if os_key == "linux":
            grabber, inset = platforms.LinuxGrabber(conn, app.proc.pid, 1), 0
        else:
            import macwin

            macwin.focus_app(app.proc.pid)
            grabber = platforms.MacGrabber(macwin, app.proc.pid, screens_dir, "shell_dark", 1)
            inset = opened["titlebar_milli"]

        exp_rect = expected_shell_page_rect(*OPEN, grabber.scale * 1000, inset)
        shot, bg_res, _ = grab_until_rect_matches(
            grabber, exp_rect, solid_rgba(exp_rect[2], exp_rect[3], DARK_SURFACE),
            compare=_page_comparer(os_key, grabber),
        )
        tb_pt = inset / 1000.0
        ring_check = check_focus_ring_pixels(
            shot.rgb, shot.width,
            pt_rect_to_px_box([8, tb_pt + 4, OPEN[0] - 16, 40], grabber.scale),
            pt_rect_to_px_box([12, tb_pt + 8, OPEN[0] - 24, 32], grabber.scale),
            DARK_ACCENT, DARK_SURFACE, grabber.scale,
            tol=grabber.tolerance, convert=fc.profile_converter(shot.profile),
        )
        path = screens_dir / "shell_empty_dark.png"
        wc.write_png(path, shot.width, shot.height, shot.rgb)
        if os_key == "linux":
            conn.send_wm_delete(grabber.wid)
        else:
            import macwin

            macwin.close_window(app.proc.pid)
        rc = app.wait_exit()
        left = _leftover_pids(os_key, app.proc.pid)
        events = [parse_shell_event(line) for line in app.lines]
        closed = [e["reason"] for e in events if e and e["event"] == "close"]
        ok = (
            opened["theme"] == "dark" and first_frame["focused"] is True
            and bg_res["matches"] and ring_check["ok"]
            and rc == 0 and closed == ["closed"] and not left
        )
        return {
            "id": "shell_dark_theme_and_native_close", "requirement": "E01-REQ-22",
            "expected": "dark theme renders coal surface and rose focus ring and exits 0 cleanly on native close",
            "observed": {
                "theme": opened["theme"], "dark_surface_matches": bg_res["matches"],
                "dark_surface_mismatches": bg_res["bad_count"],
                "dark_surface_decoration_pixels": bg_res.get("decoration_pixels"),
                "dark_surface_decoration_max_diff": bg_res.get("decoration_max_diff"),
                "dark_focus_ring": ring_check, "exit_rc": rc, "close_reasons": closed,
                "processes_left": left, "screen": os.path.relpath(path, common.ROOT),
            },
            "outcome": "passed" if ok else "failed",
        }


def run_cli_validation(os_key):
    env = platforms.linux_env() if os_key == "linux" else common.child_env()
    bad_invocations = (
        ["--shell-probe", "--theme", "sepia"], ["--shell-probe", "--width", "0"],
        ["--shell-probe", "--height"], ["--shell-probe", "--bogus", "1"],
    )
    results, all_ok = {}, True
    for argv in bad_invocations:
        with shell_application(argv, env) as app:
            rc = app.proc.wait(timeout=10.0)
            app._t_out.join(timeout=2.0)
            app._t_err.join(timeout=2.0)
            usage = len(app.err_lines) == 1 and app.err_lines[0].startswith("usage: browser.desktop")
            results[" ".join(argv[1:])] = {"exit_rc": rc, "usage": usage}
            all_ok &= rc == 2 and usage and not app.lines
    return {
        "id": "shell_cli_validation", "requirement": "E01-REQ-22",
        "expected": "invalid --shell-probe arguments exit 2 with usage on stderr and empty stdout",
        "observed": results, "outcome": "passed" if all_ok else "failed",
    }


def run_linux(screens_dir):
    import x11

    cases, events = [], []
    conn = x11.X11()
    try:
        platforms.set_linux_scale(1)
        args = ["--shell-probe", "--width", str(OPEN[0]), "--height", str(OPEN[1])]
        with shell_application(args, platforms.linux_env()) as app:
            opened = app.event("open", timeout=10.0)
            first_frame = app.event("first_frame", timeout=5.0)
            grabber = platforms.LinuxGrabber(conn, app.proc.pid, 1)
            c, e = run_shell_scenario(app, grabber, opened, first_frame, "linux", screens_dir)
            cases.extend(c)
            events.extend(e)
        cases.append(run_dark_and_native_close("linux", conn, screens_dir))
        cases.append(run_cli_validation("linux"))
    finally:
        if not isinstance(sys.exc_info()[1], (SystemExit, KeyboardInterrupt)):
            conn.close()
    return cases, events


def run_macos(screens_dir):
    import macwin

    cases, events = [], []
    args = ["--shell-probe", "--width", str(OPEN[0]), "--height", str(OPEN[1])]
    try:
        with shell_application(args, common.child_env()) as app:
            opened = app.event("open", timeout=10.0)
            first_frame = app.event("first_frame", timeout=5.0)
            macwin.focus_app(app.proc.pid)
            grabber = platforms.MacGrabber(macwin, app.proc.pid, screens_dir, "shell", 1)
            c, e = run_shell_scenario(app, grabber, opened, first_frame, "macos", screens_dir)
            cases.extend(c)
            events.extend(e)
        cases.append(run_dark_and_native_close("macos", None, screens_dir))
        cases.append(run_cli_validation("macos"))
    except macwin.MacWinError as error:
        if error.errclass.startswith("tcc_"):
            cases.append({
                "id": "shell_macos", "requirement": "E01-REQ-22",
                "expected": "macOS native shell probe runs with Accessibility and Screen Recording permissions",
                "observed": {"untested_reason": f"{error.errclass}: {error.detail}"},
                "outcome": "untested",
            })
        else:
            cases.append(platforms.failed_case("shell_macos", error))
    return cases, events


def reexec_under_xvfb(args):
    cmd = ["xvfb-run", "-a", "-s", XVFB_SCREEN, sys.executable, str(Path(__file__).resolve()), *args]
    wrapper = subprocess.Popen(cmd, env={**os.environ, XVFB_GUARD: "1"}, start_new_session=True)
    try:
        return wrapper.wait()
    finally:
        if wrapper.poll() is None:
            try:
                os.killpg(wrapper.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            wrapper.wait()


def exit_code(cases):
    if any(c["outcome"] == "failed" for c in cases):
        return 1
    return 3 if all(c["outcome"] == "untested" for c in cases) else 0


def main(argv=None):
    common.exit_on_signals()
    parser = argparse.ArgumentParser(prog="shell_probe.py", description=__doc__)
    parser.add_argument("--out", type=Path, help="report file (.json) or directory (default out/<os>)")
    args = parser.parse_args(argv)
    os_key = common.os_key()
    destination = args.out or common.ROOT / "out" / os_key
    report = destination if destination.suffix == ".json" else destination / "shell.json"
    screens_dir = report.parent / "screens"
    screens_dir.mkdir(parents=True, exist_ok=True)
    report.unlink(missing_ok=True)
    for path in screens_dir.glob("shell_*.png"):
        path.unlink()

    if os_key == "linux" and os.environ.get(XVFB_GUARD) != "1":
        return reexec_under_xvfb(argv if argv is not None else sys.argv[1:])

    window_probe.build_app()
    try:
        cases, events = run_linux(screens_dir) if os_key == "linux" else run_macos(screens_dir)
    except Exception as error:
        cases, events = [platforms.failed_case(f"shell_{os_key}", error)], []

    failed = [c for c in cases if c["outcome"] == "failed"]
    untested = [c for c in cases if c["outcome"] == "untested"]
    outcome = common.overall(cases)
    for case in failed:
        print(f"FAIL {case['id']}: {json.dumps(case['observed'])[:400]}", file=sys.stderr)
    for case in untested:
        print(f"UNTESTED {case['id']}: {case['observed'].get('untested_reason', '')}", file=sys.stderr)
    common.write_report(
        report, "shell", outcome, cases,
        events=events,
        screenshots=sorted(p.name for p in screens_dir.glob("shell_*.png")),
    )
    print(f"shell probe: {outcome} ({len(cases)} cases: "
          f"{len(cases) - len(failed) - len(untested)} passed, {len(failed)} failed, "
          f"{len(untested)} untested)")
    return exit_code(cases)


if __name__ == "__main__":
    sys.exit(main())
