"""Prove CPU frame presentation against independent screen grabs (E00-S4).

X11 uses Xft.dpi on a private Xvfb. macOS reports native and UI scales
separately. Only Display P3 captures are converted. Linux allows zero
channel error, macOS two. Compare the entire independently computed page
area, including after native resizes for which no stdin command is sent.
"""

import argparse
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import common
import frame_checks as fc
import frame_platforms as platforms
import window_probe
from window_checks import write_png

XVFB_GUARD = "FRAME_PROBE_UNDER_XVFB"
XVFB_SCREEN = window_probe.XVFB_SCREEN
PIXEL_ONE = (3, 1, 0x00FFFFFF)
PIXEL_TWO = (7, 4, 0x00FF00FF)
PIXEL_HELD = (5, 2, 0x0000FFFF)
PIXEL_REUSE = (6, 3, 0xFFFF00FF)
REJECTIONS = {"short": "short_buffer", "stride": "bad_stride",
              "huge": "too_large", "notopaque": "not_opaque"}
REQ = "E00-REQ-07"
INVALID = "E00-REQ-08"
REFERENCE = "E00-REQ-09"


def stderr_ok(lines, expected):
    seen = set()
    for line in lines:
        if not line or line.startswith(("ui ", "libEGL warning: ", "Vulkan ", "vk_")):
            continue
        if line in ("desktop: frame_probe_open cap_ui_scale=true",
                    "desktop: frame_probe_open cap_ui_scale=false", "desktop: bad_command"):
            continue
        if line.startswith("desktop: frame_rejected:"):
            seen.add(line.split(":", 2)[2])
        else:
            return False
    return seen == expected


def box(rect):
    x, y, w, h = rect
    return x, y, x + w, y + h


def grab_until_match(conn, rect, expected, deadline_s=2.0):
    """Poll the compositor. Return the very grab that was compared, the
    result, the number of grabs, and the milliseconds from entry to the grab
    that matched (the whole call when nothing matched)."""
    entered = time.monotonic()
    end = entered + deadline_s
    tries = 0
    result = None
    grab = None
    settled = None
    while not tries or time.monotonic() < end:
        grab = conn.grab()
        tries += 1
        if rect[0] + rect[2] <= grab.width and rect[1] + rect[3] <= grab.height:
            result = fc.compare_rect(grab.rgb, grab.width, box(rect), expected,
                                     tol=conn.tolerance, convert=fc.profile_converter(grab.profile))
            if result["matches"]:
                settled = (time.monotonic() - entered) * 1000
                break
        else:
            result = None
        time.sleep(min(0.05, max(0, end - time.monotonic())))
    if result is None:
        raise ValueError("capture smaller than expected rectangle")
    if settled is None:
        settled = (time.monotonic() - entered) * 1000
    return grab, result, tries, settled


def changes(before, after, rect):
    if (before.width, before.height) != (after.width, after.height):
        raise ValueError("capture size changed")
    return fc.diff_pixels(before.rgb, after.rgb, after.width, box(rect))


def watched_changes(first_frame, before, rect):
    """Positions where the watch's first frame differs from `before` in rect."""
    x, y, w, h = rect
    stride = before.width
    positions = []
    for row in range(h):
        start = row * w * 3
        watched = first_frame[start:start + w * 3]
        other = before.rgb[((y + row) * stride + x) * 3:((y + row) * stride + x + w) * 3]
        if watched == other:
            continue
        positions.extend((x + col, y + row) for col in range(w)
                         if watched[col * 3:col * 3 + 3] != other[col * 3:col * 3 + 3])
    return positions


class Scenario:
    def __init__(self, app, conn, opened, tag, screens_dir):
        self.app = app
        self.conn = conn
        self.opened = opened
        self.tag = tag
        self.screens_dir = screens_dir
        self.scale = conn.scale
        self.native = self.scale // conn.ui_scale
        self.inset = opened["titlebar_milli"] if isinstance(conn, platforms.MacGrabber) else 0
        self.overrides = []
        self.cases = []
        self.rejections = set()
        self.step = "open_pattern"

    def record(self, expected, ok, observed, requirement=REQ):
        self.cases.append({"id": f"{self.tag}_{self.step}", "requirement": requirement,
                           "expected": expected, "observed": observed,
                           "outcome": "passed" if ok else "failed"})

    def save(self, shot):
        path = self.screens_dir / f"{self.tag}_{self.step}.png"
        write_png(path, shot.width, shot.height, shot.rgb)
        return os.path.relpath(path, common.ROOT)

    def page(self, w, h):
        # Sizes supplied by the scenario are native window points.
        return fc.expected_page_rect(w // self.conn.ui_scale, h // self.conn.ui_scale,
                                     self.scale * 1000, self.inset)

    def pattern(self, rect):
        return fc.expected_pattern_bytes(*rect[2:], self.overrides)

    def compare(self, rect, expected, ev, description, requirement=REQ, before=None,
                extra_ok=True, **details):
        shot, result, tries, settled_ms = grab_until_match(self.conn, rect, expected)
        sha = fc.fnv1a64(expected)
        if before is not None:
            changed = changes(before, shot, rect)
            x, y, _ = self.overrides[-1]
            exactly = changed == [(rect[0] + x, rect[1] + y)]
            details.update(changed_positions=changed[:fc.MAX_REPORTED],
                           changed_pixels=len(changed), changed_exactly_one=exactly)
            extra_ok = extra_ok and exactly
        correct = (result["matches"] and ev["rect"] == rect and ev["frame_sha"] == sha
                   and ev["scale_milli"] == self.scale * 1000 and ev["titlebar_milli"] == self.inset)
        self.record(description, correct and extra_ok, {
            "expected_rect": rect, "event_rect": ev["rect"], "rect_as_expected": ev["rect"] == rect,
            "frame_id": ev["frame_id"], "frame_sha": ev["frame_sha"], "expected_sha": sha,
            "sha_matches": ev["frame_sha"] == sha, "compared_pixels": result["total"],
            "mismatched_pixels": result["bad_count"], "sample_mismatches": result["bad"],
            "max_diff": result["max_diff"], "tolerance": self.conn.tolerance,
            "profile": shot.profile, "corners": result["corners"],
            "capture_px": [shot.width, shot.height],
            "reference_corners": fc.corner_case(expected, rect[2]), "grabs": tries,
            "settled_ms": round(settled_ms, 1),
            "screen": self.save(shot), **details,
        }, requirement)
        return shot

    def pixel(self, override):
        x, y, color = override
        self.app.send(f"pixel {x} {y} {color:08x}")
        self.overrides.append(override)
        return self.app.event("present", "pixel")

    def refused(self, line, event, action):
        """Send one command and wait for its event, inside the caller's watch."""
        self.app.send(line)
        return self.app.event(event, action)

    def resize(self, w, h):
        self.conn.resize(w * self.native, h * self.native)
        rect = self.page(w, h)
        ev = self.app.event("present", "resize")
        return rect, ev

    def unchanged(self, before, rect, previous, reason, send_and_wait, diagnostic=lambda: True):
        """A refused edit must never reach the screen, not even briefly.

        The command is sent inside the watch, so recording has begun before
        the app can react. The watch keeps running for 0.3 s after the event —
        an early grab could still contain the previous drawable — then the
        final grab and stderr are read as before.
        """
        min_frames = self.conn.watch_min_frames
        gap_limit = self.conn.watch_max_gap_ms
        with self.conn.watch(rect) as watch:
            ev = send_and_wait()
            time.sleep(0.3)
        after = self.conn.grab()
        ok_diagnostic = diagnostic()
        changed = changes(before, after, rect)
        first_diff = watched_changes(watch.first, before, rect)
        same_frame = all(ev[k] == previous[k] for k in ("frame_id", "frame_sha", "rect"))
        alive = self.app.proc.poll() is None
        gap_ok = gap_limit is None or watch.max_gap_ms <= gap_limit
        steady = (watch.frames >= min_frames and watch.changed_frames == 0
                  and not first_diff and gap_ok)
        self.record("unchanged page, same frame and responsive window",
                    not changed and same_frame and alive
                    and ev["reason"] == reason and ok_diagnostic and steady,
                    {
                        "changed_pixels": len(changed), "sample_changes": changed[:fc.MAX_REPORTED],
                        "frames_watched": watch.frames, "changed_frames": watch.changed_frames,
                        "min_frames": min_frames, "first_frame_changes": first_diff[:fc.MAX_REPORTED],
                        "max_gap_ms": round(watch.max_gap_ms, 1), "watch_max_gap_ms": gap_limit,
                        "same_frame": same_frame, "reason": ev["reason"], "alive": alive,
                        "diagnostic": ok_diagnostic, "profile": after.profile, "screen": self.save(after),
                    }, INVALID)

    def run(self):
        rect = self.page(*platforms.OPEN)
        baseline = rect[2] * rect[3] * 4
        initial = self.compare(rect, self.pattern(rect), self.opened,
                               "every pixel and corner matches the S2 pattern at the opening size",
                               f"{REQ}, {REFERENCE}", extra_ok=self.opened["counters"]["live_bytes"] == baseline,
                               display_scale=self.native, ui_scale=self.conn.ui_scale)
        if self.cases[-1]["outcome"] == "failed":
            return

        self.step = "pixel_pattern"
        ev = self.pixel(PIXEL_ONE)
        self.compare(rect, self.pattern(rect), ev, "exactly one texel changes", before=initial)

        for name, size in (("resize_1", (500, 370)), ("resize_2", (480, 350)),
                           ("resize_3", (460, 330)), ("resize_no_command", (470, 344))):
            self.step = name
            rect, ev = self.resize(*size)
            self.compare(rect, self.pattern(rect), ev, "native resize redraws the full edited pattern",
                         resize_us=ev["resize_us"])
            if self.cases[-1]["outcome"] == "failed":
                return

        for over in ("black", "white"):
            self.step = f"alpha_{over}"
            self.app.send(f"sample alpha {over}")
            ev = self.app.event("present", "sample")
            alpha = fc.expected_alpha_bytes(*rect[2:], over == "white")
            before = self.compare(rect, alpha, ev, f"alpha 0, 1, 128 and 255 over {over} match composite.json",
                                  REFERENCE)
        for kind, reason in REJECTIONS.items():
            self.step = f"bad_{kind}"
            self.rejections.add(reason)
            self.unchanged(before, rect, ev, reason,
                           lambda k=kind: self.refused(f"bad {k}", "rejected", "bad"))

        self.step = "pixel_rejected"
        self.unchanged(before, rect, ev, "not_opaque",
                       lambda: self.refused("pixel 3 1 00ffff80", "rejected", "pixel"))
        self.step = "rejected_resize"
        rect, ev = self.resize(464, 348)
        self.compare(rect, fc.expected_alpha_bytes(*rect[2:], True), ev,
                     "rejected edit leaves the white sample active after resizing", INVALID)

        self.step = "pixel_followup"
        ev = self.pixel(PIXEL_TWO)
        before = self.compare(rect, self.pattern(rect), ev, "next opaque edit excludes the rejected edit", INVALID)
        self.step = "bad_command"

        def bad_command():
            self.app.send("pixel 3 1 zzzz")
            self.app.send("pixel 4294967296 1 00ffffff")
            self.app.send("release")
            return self.app.event("released")

        self.unchanged(before, rect, ev, "", bad_command,
                       lambda: self.app.err_lines.count("desktop: bad_command") == 2)

        self.hold_release()
        self.storm(baseline)

    def hold_release(self):
        self.step = "held_buffer"
        rect, resized = self.resize(490, 360)
        original = self.pattern(rect)
        size = len(original)
        self.app.send("hold")
        held = self.app.event("held")
        pair = [resized["frame_id"], fc.fnv1a64(original)]
        ev = self.pixel(PIXEL_HELD)
        kept = held["held"] == [pair] and pair in ev["held"]
        other = (ev["counters"]["allocations"] == held["counters"]["allocations"] + 1
                 and ev["counters"]["live_bytes"] == size * 2 and ev["frame_id"] != pair[0])
        self.compare(rect, self.pattern(rect), ev, "a new upload leaves the old buffer pinned",
                     extra_ok=kept and other, held_kept_hash=kept, went_to_another_buffer=other)

        self.step = "held_replay"
        self.app.send("replay")
        replay = self.app.event("present", "replay")
        self.compare(rect, original, replay, "re-uploading the pinned bytes restores every original pixel",
                     extra_ok=pair in replay["held"])

        self.step = "released_reuse"
        self.app.send("release")
        release = self.app.event("released")
        counts = release["counters"]
        freed = (counts["live_bytes"] == size and pair not in release["held"]
                 and counts["buffers"] == 2 and counts["pool_bytes"] == size * 2)
        ev = self.pixel(PIXEL_REUSE)
        reused = (ev["counters"]["reuses"] == counts["reuses"] + 1
                  and ev["counters"]["allocations"] == counts["allocations"])
        self.compare(rect, self.pattern(rect), ev, "release makes the pinned buffer reusable on the next upload",
                     extra_ok=freed and reused, released_reusable=freed, released_at_ms=release["t_ms"],
                     buffer_reused=reused)

    def storm(self, baseline):
        self.step = "resize_storm"
        sizes = [(360 + 2 * i, 288 + 2 * (i % 11)) for i in range(49)] + [platforms.OPEN]
        trimmed = True
        observed = set()
        sizes_compared = 0
        storm_grabs_matched = True
        for index, (w, h) in enumerate(sizes):
            rect, ev = self.resize(w, h)
            observed.add(tuple(ev["rect"]))
            c = ev["counters"]
            size = rect[2] * rect[3] * 4
            trimmed &= (rect == ev["rect"] and c["live_bytes"] == size
                        and 1 <= c["buffers"] <= 2 and c["pool_bytes"] == size * c["buffers"]
                        and c["peak_pool_bytes"] >= c["pool_bytes"])
            # Every tenth size also gets a full-pixel grab comparison: only
            # checking the final size would miss a redraw bug mid-storm.
            if index in (9, 19, 29, 39):
                _, result, _, _ = grab_until_match(self.conn, rect, self.pattern(rect))
                storm_grabs_matched &= result["matches"]
                sizes_compared += 1
        self.compare(rect, self.pattern(rect), ev, "50 distinct resizes, bounded pool and original live bytes",
                     extra_ok=(trimmed and len(observed) == 50 and c["live_bytes"] == baseline
                               and storm_grabs_matched),
                     resizes_done=len(sizes), distinct_sizes=len(observed), baseline_live_bytes=baseline,
                     final_live_bytes=c["live_bytes"], peak_live_bytes=c["peak_bytes"],
                     pool_bytes=c["pool_bytes"], peak_pool_bytes=c["peak_pool_bytes"],
                     pool_within_two_frames=trimmed, returned_to_baseline=c["live_bytes"] == baseline,
                     sizes_compared=sizes_compared, storm_grabs_matched=storm_grabs_matched)


def run_scenario(app, conn, opened, tag, screens_dir):
    scenario = Scenario(app, conn, opened, tag, screens_dir)
    try:
        scenario.run()
    except platforms.CaptureScaleError:
        raise
    except Exception as error:
        scenario.cases.append(platforms.failed_case(f"{tag}_{scenario.step}", error))

    scenario.step = "exit"
    try:
        if app.proc.poll() is None:
            app.send("quit")
        rc = app.wait_exit()
        events = [fc.parse_frame_event(line) for line in app.lines]
        closed = [e["reason"] for e in events if e["event"] == "close"]
        clean = stderr_ok(app.err_lines, scenario.rejections)
        scenario.record("quit exits 0 with one close event, filtered diagnostics and no descendants",
                        rc == 0 and closed == ["closed"] and clean,
                        {"exit_rc": rc, "close_reasons": closed, "stderr_ok": clean})
    except Exception as error:
        scenario.cases.append(platforms.failed_case(f"{tag}_exit", error))
        events = [opened]
    return scenario.cases, events


def reexec_under_xvfb(args):
    cmd = ["xvfb-run", "-a", "-s", XVFB_SCREEN,
           sys.executable, str(Path(__file__).resolve()), *args]
    env = {**os.environ, XVFB_GUARD: "1"}
    wrapper = subprocess.Popen(cmd, env=env, start_new_session=True)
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
    if all(c["outcome"] == "untested" for c in cases):
        return 3
    return 0


def main(argv=None):
    common.exit_on_signals()
    parser = argparse.ArgumentParser(prog="frame_probe.py", description=__doc__)
    parser.add_argument("--out", type=Path, help="report file (.json) or directory (default out/<os>)")
    args = parser.parse_args(argv)
    os_key = common.os_key()
    destination = args.out or common.ROOT / "out" / os_key
    report = destination if destination.suffix == ".json" else destination / "frame.json"
    screens_dir = report.parent / "screens"
    screens_dir.mkdir(parents=True, exist_ok=True)
    report.unlink(missing_ok=True)
    for path in screens_dir.glob("frame_*.png"):
        path.unlink()

    if os_key == "linux" and os.environ.get(XVFB_GUARD) != "1":
        return reexec_under_xvfb(argv if argv is not None else sys.argv[1:])

    window_probe.build_app()
    run = platforms.linux_run if os_key == "linux" else platforms.macos_run
    try:
        cases, events = run(screens_dir, run_scenario)
    except Exception as error:
        cases, events = [platforms.failed_case(f"frame_{os_key}", error)], []

    failed = [c for c in cases if c["outcome"] == "failed"]
    untested = [c for c in cases if c["outcome"] == "untested"]
    outcome = common.overall(cases)
    for case in failed:
        name = case["observed"].get("error", "")
        errclass = case["observed"].get("error_class")
        tail = f" {errclass}" if errclass else ""
        print(f"FAIL {case['id']} {name}{tail}", file=sys.stderr)
    for case in untested:
        print(f"UNTESTED {case['id']} {case['observed']['untested_reason']}", file=sys.stderr)
    common.write_report(report, "frame", outcome, cases, events=events,
                        screenshots=sorted(p.name for p in screens_dir.glob("frame_*.png")))
    print(f"frame probe: {outcome} ({len(cases)} cases: "
          f"{len(cases) - len(failed) - len(untested)} passed, {len(failed)} failed, "
          f"{len(untested)} untested)")
    return exit_code(cases)


if __name__ == "__main__":
    sys.exit(main())
