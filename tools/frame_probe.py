"""Frame probe (E00-S4, E00-REQ-07/08/09).

Builds browser.desktop and proves per OS that the native window shows the
shared CPU frame exactly, updates it on pixel and size changes, and refuses
invalid frames. The app runs `--frame-probe`; its stdin takes the test
commands and every action answers with one JSON event.

For scale 1 and 2 (Linux Xft.dpi through xrdb; macOS whatever the runner
display has, with the other scale recorded "untested" unless
Window.set_ui_scale really gives it, then labelled ui_scale) it grabs the
screen independently (ffmpeg x11grab / screencapture), compares EVERY pixel
of the image rectangle with the pattern computed in Python from
tests/fixtures/pattern/reference.json, changes one pixel, resizes (three
compared resizes and a 50-resize storm that must return live frame bytes to
the baseline), compares the composited alpha sample over black and white
with composite.json, and feeds broken frames that the presenter must reject
without touching the screen. With the consumer holding a buffer, the next
frame must go to another one and the held bytes must keep their hash; after
release the buffer is reused.

Linux compares exactly: tolerance 0, no color management on X11. macOS
captures may be color managed: pixels are converted to sRGB first and the
maximum difference is recorded, never hidden.

Report: out/<os>/frame.json via common.write_report, PNG screenshots in
out/<os>/screens/. Exit codes: 1 failed cases, 2 harness failure, 3 nothing
ran, 0 success.
"""

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import common  # noqa: E402
import frame_checks as fc  # noqa: E402
import window_probe  # noqa: E402
import x11  # noqa: E402
from window_checks import read_png, write_png  # noqa: E402

XVFB_GUARD = "FRAME_PROBE_UNDER_XVFB"
XVFB_SCREEN = window_probe.XVFB_SCREEN
BIN_PATH = window_probe.BIN_PATH
PIXEL_ONE = (3, 1, 0x00FFFFFF)
PIXEL_HELD = (5, 2, 0x0000FFFF)
PIXEL_REUSE = (6, 3, 0xFF0000FF)
PIXEL_TWO = (7, 4, 0x00FF00FF)
RESIZES = {1: [(600, 440), (560, 420), (520, 400)],
           2: [(1000, 740), (960, 700), (920, 660)]}
# A size nothing else uses, so with the buffer held the next frame cannot
# find a free buffer of the same size and must allocate another one.
HELD_RESIZE = {1: (540, 410), 2: (980, 720)}
# The size for the resize that must redraw without any command.
NOCMD_RESIZE = {1: (580, 430), 2: (940, 690)}
OPEN_W_DEV = {1: 480, 2: 960}
OPEN_H_DEV = {1: 360, 2: 720}
LIBRARY_PREFIXES = ("ui ", "libEGL warning: ", "Vulkan ", "vk_")


class FrameApp(window_probe.App):
    """The browser.desktop --frame-probe process; stdin takes the commands."""

    def __init__(self, argv, env):
        # window_probe.App owns stdout/stderr capture and the environment
        # mark; this mode also writes commands, so stdin gets a pipe too.
        self.mark = f"{window_probe.RUN_MARK}={uuid.uuid4().hex}"
        self.proc = subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, bufsize=1, env={**env, window_probe.RUN_MARK: self.mark.split("=")[1]},
            start_new_session=True,
        )
        self.lines = []
        self.err_lines = []
        self.lock = threading.Lock()
        self._t_out = threading.Thread(target=self._read, args=(self.proc.stdout, self.lines), daemon=True)
        self._t_err = threading.Thread(target=self._read, args=(self.proc.stderr, self.err_lines), daemon=True)
        self._t_out.start()
        self._t_err.start()

    def send(self, line):
        try:
            self.proc.stdin.write(line + "\n")
            self.proc.stdin.flush()
        except (BrokenPipeError, ValueError, OSError):
            pass  # the app already exited; its wait reports the status

    def wait_exit(self, timeout=10.0):
        """Like window_probe.App.wait_exit, but frame events are the only
        output this mode may print."""
        rc = self.proc.wait(timeout=timeout)
        self._t_out.join(timeout=2.0)
        self._t_err.join(timeout=2.0)
        if self._t_out.is_alive() or self._t_err.is_alive():
            raise RuntimeError("a process still holds the app's output")
        if common.os_key() == "linux" and window_probe.processes_with_mark(self.mark):
            raise RuntimeError("a process started by the app is still running")
        leaks = fc.event_leaks(self.lines)
        if leaks:
            raise RuntimeError(f"stdout is not only frame events: {leaks[:3]}")
        return rc


def stderr_problems(lines, expected_rejections):
    """Only library noise, the open line, bad-command diagnostics and the
    frame_rejected diagnostics for expected reasons may appear on stderr.
    Every expected reason must appear at least once."""
    problems = []
    seen = set()
    for line in lines:
        if (not line.strip() or line.startswith(LIBRARY_PREFIXES)
                or line.startswith("desktop: frame_probe_open")
                or line.startswith("desktop: bad_command")):
            continue
        if line.startswith("desktop: frame_rejected:"):
            reason = line.split(":", 2)[2]
            if reason not in expected_rejections:
                problems.append(line)
            else:
                seen.add(reason)
            continue
        problems.append(line)
    problems.extend(f"missing_rejection:{reason}"
                    for reason in sorted(expected_rejections - seen))
    return problems


def expected_for(state, rect):
    """Expected RGBA bytes for the current content model at rect [x, y, w, h]."""
    _, _, w, h = rect
    if state["content"] == "pattern":
        return fc.expected_pattern_bytes(w, h, state["overrides"])
    return fc.expected_alpha_bytes(w, h, state["content"] == "alpha_white")


def grab_until_match(conn, box, expected, tol, convert, deadline_s=2.0):
    """Grab until the rectangle matches or 2 s pass; the app may still be
    drawing the frame that an event already reported."""
    end = time.monotonic() + deadline_s
    tries = 0
    while True:
        width, height = conn.size()
        data = conn.grab(width, height)
        tries += 1
        result = fc.compare_rect(data, width, box, expected, tol=tol, convert=convert)
        if result["matches"] or time.monotonic() >= end:
            return data, result, tries
        time.sleep(0.05)


def wait_alive(app, note):
    if app.proc.poll() is not None:
        raise RuntimeError(f"app exited early ({app.proc.returncode}) after {note}")


class Cursor:
    """Index into the app's stdout; waits only see events newer than it."""

    def __init__(self):
        self.i = 0

    def wait(self, app, name, predicate=None, timeout=10.0):
        i, ev = app.wait_event(name, timeout=timeout, after=self.i, predicate=predicate)
        self.i = i + 1
        return ev


def wake_until(app, cur, want_rect, timeout=6.0, tries=6):
    """A no-op release command lets the app drain a resize; retry until the
    event reports the wanted device rectangle."""
    want = list(want_rect)
    for _ in range(tries):
        app.send("release")
        try:
            return cur.wait(app, "released", predicate=lambda e: e["rect"] == want,
                            timeout=timeout / tries)
        except RuntimeError:
            pass
    raise RuntimeError(f"app never reported rect {want}")


# ---------------------------------------------------------------------------
# One scenario at one scale


def run_scenario(app, conn, tag, screens_dir, scale_milli, tol=0, convert=None,
                 open_w_pt=480, open_h_pt=360):
    """open -> pixel -> 3 resizes -> alpha -> bad -> hold/release -> 50 resizes -> quit."""
    cases = []
    events = []
    state = {"content": "pattern", "overrides": []}
    scale = scale_milli / 1000
    titlebar_pt = 0.0
    cur = Cursor()

    def grab():
        width, height = conn.size()
        return conn.grab(width, height)

    def save(name, data, width, height):
        path = screens_dir / f"{tag}_{name}.png"
        write_png(path, width, height, data)
        return path

    def compare_case(case_id, requirement, expected_text, ev, note):
        rect = ev["rect"]
        box = (rect[0], rect[1], rect[0] + rect[2], rect[1] + rect[3])
        expected = expected_for(state, rect)
        # Right after an event the screen may still show the old frame: retry
        # the grab until it matches, for at most 2 s (E00-S4 review).
        data, result, tries = grab_until_match(conn, box, expected, tol, convert)
        width, height = conn.size()
        path = save(case_id, data, width, height)
        want_sha = fc.fnv1a64(expected)
        sha_ok = ev.get("frame_sha") == want_sha
        cases.append({
            "id": f"{tag}_{case_id}",
            "requirement": requirement,
            "expected": expected_text,
            "observed": {
                "event_rect": rect,
                "frame_id": ev.get("frame_id"),
                "frame_sha": ev.get("frame_sha"),
                "expected_sha": want_sha,
                "sha_matches": sha_ok,
                "compared_pixels": result["total"],
                "mismatched_pixels": result["bad_count"],
                "sample_mismatches": result["bad"][:fc.MAX_REPORTED],
                "max_diff": result["max_diff"],
                "corners": result["corners"],
                "reference_corners": fc.corner_case(expected, rect[2]),
                "tolerance": tol,
                "grabs": tries,
                "note": note,
                "screen": os.path.relpath(path, common.ROOT),
            },
            "outcome": "passed" if result["matches"] and sha_ok else "failed",
        })
        return data, result, cases[-1]

    def screen_unchanged(case_id, requirement, expected_text, before, rect, ev):
        time.sleep(0.3)  # a late drawing of a rejected frame must be caught
        width, height = conn.size()
        data = grab()
        path = save(case_id, data, width, height)
        box = (rect[0], rect[1], rect[0] + rect[2], rect[1] + rect[3])
        changed = fc.diff_pixels(before, data, width, box)
        cases.append({
            "id": f"{tag}_{case_id}",
            "requirement": requirement,
            "expected": expected_text,
            "observed": {
                "changed_pixels": len(changed),
                "changed_positions": changed[:fc.MAX_REPORTED],
                "rejected_reason": ev.get("reason"),
                "process_alive": app.proc.poll() is None,
                "screen": os.path.relpath(path, common.ROOT),
            },
            "outcome": ("passed" if not changed and ev.get("reason") and app.proc.poll() is None
                        else "failed"),
        })

    def fail_case(case_id, requirement, error):
        cases.append({
            "id": f"{tag}_{case_id}", "requirement": requirement,
            "expected": "the scenario runs to completion",
            "observed": {"error": str(error), "stderr_tail": app.err_lines[-5:]},
            "outcome": "failed",
        })

    # Open: the pattern must already be on screen (E00-REQ-07, E00-REQ-09).
    try:
        open_ev = cur.wait(app, "open")
    except Exception as e:  # noqa: BLE001 - reported as a failed case
        fail_case("open_pattern", "E00-REQ-07, E00-REQ-09", e)
        return cases, events
    events.append(open_ev)
    rect = open_ev["rect"]
    titlebar_pt = open_ev.get("titlebar_milli", 0) / 1000.0 * scale
    scale_ok = open_ev["scale_milli"] == scale_milli
    aligned = all(isinstance(v, int) and v >= 0 for v in rect)
    # The opening rectangle is computed here, not trusted from the event: a
    # tiny or shifted image must fail.
    want_rect = fc.expected_page_rect(open_w_pt, open_h_pt, scale_milli,
                                      open_ev.get("titlebar_milli", 0))
    rect_as_expected = rect == want_rect
    try:
        data, result, case = compare_case(
            "open_pattern", "E00-REQ-07, E00-REQ-09",
            "the window shows the complete reference pattern: every pixel of the image "
            "rectangle, corner colors against tests/fixtures/pattern/reference.json "
            "(S2), frame_sha against independently computed bytes",
            open_ev, f"scale_milli_ok={scale_ok} rect_whole_device_px={aligned}")
        case["observed"]["scale_milli_ok"] = scale_ok
        case["observed"]["rect_whole_device_px"] = aligned
        case["observed"]["expected_rect"] = want_rect
        case["observed"]["rect_as_expected"] = rect_as_expected
        case["outcome"] = ("passed" if case["outcome"] == "passed" and scale_ok
                           and aligned and rect_as_expected else "failed")

        # One pixel changes; exactly that pixel may differ.
        before = data
        x, y, color = PIXEL_ONE
        state["overrides"].append(PIXEL_ONE)
        app.send(f"pixel {x} {y} 00ffffff")
        px_ev = cur.wait(app, "present", predicate=lambda e: e.get("action") == "pixel")
        events.append(px_ev)
        width, height = conn.size()
        after = grab()
        box = (rect[0], rect[1], rect[0] + rect[2], rect[1] + rect[3])
        changed = fc.diff_pixels(before, after, width, box)
        exactly = changed == [(rect[0] + x, rect[1] + y)]
        write_png(screens_dir / f"{tag}_pixel_diff.png", width, height, after)
        _, _, case = compare_case(
            "pixel_pattern", "E00-REQ-07",
            f"after pixel {x} {y} 00ffffff the complete pattern with that override "
            "is on screen and exactly that one pixel changed",
            px_ev, f"changed_positions={changed[:fc.MAX_REPORTED]}")
        case["observed"]["changed_positions"] = changed[:fc.MAX_REPORTED]
        case["observed"]["changed_exactly_one"] = exactly
        case["outcome"] = "passed" if (case["outcome"] == "passed" and exactly) else "failed"

        # Three compared resizes (E00-REQ-07).
        for i, (w_dev, h_dev) in enumerate(RESIZES[int(round(scale))], start=1):
            conn.resize(w_dev, h_dev)
            want = (rect[0], rect[1], w_dev - int(32 * scale), h_dev - int(76 * scale))
            ev = wake_until(app, cur, want)
            events.append(ev)
            _, _, case = compare_case(
                f"resize_{i}", "E00-REQ-07",
                f"after a resize to {w_dev}x{h_dev} device pixels the complete "
                "pattern with the override is presented again at the new rectangle",
                ev, f"resize_to={w_dev}x{h_dev}")
            rect = ev["rect"]
    except Exception as e:  # noqa: BLE001
        fail_case("sequence", "E00-REQ-07, E00-REQ-09", e)
        return cases, events

    # A resize must redraw without any command; the screen alone decides.
    try:
        w_dev, h_dev = NOCMD_RESIZE[int(round(scale))]
        conn.resize(w_dev, h_dev)
        want = (rect[0], rect[1], w_dev - int(32 * scale), h_dev - int((76 + titlebar_pt) * scale))
        expected = fc.expected_pattern_bytes(want[2], want[3], state["overrides"])
        box = (want[0], want[1], want[0] + want[2], want[1] + want[3])
        data, result, tries = grab_until_match(conn, box, expected, tol, convert)
        path = save("resize_no_command", data, conn.size()[0], conn.size()[1])
        cases.append({
            "id": f"{tag}_resize_no_command", "requirement": "E00-REQ-07",
            "expected": f"a resize to {w_dev}x{h_dev} device pixels redraws the complete "
                        "pattern with the override at the new rectangle without any command",
            "observed": {
                "expected_rect": list(want),
                "compared_pixels": result["total"],
                "mismatched_pixels": result["bad_count"],
                "sample_mismatches": result["bad"][:fc.MAX_REPORTED],
                "max_diff": result["max_diff"],
                "grabs": tries,
                "screen": os.path.relpath(path, common.ROOT),
            },
            "outcome": "passed" if result["matches"] else "failed",
        })
        rect = list(want)
    except Exception as e:  # noqa: BLE001
        fail_case("resize_no_command", "E00-REQ-07", e)

    # Alpha composition over black and white (E00-REQ-09).
    for over in ("black", "white"):
        state["content"] = f"alpha_{over}"
        app.send(f"sample alpha {over}")
        try:
            ev = cur.wait(app, "present", predicate=lambda e: e.get("action") == "sample")
        except Exception as e:  # noqa: BLE001
            fail_case(f"alpha_{over}", "E00-REQ-09", e)
            continue
        events.append(ev)
        compare_case(
            f"alpha_{over}", "E00-REQ-09",
            f"the alpha sample composited over {over} matches "
            "tests/fixtures/pattern/composite.json at every pixel (alpha 0, 1, 128, 255)",
            ev, "alpha composition against the hand written fixture")

    # Broken frames must be rejected with the screen untouched (E00-REQ-08).
    rejections = {"short": "short_buffer", "stride": "bad_stride", "huge": "too_large",
                  "notopaque": "not_opaque"}
    expected_rejections = set(rejections.values())
    width, height = conn.size()
    before = grab()
    for kind, reason in rejections.items():
        try:
            app.send(f"bad {kind}")
            ev = cur.wait(app, "rejected", predicate=lambda e, r=reason: e.get("reason") == r)
            events.append(ev)
            wait_alive(app, f"bad {kind}")
            screen_unchanged(f"bad_{kind}", "E00-REQ-08",
                             f"bad {kind} is discarded before display: a rejected event, "
                             "the screen unchanged pixel for pixel, the process alive",
                             before, rect, ev)
        except Exception as e:  # noqa: BLE001
            fail_case(f"bad_{kind}", "E00-REQ-08", e)

    # A translucent pixel is refused by the presenter, is not kept in the
    # model, and leaves the screen alone; a later opaque pixel still works.
    try:
        width, height = conn.size()
        before = grab()
        app.send(f"pixel {PIXEL_ONE[0]} {PIXEL_ONE[1]} 00ffff80")
        rejected_ev = cur.wait(app, "rejected", predicate=lambda e: e.get("action") == "pixel")
        events.append(rejected_ev)
        wait_alive(app, "translucent pixel")
        time.sleep(0.3)
        data = grab()
        box = (rect[0], rect[1], rect[0] + rect[2], rect[1] + rect[3])
        changed = fc.diff_pixels(before, data, width, box)
        path = save("pixel_rejected", data, width, height)
        x, y, _ = PIXEL_TWO
        state["overrides"].append(PIXEL_TWO)
        app.send(f"pixel {x} {y} 00ff00ff")
        ev = cur.wait(app, "present", predicate=lambda e: e.get("action") == "pixel")
        events.append(ev)
        _, result, tries = grab_until_match(
            conn, box, fc.expected_pattern_bytes(rect[2], rect[3], state["overrides"]), tol, convert)
        cases.append({
            "id": f"{tag}_pixel_rejected", "requirement": "E00-REQ-08",
            "expected": "pixel with alpha 80 is rejected (event reason not_opaque), the "
                        "screen stays unchanged, the override is not kept, and the next "
                        "opaque pixel draws exactly one pixel",
            "observed": {
                "rejected_reason": rejected_ev.get("reason"),
                "changed_pixels_while_rejected": len(changed),
                "screen_after_reject": os.path.relpath(path, common.ROOT),
                "followup_mismatched_pixels": result["bad_count"],
                "followup_max_diff": result["max_diff"],
                "grabs": tries,
            },
            "outcome": ("passed" if rejected_ev.get("reason") == "not_opaque" and not changed
                        and result["matches"] else "failed"),
        })
    except Exception as e:  # noqa: BLE001
        fail_case("pixel_rejected", "E00-REQ-08", e)

    # An unparsable pixel command is ignored with a stderr diagnostic.
    try:
        width, height = conn.size()
        before = grab()
        app.send("pixel 3 1 zzzz")
        time.sleep(0.5)
        data = grab()
        box = (rect[0], rect[1], rect[0] + rect[2], rect[1] + rect[3])
        changed = fc.diff_pixels(before, data, width, box)
        app.send("release")
        cur.wait(app, "released")
        diagnostic = any(l.startswith("desktop: bad_command") for l in app.err_lines)
        cases.append({
            "id": f"{tag}_bad_command", "requirement": "E00-REQ-07",
            "expected": "pixel with an unparsable color is ignored with a stderr "
                        "diagnostic, draws nothing, and leaves the app responsive",
            "observed": {
                "changed_pixels": len(changed),
                "diagnostic": diagnostic,
                "still_responsive": True,
            },
            "outcome": "passed" if not changed and diagnostic else "failed",
        })
    except Exception as e:  # noqa: BLE001
        fail_case("bad_command", "E00-REQ-07", e)

    # Hold: the next frame goes to another buffer, held bytes keep their hash.
    try:
        w_dev, h_dev = HELD_RESIZE[int(round(scale))]
        conn.resize(w_dev, h_dev)
        want = (rect[0], rect[1], w_dev - int(32 * scale), h_dev - int(76 * scale))
        ev = wake_until(app, cur, want)
        events.append(ev)
        rect = ev["rect"]
        app.send("hold")
        hold_ev = cur.wait(app, "held")
        events.append(hold_ev)
        held_before = hold_ev["held"]
        x, y, _ = PIXEL_HELD
        state["content"] = "pattern"  # a pixel command presents the pattern again
        state["overrides"].append(PIXEL_HELD)
        app.send(f"pixel {x} {y} 0000ffff")
        ev = cur.wait(app, "present", predicate=lambda e: e.get("action") == "pixel")
        events.append(ev)
        held_kept = [pair for pair in ev["held"] if pair in held_before] == held_before
        other_buffer = ev["counters"]["allocations"] == hold_ev["counters"]["allocations"] + 1
        _, _, case = compare_case(
            "held_buffer", "E00-REQ-07",
            "with the consumer holding the current buffer, the next frame goes to "
            "another buffer (one more allocation), the held bytes keep their hash "
            "and the screen shows the new frame",
            ev, f"held_before={held_before}")
        case["observed"]["held_kept_hash"] = held_kept
        case["observed"]["went_to_another_buffer"] = other_buffer
        case["outcome"] = ("passed" if case["outcome"] == "passed" and held_kept and other_buffer
                           else "failed")

        # Release: the buffer becomes reusable and the next frame reuses it.
        allocations_before = ev["counters"]["allocations"]
        reuses_before = ev["counters"]["reuses"]
        app.send("release")
        rel_ev = cur.wait(app, "released")
        events.append(rel_ev)
        x, y, _ = PIXEL_REUSE
        state["overrides"].append(PIXEL_REUSE)
        app.send(f"pixel {x} {y} ff0000ff")
        ev = cur.wait(app, "present", predicate=lambda e: e.get("action") == "pixel")
        events.append(ev)
        counters = ev["counters"]
        reusable_now = rel_ev["event"] == "released"
        reused = (counters["reuses"] == reuses_before + 1
                  and counters["allocations"] == allocations_before)
        _, _, case = compare_case(
            "released_reuse", "E00-REQ-07",
            "after release the held buffer is reused for a later frame (one more "
            "reuse event, no new allocation) and carries the new frame's exact bytes",
            ev, f"released_event={reusable_now}")
        case["observed"]["released_reusable"] = reusable_now
        case["observed"]["buffer_reused"] = reused
        case["outcome"] = ("passed" if case["outcome"] == "passed" and reusable_now and reused
                           else "failed")
    except Exception as e:  # noqa: BLE001
        fail_case("hold_release", "E00-REQ-07", e)

    # Fifty resizes; live frame bytes must return to the baseline.
    sizes = [RESIZES[int(round(scale))][i % 3] for i in range(49)]
    sizes.append((OPEN_W_DEV[int(round(scale))], OPEN_H_DEV[int(round(scale))]))
    baseline = open_ev["counters"]["live_bytes"]
    peak = baseline
    storm_bad = 0
    last = None
    for w_dev, h_dev in sizes:
        conn.resize(w_dev, h_dev)
        want = (rect[0], rect[1], w_dev - int(32 * scale), h_dev - int(76 * scale))
        try:
            last = ev = wake_until(app, cur, want, timeout=4.0, tries=5)
        except RuntimeError:
            storm_bad += 1
            break
        events.append(ev)
        peak = max(peak, ev["counters"]["live_bytes"], ev["counters"]["peak_bytes"])
    if last is not None:
        app.send("release")
        try:
            ev = cur.wait(app, "released")
            events.append(ev)
            live = ev["counters"]["live_bytes"]
        except Exception:  # noqa: BLE001
            live = None
    else:
        live = None
    pool_bytes = last["counters"]["pool_bytes"] if last else None
    peak_pool = last["counters"]["peak_pool_bytes"] if last else None
    trimmed = pool_bytes is not None and pool_bytes <= 2 * baseline
    cases.append({
        "id": f"{tag}_resize_storm",
        "requirement": "E00-REQ-07",
        "expected": f"{len(sizes)} resizes to different sizes leave live frame bytes at "
                    f"the baseline ({baseline} B) with the window back at its opening size, "
                    "and pool_bytes within two frames of the current size",
        "observed": {
            "resizes_done": len(sizes) - storm_bad,
            "distinct_sizes": len(set(sizes)),
            "baseline_live_bytes": baseline,
            "final_live_bytes": live,
            "peak_live_bytes": peak,
            "pool_bytes": pool_bytes,
            "peak_pool_bytes": peak_pool,
            "pool_within_two_frames": trimmed,
            "counters": last["counters"] if last else None,
            "returned_to_baseline": live == baseline,
        },
        "outcome": ("passed" if not storm_bad and live == baseline and trimmed else "failed"),
    })

    # Quit and closing checks.
    app.send("quit")
    try:
        rc = app.wait_exit(timeout=10)
    except Exception as e:  # noqa: BLE001
        fail_case("exit", "E00-REQ-07", e)
        return cases, events
    parsed = [fc.parse_frame_event(line) for line in app.lines]
    leaks = [line for line, ev in zip(app.lines, parsed) if ev is None]
    closed = [ev for ev in parsed if ev and ev["event"] == "close"]
    stderr_bad = stderr_problems(app.err_lines, expected_rejections)
    left = window_probe.processes_with_mark(app.mark)
    cases.append({
        "id": f"{tag}_exit",
        "requirement": "E00-REQ-07",
        "expected": "quit exits 0, prints only well formed frame events, keeps stderr "
                    "to library noise and its own diagnostics, and leaves no process",
        "observed": {
            "exit_rc": rc,
            "close_event": closed[-1] if closed else None,
            "stdout_leaks": leaks[:5],
            "stderr_problems": stderr_bad[:5],
            "processes_left": left,
        },
        "outcome": ("passed" if rc == 0 and closed and not leaks and not stderr_bad and not left
                    else "failed"),
    })
    return cases, events


# ---------------------------------------------------------------------------
# Grabbers per OS


class LinuxGrabber:
    def __init__(self, conn, display):
        self.conn = conn
        self.display = display
        self.width, self.height = x11.screen_size()

    def size(self):
        return self.width, self.height

    def grab(self, width, height):
        return x11.grab_rgb(self.display, width, height)

    def resize(self, w, h):
        self.conn.resize_window(self.wid, w, h)


class MacGrabber:
    def __init__(self, macwin, pid, screens_dir, tag):
        self.m = macwin
        self.pid = pid
        self.screens_dir = screens_dir
        self.tag = tag
        self.bounds = macwin.window_bounds(pid)

    def size(self):
        x, y, w, h = self.m.window_bounds(self.pid)
        self.bounds = (x, y, w, h)
        return w, h

    def grab(self, width, height):
        x, y, w, h = self.bounds
        path = self.screens_dir / f"{self.tag}_grab.png"
        self.m.capture_region(x, y, w, h, path)
        gw, gh, data = read_png(path)
        if (gw, gh) != (width, height):
            raise RuntimeError(f"capture {gw}x{gh} != window {width}x{height}")
        return data

    def resize(self, w, h):
        self.m.resize_window(self.pid, w, h)
        time.sleep(0.2)


# ---------------------------------------------------------------------------
# Drivers


def set_linux_scale(scale):
    subprocess.run(["xrdb", "-remove" if scale == 1 else "-load"],
                   input="Xft.dpi: 192\n" if scale == 2 else None,
                   text=True, check=True, capture_output=True)


def linux_run(out_dir, screens_dir):
    if not shutil.which("xvfb-run"):
        common.die(2, "xvfb_missing: xvfb-run is required for the Linux frame probe")
    conn = x11.X11()
    cases, events = [], []
    try:
        for scale in (1, 2):
            tag = f"frame_scale{scale}"
            set_linux_scale(scale)
            env = {**common.child_env(), "DISPLAY": os.environ["DISPLAY"]}
            if os.environ.get("XAUTHORITY"):
                env["XAUTHORITY"] = os.environ["XAUTHORITY"]
            env.pop("GDK_SCALE", None)
            app = FrameApp([str(BIN_PATH), "--frame-probe"], env)
            try:
                _, open_ev = app.wait_event("open")
                app_wid = x11.wait_for_window(app.proc.pid)
                conn.move_window(app_wid, 0, 0)
                time.sleep(0.25)
                grabber = LinuxGrabber(conn, os.environ["DISPLAY"])
                grabber.wid = app_wid
                run_cases, run_events = run_scenario(
                    app, grabber, tag, screens_dir, scale * 1000, tol=0, convert=None)
                cases.extend(run_cases)
                events.extend({"scale": scale, **e} for e in run_events)
            finally:
                app.kill()
    finally:
        set_linux_scale(1)
        if not isinstance(sys.exc_info()[1], (SystemExit, KeyboardInterrupt)):
            conn.close()
    return cases, events


def macos_run(out_dir, screens_dir):
    import macwin

    cases, events = [], []
    display_scale = macwin.display_scale() if hasattr(macwin, "display_scale") else 1
    plans = [("display", display_scale, []),
             ("ui_scale", 2, ["--ui-scale", "2000"])]
    for tag_scale, scale, extra_args in plans:
        tag = f"frame_{tag_scale}"
        app = FrameApp([str(BIN_PATH), "--frame-probe", *extra_args], common.child_env())
        try:
            _, open_ev = app.wait_event("open")
            macwin.focus_app(app.proc.pid)
            real_scale = open_ev["scale_milli"] / 1000
            if tag_scale == "ui_scale" and real_scale != 2:
                cases.append({
                    "id": f"{tag}_scale", "requirement": "E00-REQ-07",
                    "expected": "Window.set_ui_scale presents at 2x",
                    "observed": {"scale_milli": open_ev["scale_milli"],
                                 "untested_reason": "the runner display could not be driven to 2x"},
                    "outcome": "untested",
                })
                app.send("quit")
                continue
            grabber = MacGrabber(macwin, app.proc.pid, screens_dir, tag)
            run_cases, run_events = run_scenario(
                app, grabber, tag, screens_dir, int(round(real_scale * 1000)),
                tol=2, convert=fc.p3_to_srgb)
            if tag_scale == "display" and display_scale != 2:
                run_cases.append({
                    "id": "frame_scale2", "requirement": "E00-REQ-07",
                    "expected": "the pattern updates at 2x scale",
                    "observed": {"untested_reason": f"the runner display presents at "
                                                    f"{display_scale}x; only Window.set_ui_scale could give 2x"},
                    "outcome": "untested",
                })
            cases.extend(run_cases)
            events.extend({"scale": tag_scale, **e} for e in run_events)
        finally:
            app.kill()
    return cases, events


def linux_cli_cases(screens_dir):
    """The command line: --frame-probe takes known options with valid numbers;
    everything else is refused with usage and exit 2 (also on Linux)."""
    cases = []

    def run(args, label):
        env = {**common.child_env(), "DISPLAY": os.environ["DISPLAY"]}
        if os.environ.get("XAUTHORITY"):
            env["XAUTHORITY"] = os.environ["XAUTHORITY"]
        app = FrameApp([str(BIN_PATH), *args], env)
        try:
            rc = app.proc.wait(timeout=20)
            return rc, list(app.lines), list(app.err_lines)
        finally:
            app.kill()

    for args, want_rc, label in (
        (["--frame-probe", "--ui-scale"], 2, "missing value"),
        (["--frame-probe", "--ui-scale", "abc"], 2, "non-numeric value"),
        (["--frame-probe", "--ui-scale", "1e3"], 2, "non-integer value"),
        (["--frame-probe", "--width"], 2, "missing width"),
        (["--frame-probe", "--bogus", "1"], 2, "unknown option"),
        (["--frame-probe", "--width", "640", "--width"], 2, "dangling option"),
        (["--window-probe", "--ui-scale", "2000"], 2, "options after --window-probe"),
    ):
        rc, lines, err = run(args, label)
        usage = any(l.startswith("usage: browser.desktop") for l in err)
        cases.append({
            "id": f"cli_refused_{label.replace(' ', '_')}", "requirement": "E00-REQ-07",
            "expected": f"{' '.join(args)} is refused with usage on stderr and exit 2",
            "observed": {"exit_rc": rc, "usage_on_stderr": usage, "stderr_tail": err[-2:]},
            "outcome": "passed" if rc == 2 and usage else "failed",
        })

    # A valid option list starts the probe; --ui-scale 2000 really applies here
    # on Linux (Xvfb reports CAP_UI_SCALE).
    env = {**common.child_env(), "DISPLAY": os.environ["DISPLAY"]}
    if os.environ.get("XAUTHORITY"):
        env["XAUTHORITY"] = os.environ["XAUTHORITY"]
    app = FrameApp([str(BIN_PATH), "--frame-probe", "--ui-scale", "2000"], env)
    try:
        try:
            _, open_ev = app.wait_event("open", timeout=15)
            app.send("quit")
            rc = app.proc.wait(timeout=10)
            cases.append({
                "id": "cli_ui_scale_2000", "requirement": "E00-REQ-07",
                "expected": "--frame-probe --ui-scale 2000 starts and reports scale_milli 2000",
                "observed": {"scale_milli": open_ev.get("scale_milli"),
                             "rect": open_ev.get("rect"), "exit_rc": rc},
                "outcome": "passed" if open_ev.get("scale_milli") == 2000 and rc == 0 else "failed",
            })
        except Exception as e:  # noqa: BLE001
            cases.append({"id": "cli_ui_scale_2000", "requirement": "E00-REQ-07",
                          "expected": "--frame-probe --ui-scale 2000 starts at 2x",
                          "observed": {"error": str(e), "stderr_tail": app.err_lines[-3:]},
                          "outcome": "failed"})
    finally:
        app.kill()

    app = FrameApp([str(BIN_PATH), "--frame-probe", "--width", "500", "--height", "400"], env)
    try:
        try:
            _, open_ev = app.wait_event("open", timeout=15)
            cases.append({
                "id": "cli_width_height", "requirement": "E00-REQ-07",
                "expected": "--width 500 --height 400 opens a 500x400 pt window",
                "observed": {"w": open_ev.get("rect"), "scale_milli": open_ev.get("scale_milli")},
                "outcome": "passed" if open_ev.get("rect") == [16, 60, 468, 324] else "failed",
            })
        except Exception as e:  # noqa: BLE001
            cases.append({"id": "cli_width_height", "requirement": "E00-REQ-07",
                          "expected": "--width 500 --height 400 opens",
                          "observed": {"error": str(e)}, "outcome": "failed"})
        finally:
            app.send("quit")
    finally:
        app.kill()
    return cases


def build_app():
    compiler = common.compiler_path()
    BIN_PATH.parent.mkdir(parents=True, exist_ok=True)
    result = common.run_child(
        [compiler, "build", "browser.desktop.main", "-o", str(BIN_PATH)],
        cwd=common.ROOT,
    )
    if result.returncode != 0 or not BIN_PATH.is_file():
        sys.stderr.write(result.stdout.decode("utf-8", "replace"))
        sys.stderr.write(result.stderr.decode("utf-8", "replace"))
        common.die(2, f"build_failed: blood build browser.desktop.main exited {result.returncode}")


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


def run_check(out_path):
    """The verify.py step: run the probe and write its report to out_path."""
    Path(out_path).unlink(missing_ok=True)
    return main(["--out", str(Path(out_path).parent)])


def main(argv=None):
    common.exit_on_signals()
    parser = argparse.ArgumentParser(prog="frame_probe.py", description=__doc__)
    parser.add_argument("--out", help="report directory (default out/<os>)")
    args = parser.parse_args(argv)

    os_key = common.os_key()
    if os_key == "linux" and os.environ.get(XVFB_GUARD) != "1":
        return reexec_under_xvfb(argv if argv is not None else sys.argv[1:])

    out_dir = Path(args.out) if args.out else common.ROOT / "out" / os_key
    screens_dir = out_dir / "screens"
    screens_dir.mkdir(parents=True, exist_ok=True)

    (out_dir / "frame.json").unlink(missing_ok=True)
    for path in screens_dir.glob("frame_*.png"):
        path.unlink()

    build_app()
    if os_key == "linux":
        cases, events = linux_run(out_dir, screens_dir)
        cases.extend(linux_cli_cases(screens_dir))
    else:
        cases, events = macos_run(out_dir, screens_dir)

    failed = [c for c in cases if c["outcome"] == "failed"]
    untested = [c for c in cases if c["outcome"] == "untested"]
    outcome = common.overall(cases)
    for c in failed:
        print(f"FAIL {c['id']}: {json.dumps(c['observed'])[:400]}", file=sys.stderr)
    for c in untested:
        print(f"UNTESTED {c['id']}: {c['observed'].get('untested_reason', '')[:200]}", file=sys.stderr)
    common.write_report(
        out_dir / "frame.json", "frame", outcome, cases,
        events=events,
        screenshots=sorted(p.name for p in screens_dir.glob("frame_*.png")),
    )
    print(f"frame probe: {outcome} ({len(cases)} cases: "
          f"{len(cases) - len(failed) - len(untested)} passed, {len(failed)} failed, "
          f"{len(untested)} untested)")
    return exit_code(cases)


if __name__ == "__main__":
    sys.exit(main())
